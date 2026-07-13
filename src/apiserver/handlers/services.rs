use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::{
    Json,
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
};

use super::common::normalize_zone;
use crate::apiserver::{
    api_server::AppState,
    auth::AuthToken,
    health_check::probe_task_key,
    models::{
        ErrorBody, InstanceResponse, ProbeKind, ProbeStatus, RegisterInstanceBody, ServiceList,
        ServiceResponse,
    },
    service_registry::{Instance, ServiceGroup},
};
use crate::dns::dns_message::RecordType;
use crate::server::store::DnsStore;
use crate::utils::instance_id::generate_instance_id;
use crate::utils::time::Clock;

/// Builds the fully qualified domain for a zone-relative service name.
///
/// "web" in zone "example.com" → "web.example.com"
/// "@" in zone "example.com" → "example.com" (the zone apex)
fn domain_for(zone: &str, name: &str) -> String {
    if name == "@" {
        zone.to_string()
    } else {
        format!("{name}.{zone}")
    }
}

fn instance_to_response(instance_id: &str, instance: &Instance) -> InstanceResponse {
    InstanceResponse {
        instance_id: instance_id.to_string(),
        ip: instance.ip.to_string(),
        record_type: RecordType::from(instance.ip).to_string(),
        ttl_server_secs: instance.ttl_server_secs,
        ttl_client_secs: instance.ttl_client_secs,
        last_renewed_at: instance.last_renewed_at,
        liveness: instance.liveness.clone(),
        readiness: instance.readiness.clone(),
        health_check_liveness: instance.health_check_liveness.clone(),
        health_check_readiness: instance.health_check_readiness.clone(),
    }
}

pub(super) fn group_to_response(group: &ServiceGroup) -> ServiceResponse {
    ServiceResponse {
        name: group.name.clone(),
        zone: group.zone.clone(),
        domain: group.domain.clone(),
        instances: group
            .instances
            .iter()
            .map(|(id, instance)| instance_to_response(id, instance))
            .collect(),
    }
}

/// Shared registration logic for both instance-creation routes. Upserts an A or
/// AAAA record contribution for `instance_id` and resynchronizes the domain's
/// aggregated DNS answer. Returns 409 if a zone record already exists for the
/// same (name, type) -- zone records take priority over service registrations.
async fn register_instance<S: DnsStore, C: Clock>(
    peer: SocketAddr,
    state: &AppState<S, C>,
    zone: &str,
    name: &str,
    instance_id: &str,
    body: RegisterInstanceBody,
) -> Result<InstanceResponse, (StatusCode, Json<ErrorBody>)> {
    let domain = domain_for(zone, name);

    // A service is addressed under a zone just like a record; registering the
    // first instance in a new zone implicitly creates it, mirroring records::upsert.
    state.zone_registry.ensure_zone(&*state.store, zone);

    let ip: IpAddr = match &body.ip {
        Some(s) => s.parse().map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody::new("invalid IP address")),
            )
        })?,
        None => peer.ip(),
    };

    let rtype = RecordType::from(ip);

    // Zone records take priority: reject if a zone record already occupies this slot.
    if state.zone_registry.contains(zone, name, rtype) {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorBody::new(
                "a zone record already exists for this domain and type",
            )),
        ));
    }

    // Fetch the current registration to preserve unchanged fields.
    let existing = state.dns_sync.registry.get_instance(&domain, instance_id);

    let prev_liveness_config = existing
        .as_ref()
        .and_then(|e| e.health_check_liveness.clone());
    let prev_readiness_config = existing
        .as_ref()
        .and_then(|e| e.health_check_readiness.clone());

    // Determine effective probe configuration: a newly supplied config replaces
    // the existing one; if omitted, the existing config is carried forward.
    let new_liveness_config = body
        .health_check_liveness
        .or_else(|| prev_liveness_config.clone());
    let new_readiness_config = body
        .health_check_readiness
        .or_else(|| prev_readiness_config.clone());

    // Probe status follows configuration changes:
    //   - config newly set or replaced → Unknown (the timer will determine the real state)
    //   - config removed               → NotConfigured
    //   - config unchanged             → preserve existing status
    let liveness_config_changed = new_liveness_config != prev_liveness_config;
    let readiness_config_changed = new_readiness_config != prev_readiness_config;

    let liveness_status = if liveness_config_changed {
        if new_liveness_config.is_some() {
            ProbeStatus::Unknown
        } else {
            ProbeStatus::NotConfigured
        }
    } else {
        existing
            .as_ref()
            .map(|e| e.liveness.clone())
            .unwrap_or(ProbeStatus::NotConfigured)
    };

    let readiness_status = if readiness_config_changed {
        if new_readiness_config.is_some() {
            ProbeStatus::Unknown
        } else {
            ProbeStatus::NotConfigured
        }
    } else {
        existing
            .as_ref()
            .map(|e| e.readiness.clone())
            .unwrap_or(ProbeStatus::NotConfigured)
    };

    let instance = Instance {
        ip,
        ttl_server_secs: body.ttl_server_secs,
        ttl_client_secs: body.ttl_client_secs,
        last_renewed_at: state.clock.now_unix_millis(),
        health_check_liveness: new_liveness_config,
        health_check_readiness: new_readiness_config,
        liveness: liveness_status,
        readiness: readiness_status,
    };

    state
        .dns_sync
        .registry
        .upsert_instance(&domain, zone, name, instance_id, instance.clone());
    state.dns_sync.resync(&domain);

    // Restart probe tasks for any configuration that changed. Tasks for unchanged
    // configurations are left running so they preserve their current interval phase.
    let task_key = probe_task_key(&domain, instance_id);
    if liveness_config_changed {
        let new_handle = instance.health_check_liveness.as_ref().map(|cfg| {
            tokio::spawn(crate::apiserver::health_check::task::run_probe(
                crate::apiserver::health_check::task::ProbeTarget {
                    domain: domain.clone(),
                    instance_id: instance_id.to_string(),
                    kind: ProbeKind::Liveness,
                },
                cfg.clone(),
                Arc::clone(&state.dns_sync),
                Arc::clone(&state.probe.executor),
                Arc::clone(&state.logger),
                state.shutdown.clone(),
            ))
        });
        state
            .probe
            .task_registry
            .update(&task_key, ProbeKind::Liveness, new_handle);
    }

    if readiness_config_changed {
        let new_handle = instance.health_check_readiness.as_ref().map(|cfg| {
            tokio::spawn(crate::apiserver::health_check::task::run_probe(
                crate::apiserver::health_check::task::ProbeTarget {
                    domain: domain.clone(),
                    instance_id: instance_id.to_string(),
                    kind: ProbeKind::Readiness,
                },
                cfg.clone(),
                Arc::clone(&state.dns_sync),
                Arc::clone(&state.probe.executor),
                Arc::clone(&state.logger),
                state.shutdown.clone(),
            ))
        });
        state
            .probe
            .task_registry
            .update(&task_key, ProbeKind::Readiness, new_handle);
    }

    Ok(instance_to_response(instance_id, &instance))
}

/// `POST /api/v1/zones/{zone}/services/{name}/instances` - register a new
/// instance with a server-generated instance_id.
pub async fn register_new<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(state): State<AppState<S, C>>,
    Path((zone, name)): Path<(String, String)>,
    Json(body): Json<RegisterInstanceBody>,
) -> Result<(StatusCode, Json<InstanceResponse>), (StatusCode, Json<ErrorBody>)> {
    let zone = normalize_zone(&zone);
    let instance_id = generate_instance_id();
    let response = register_instance(peer, &state, &zone, &name, &instance_id, body).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

/// `POST /api/v1/zones/{zone}/services/{name}/instances/{instance_id}` -
/// register or renew an instance with a caller-chosen instance_id.
pub async fn register_with_id<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(state): State<AppState<S, C>>,
    Path((zone, name, instance_id)): Path<(String, String, String)>,
    Json(body): Json<RegisterInstanceBody>,
) -> Result<Json<InstanceResponse>, (StatusCode, Json<ErrorBody>)> {
    let zone = normalize_zone(&zone);
    let response = register_instance(peer, &state, &zone, &name, &instance_id, body).await?;
    Ok(Json(response))
}

/// `GET /api/v1/zones/{zone}/services/{name}` - retrieve one service group and
/// every instance currently registered under it.
pub async fn get_group<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Path((zone, name)): Path<(String, String)>,
) -> Result<Json<ServiceResponse>, (StatusCode, Json<ErrorBody>)> {
    let zone = normalize_zone(&zone);
    let domain = domain_for(&zone, &name);
    state
        .dns_sync
        .registry
        .get_group(&domain)
        .map(|g| Json(group_to_response(&g)))
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(ErrorBody::new("not found"))))
}

/// `GET /api/v1/services` - list every service group across all zones.
pub async fn list<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
) -> Json<ServiceList> {
    let groups = state.dns_sync.registry.list_groups();
    Json(ServiceList {
        services: groups.iter().map(group_to_response).collect(),
    })
}

/// `DELETE /api/v1/zones/{zone}/services/{name}/instances/{instance_id}` -
/// deregister one instance.
///
/// Removes the instance from the registry, aborts its probe tasks, and
/// resynchronizes the domain's DNS answer to reflect the remaining instances
/// (or removes the record outright if none are left).
pub async fn deregister_instance<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Path((zone, name, instance_id)): Path<(String, String, String)>,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    let zone = normalize_zone(&zone);
    let domain = domain_for(&zone, &name);

    let removed = state
        .dns_sync
        .registry
        .remove_instance(&domain, &instance_id);
    if removed.is_none() {
        return Err((StatusCode::NOT_FOUND, Json(ErrorBody::new("not found"))));
    }

    let task_key = probe_task_key(&domain, &instance_id);
    state.probe.task_registry.remove(&task_key);
    state.dns_sync.resync(&domain);

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_for_appends_zone() {
        assert_eq!(domain_for("example.com", "web"), "web.example.com");
    }

    #[test]
    fn domain_for_apex_is_the_zone_itself() {
        assert_eq!(domain_for("example.com", "@"), "example.com");
    }
}
