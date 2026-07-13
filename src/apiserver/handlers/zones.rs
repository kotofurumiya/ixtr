use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};

use super::common::normalize_zone;
use super::services::group_to_response;
use crate::apiserver::{
    api_server::AppState,
    auth::AuthToken,
    models::{CreateZone, ErrorBody, RRset, ZoneList, ZoneResponse},
};
use crate::server::store::DnsStore;
use crate::utils::time::Clock;

/// `GET /api/v1/zones` - list all managed zones with their RRsets.
pub async fn list<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
) -> Json<ZoneList> {
    let zones = state.zone_registry.list_zones();
    Json(ZoneList {
        zones: zones
            .into_iter()
            .map(|name| zone_response(&state, name))
            .collect(),
    })
}

/// `POST /api/v1/zones` - register a new zone.
///
/// Zones are created implicitly when a record is first upserted, so this
/// endpoint is a convenience that confirms the name without writing records.
pub async fn create<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Json(body): Json<CreateZone>,
) -> (StatusCode, Json<ZoneResponse>) {
    let name = normalize_zone(&body.name);
    state.zone_registry.ensure_zone(&*state.store, &name);
    (
        StatusCode::CREATED,
        Json(ZoneResponse {
            name,
            rrsets: vec![],
            services: vec![],
        }),
    )
}

/// `GET /api/v1/zones/:zone` - retrieve a single zone with its RRsets.
pub async fn get<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Path(zone): Path<String>,
) -> Result<Json<ZoneResponse>, (StatusCode, Json<ErrorBody>)> {
    let zone = normalize_zone(&zone);

    if !state.zone_registry.zone_exists(&zone) {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorBody::new("zone not found")),
        ));
    }

    Ok(Json(zone_response(&state, zone)))
}

/// Builds the `ZoneResponse` for a zone, populating its RRsets and service
/// groups from their respective registries so `list` and `get` return
/// consistent data.
fn zone_response<S: DnsStore, C: Clock>(state: &AppState<S, C>, zone: String) -> ZoneResponse {
    let rrsets = state
        .zone_registry
        .list_records(&zone)
        .into_iter()
        .map(|(name, rtype, entry)| RRset {
            name,
            record_type: format!("{rtype:?}"),
            ttl_client_secs: entry.ttl_client_secs,
            records: entry.records,
        })
        .collect();

    let services = state
        .dns_sync
        .registry
        .list_groups_for_zone(&zone)
        .iter()
        .map(group_to_response)
        .collect();

    ZoneResponse {
        name: zone,
        rrsets,
        services,
    }
}

/// `DELETE /api/v1/zones/:zone` - remove a zone and mark its apex as NXDOMAIN.
///
/// Removes all records from the zone registry and marks every name that had
/// records as NXDOMAIN in the DnsStore. If the zone had no records, marks only
/// the apex. Also removes every service instance registered under the zone,
/// along with its probe tasks.
pub async fn delete<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Path(zone): Path<String>,
) -> StatusCode {
    let zone = normalize_zone(&zone);
    state.zone_registry.delete_zone(&*state.store, &zone);
    for (domain, instance_id, _instance) in state.dns_sync.registry.remove_zone(&zone) {
        state.release_instance_resources(&domain, &instance_id);
    }
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::watch;

    use super::*;
    use crate::apiserver::api_server::ProbeState;
    use crate::apiserver::dns_sync::ServiceDnsSync;
    use crate::apiserver::health_check::{ProbeTaskRegistry, RealProbeExecutor};
    use crate::apiserver::service_registry::ServiceRegistry;
    use crate::dns::dns_message::{DnsResourceRecord, Domain, RecordClass, RecordType};
    use crate::server::store::DnsStoreMemory;
    use crate::server::zone_registry::{RRsetEntry, RecordContent, ZoneRegistry};
    use crate::utils::logger::NoopLogger;
    use crate::utils::time::RealClock;

    fn test_state() -> AppState<DnsStoreMemory<RealClock>, RealClock> {
        let logger: Arc<dyn crate::utils::logger::Logger> = Arc::new(NoopLogger);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let store = Arc::new(DnsStoreMemory::new());
        AppState {
            store: Arc::clone(&store),
            clock: Arc::new(RealClock),
            zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&logger))),
            dns_sync: Arc::new(ServiceDnsSync::new(
                Arc::new(ServiceRegistry::new(Arc::clone(&logger))),
                store,
            )),
            probe: ProbeState {
                task_registry: Arc::new(ProbeTaskRegistry::new()),
                executor: Arc::new(RealProbeExecutor::new()),
            },
            logger,
            metrics: None,
            shutdown: shutdown_rx,
            api_key: None,
        }
    }

    #[tokio::test]
    async fn list_includes_rrsets_for_every_zone() {
        let state = test_state();
        state
            .zone_registry
            .ensure_zone(&*state.store, "example.com");
        let answer = DnsResourceRecord::new(
            Domain::new("www.example.com"),
            RecordType::A,
            RecordClass::IN,
            300,
            vec![192, 0, 2, 1],
        );
        state.zone_registry.upsert(
            &*state.store,
            "example.com",
            "www",
            RecordType::A,
            RRsetEntry {
                ttl_client_secs: 300,
                records: vec![RecordContent {
                    content: "192.0.2.1".to_string(),
                }],
            },
            vec![answer],
        );

        let Json(zones) = list(AuthToken, State(state)).await;

        let zone = zones
            .zones
            .iter()
            .find(|z| z.name == "example.com")
            .expect("example.com must be in the zone list");
        assert!(
            !zone.rrsets.is_empty(),
            "list must populate rrsets, not always return them empty"
        );
        assert!(
            zone.rrsets
                .iter()
                .any(|r| r.record_type == "A" && r.name == "www")
        );
    }

    /// A zone with no records of its own but a registered service must still
    /// show up in the zone listing, with its service group embedded alongside
    /// the (empty except for the synthesized SOA) rrsets.
    #[tokio::test]
    async fn zone_response_embeds_services_registered_under_it() {
        use crate::apiserver::service_registry::Instance;

        let state = test_state();
        state.dns_sync.registry.upsert_instance(
            "api.example.test",
            "example.test",
            "api",
            "i1",
            Instance {
                ip: "10.0.0.9".parse().unwrap(),
                ttl_server_secs: 30,
                ttl_client_secs: 30,
                last_renewed_at: 0,
                health_check_liveness: None,
                health_check_readiness: None,
                liveness: crate::apiserver::models::ProbeStatus::NotConfigured,
                readiness: crate::apiserver::models::ProbeStatus::NotConfigured,
            },
        );
        state
            .zone_registry
            .ensure_zone(&*state.store, "example.test");

        let Json(zones) = list(AuthToken, State(state.clone())).await;
        let from_list = zones
            .zones
            .into_iter()
            .find(|z| z.name == "example.test")
            .expect("example.test must be in the zone list");
        assert_eq!(from_list.services.len(), 1);
        assert_eq!(from_list.services[0].domain, "api.example.test");

        let Json(from_get) = get(AuthToken, State(state), Path("example.test".to_string()))
            .await
            .expect("zone must exist");
        assert_eq!(from_get.services.len(), 1);
        assert_eq!(from_get.services[0].domain, "api.example.test");
    }

    #[tokio::test]
    async fn list_and_get_report_the_same_rrsets() {
        let state = test_state();
        state
            .zone_registry
            .ensure_zone(&*state.store, "example.com");
        let answer = DnsResourceRecord::new(
            Domain::new("api.example.com"),
            RecordType::A,
            RecordClass::IN,
            60,
            vec![192, 0, 2, 2],
        );
        state.zone_registry.upsert(
            &*state.store,
            "example.com",
            "api",
            RecordType::A,
            RRsetEntry {
                ttl_client_secs: 60,
                records: vec![RecordContent {
                    content: "192.0.2.2".to_string(),
                }],
            },
            vec![answer],
        );

        let Json(zones) = list(AuthToken, State(state.clone())).await;
        let from_list = zones
            .zones
            .into_iter()
            .find(|z| z.name == "example.com")
            .expect("example.com must be in the zone list");

        let Json(from_get) = get(AuthToken, State(state), Path("example.com".to_string()))
            .await
            .expect("zone must exist");

        assert_eq!(from_list.rrsets, from_get.rrsets);
    }

    /// Deleting a zone must also remove any service instances registered under
    /// it and their DNS records, not just leave them orphaned.
    #[tokio::test]
    async fn delete_removes_service_instances_registered_under_the_zone() {
        use crate::apiserver::service_registry::Instance;
        use crate::server::store::LookupResult;

        let state = test_state();
        state
            .zone_registry
            .ensure_zone(&*state.store, "example.test");
        state.dns_sync.registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            Instance {
                ip: "10.0.0.1".parse().unwrap(),
                ttl_server_secs: 60,
                ttl_client_secs: 30,
                last_renewed_at: 0,
                health_check_liveness: None,
                health_check_readiness: None,
                liveness: crate::apiserver::models::ProbeStatus::NotConfigured,
                readiness: crate::apiserver::models::ProbeStatus::NotConfigured,
            },
        );
        state.dns_sync.resync("web.example.test");
        assert!(matches!(
            state.store.lookup("web.example.test", RecordType::A),
            LookupResult::RawWire { .. }
        ));

        let status = delete(
            AuthToken,
            State(state.clone()),
            Path("example.test".to_string()),
        )
        .await;

        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(
            state
                .dns_sync
                .registry
                .get_group("web.example.test")
                .is_none(),
            "service group must be removed along with its zone"
        );
        assert!(matches!(
            state.store.lookup("web.example.test", RecordType::A),
            LookupResult::Miss
        ));
    }
}
