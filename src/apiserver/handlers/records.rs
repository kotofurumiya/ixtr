use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};

use super::common::normalize_zone;
use crate::apiserver::{
    api_server::AppState,
    auth::AuthToken,
    models::{ErrorBody, RRset, RRsetList, RecordContent, UpsertRRset},
};
use crate::dns::dns_message::{DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType};
use crate::server::store::{DnsStore, LookupResult};
use crate::server::zone_registry::RRsetEntry;
use crate::utils::time::Clock;

/// Builds the FQDN from a zone-relative name and zone apex.
fn to_fqdn(zone: &str, name: &str) -> String {
    if name == "@" {
        zone.to_string()
    } else {
        format!("{name}.{zone}")
    }
}

/// `GET /api/v1/zones/:zone/records` - list all RRsets in the zone.
pub async fn list<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Path(zone): Path<String>,
) -> Json<RRsetList> {
    let zone = normalize_zone(&zone);
    let records = state.zone_registry.list_records(&zone);
    Json(RRsetList {
        rrsets: records
            .into_iter()
            .map(|(name, rtype, entry)| RRset {
                name,
                record_type: format!("{rtype:?}"),
                ttl_client_secs: entry.ttl_client_secs,
                records: entry.records,
            })
            .collect(),
    })
}

/// `POST /api/v1/zones/:zone/records/:name/:record_type` - upsert an RRset.
///
/// Replaces the entire RRset atomically. The zone is created implicitly if it
/// does not yet exist. Returns 201 Created on every successful write.
pub async fn upsert<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Path((zone, name, record_type)): Path<(String, String, String)>,
    Json(body): Json<UpsertRRset>,
) -> Result<(StatusCode, Json<RRset>), (StatusCode, Json<ErrorBody>)> {
    let zone = normalize_zone(&zone);
    let name = name.to_ascii_lowercase();
    let rtype_str = record_type.to_uppercase();
    let fqdn = to_fqdn(&zone, &name);

    let parsed_rtype = rtype_str.parse::<RecordType>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody::new("unknown record type")),
        )
    })?;

    // Service registrations take priority over a later zone record: reject
    // rather than silently overwriting the DNS answer they synthesize.
    if state.dns_sync.registry.contains_rtype(&fqdn, parsed_rtype) {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorBody::new(
                "a service is already registered for this domain and type",
            )),
        ));
    }

    // Build one DnsResourceRecord per content entry.
    let fqdn_domain = Domain::new(&fqdn);
    let answers: Vec<DnsResourceRecord> = body
        .records
        .iter()
        .map(|r| {
            parsed_rtype.encode_content(&r.content).map(|rdata| {
                DnsResourceRecord::new(
                    fqdn_domain.clone(),
                    parsed_rtype,
                    RecordClass::IN,
                    body.ttl_client_secs,
                    rdata,
                )
            })
        })
        .collect::<Result<_, _>>()
        .map_err(|_| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(ErrorBody::new("invalid record content for this type")),
            )
        })?;

    state.zone_registry.upsert(
        &*state.store,
        &zone,
        &name,
        parsed_rtype,
        RRsetEntry {
            ttl_client_secs: body.ttl_client_secs,
            records: body.records.clone(),
        },
        answers,
    );

    Ok((
        StatusCode::CREATED,
        Json(RRset {
            name,
            record_type: rtype_str,
            ttl_client_secs: body.ttl_client_secs,
            records: body.records,
        }),
    ))
}

/// `GET /api/v1/zones/:zone/records/:name/:record_type` - fetch a specific RRset.
pub async fn get<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Path((zone, name, record_type)): Path<(String, String, String)>,
) -> Result<Json<RRset>, (StatusCode, Json<ErrorBody>)> {
    let zone = normalize_zone(&zone);
    let name = name.to_ascii_lowercase();
    let rtype_str = record_type.to_uppercase();
    let fqdn = to_fqdn(&zone, &name);

    let parsed_rtype = rtype_str.parse::<RecordType>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody::new("unknown record type")),
        )
    })?;

    match state.store.lookup(&fqdn, parsed_rtype) {
        LookupResult::RawWire { wire, .. } => {
            // Deref Arc to get RawDnsWire, then AsRef<[u8]> to get the byte slice.
            let msg = DnsMessage::from_bytes((*wire).as_ref()).map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorBody::new("failed to parse stored wire data")),
                )
            })?;

            let ttl_client_secs = msg.answers.first().map(|r| r.ttl).unwrap_or(0);
            let records = msg
                .answers
                .iter()
                .map(|r| {
                    parsed_rtype
                        .decode_rdata(&r.rdata)
                        .map(|content| RecordContent { content })
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorBody::new("failed to decode stored record data")),
                    )
                })?;

            Ok(Json(RRset {
                name,
                record_type: rtype_str,
                ttl_client_secs,
                records,
            }))
        }
        LookupResult::Miss | LookupResult::Nodata { .. } | LookupResult::Nxdomain { .. } => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorBody::new("record not found")),
        )),
    }
}

/// `DELETE /api/v1/zones/:zone/records/:name/:record_type` - delete an entire RRset.
///
/// Removes the record from the zone registry and marks the RRset as NODATA in
/// the DnsStore so subsequent DNS queries return an authoritative negative response.
pub async fn delete<S: DnsStore, C: Clock>(
    _auth: AuthToken,
    State(state): State<AppState<S, C>>,
    Path((zone, name, record_type)): Path<(String, String, String)>,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    let zone = normalize_zone(&zone);
    let name = name.to_ascii_lowercase();
    let rtype_str = record_type.to_uppercase();

    let parsed_rtype = rtype_str.parse::<RecordType>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody::new("unknown record type")),
        )
    })?;

    state
        .zone_registry
        .delete_rrset(&*state.store, &zone, &name, parsed_rtype);
    Ok(StatusCode::NO_CONTENT)
}
