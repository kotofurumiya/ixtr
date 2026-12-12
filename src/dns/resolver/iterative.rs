use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};

use super::Resolve;
use super::delegation_cache::{CachedDelegation, DelegationCache};
use super::inflight::{CoalesceKey, CoalesceRole, DEFAULT_FAILURE_BACKOFF, InflightTracker};
use super::ns_addr_cache::{NsAddrCache, NsAddrLookup};
use super::root_hints::{RootHintStore, store_with_addrs};
use super::server_rtt::ServerRtt;
use super::transport::DnsTransport;
use crate::utils::backoff::ExponentialBackoff;

const DEFAULT_MAX_HOPS: u8 = 16;

/// Upper bound on name server exchanges one client query may cause, counting
/// CNAME chasing and NS address lookups. Comparable to BIND's
/// `max-recursion-queries`.
const MAX_EXCHANGES_PER_QUERY: u16 = 100;

/// Upper bound on NS address lookups (glue-less or out-of-bailiwick NS names)
/// one client query may start. Comparable to PowerDNS Recursor's
/// `max-ns-address-qperq`, the NXNSAttack mitigation
/// (https://www.nxnsattack.com/).
const MAX_NS_LOOKUPS_PER_QUERY: u8 = 10;

/// How many glue-less NS names of a delegation are resolved in the background
/// each time a client query uses it while it still has a known address.
/// Matches the depth-0 entry of Unbound's default `target-fetch-policy`.
const TARGET_FETCHES_PER_USE: usize = 3;

/// Upper bound on name server exchanges of one background NS address lookup,
/// enough to walk from the root to a name server's zone and ask for both
/// address types.
const TARGET_FETCH_EXCHANGES: u16 = 16;

/// How many more times the servers of a delegation that stayed silent are
/// asked once every server has been tried. Each round waits twice as long
/// for each of them, as RFC 6298 §5.5 backs off a retransmission timer.
const SILENT_SERVER_RETRIES: u8 = 2;

/// Errors produced during iterative DNS resolution.
#[derive(Debug, thiserror::Error)]
pub enum IterativeResolverError {
    #[error("max hops exceeded")]
    MaxHopsExceeded,
    #[error("no reachable name servers")]
    NoNameservers,
    #[error("all name servers failed: {0}")]
    AllFailed(std::io::Error),
    #[error("coalesced upstream failed")]
    Coalesced,
    #[error("resolution failed recently and is not retried yet")]
    RecentlyFailed,
    #[error("upstream query budget for this client query exhausted")]
    BudgetExhausted,
}

/// The upstream work one client query may still cause.
///
/// The hop limit bounds the depth of a single delegation chain, but each hop
/// can fan out into one NS address lookup per NS name, each walking its own
/// chain, so the total grows multiplicatively with the NS count. This budget
/// is shared by every nested resolution a client query triggers and bounds
/// that total.
struct QueryBudget {
    exchanges_left: u16,
    ns_lookups_left: u8,
    /// Whether delegations used by this query may start background lookups
    /// of their glue-less NS names. Off for those lookups themselves, so one
    /// client query starts them at most one level deep.
    fetches_targets: bool,
}

impl Default for QueryBudget {
    fn default() -> Self {
        Self {
            exchanges_left: MAX_EXCHANGES_PER_QUERY,
            ns_lookups_left: MAX_NS_LOOKUPS_PER_QUERY,
            fetches_targets: true,
        }
    }
}

impl QueryBudget {
    /// The budget of a background lookup of one NS name's addresses. It is far
    /// smaller than a client query's, so the lookups a referral can start in
    /// the background add little to what the client query itself may cost.
    fn for_target_fetch() -> Self {
        Self {
            exchanges_left: TARGET_FETCH_EXCHANGES,
            ns_lookups_left: 1,
            fetches_targets: false,
        }
    }

    /// Takes one name server exchange from the budget.
    fn spend_exchange(&mut self) -> Result<(), IterativeResolverError> {
        self.exchanges_left = self
            .exchanges_left
            .checked_sub(1)
            .ok_or(IterativeResolverError::BudgetExhausted)?;
        Ok(())
    }

    /// Takes one NS address lookup from the budget; false when none is left.
    fn spend_ns_lookup(&mut self) -> bool {
        match self.ns_lookups_left.checked_sub(1) {
            Some(left) => {
                self.ns_lookups_left = left;
                true
            }
            None => false,
        }
    }

    /// Whether either part of the budget has run out.
    fn exhausted(&self) -> bool {
        self.exchanges_left == 0 || self.ns_lookups_left == 0
    }
}

/// The name servers to ask at the current step of a resolution, in the order
/// they are tried.
///
/// Names whose addresses are already known (static overrides, trusted glue,
/// the NS address cache) are tried first. Glue-less names are kept as names.
/// The query resolves them one at a time, only after every known address has
/// failed. A few of them are also resolved in the background, so that later
/// queries can pick among more servers.
#[derive(Default)]
struct Delegation {
    addrs: VecDeque<SocketAddr>,
    unresolved: VecDeque<String>,
}

impl Delegation {
    fn from_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self {
            addrs: addrs.into_iter().collect(),
            unresolved: VecDeque::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.addrs.is_empty() && self.unresolved.is_empty()
    }

    /// Moves the unresolved NS names whose addresses the NS address cache now
    /// holds into the known addresses, and drops those that failed recently.
    fn adopt_resolved(&mut self, cache: &NsAddrCache) {
        self.unresolved
            .retain(|ns_name| match cache.lookup(ns_name) {
                NsAddrLookup::Addrs(addrs) => {
                    self.addrs.extend(addrs);
                    false
                }
                NsAddrLookup::RecentlyFailed => false,
                NsAddrLookup::Unknown => true,
            });
    }

    /// Takes the known address that ranks first, the earliest listed among
    /// equals.
    fn take_fastest(&mut self, rtt: &ServerRtt) -> Option<SocketAddr> {
        let i = (0..self.addrs.len()).min_by_key(|&i| rtt.rank(self.addrs[i]))?;
        self.addrs.remove(i)
    }
}

impl From<CachedDelegation> for Delegation {
    fn from(cached: CachedDelegation) -> Self {
        Self {
            addrs: cached.addrs.into(),
            unresolved: cached.unresolved.into(),
        }
    }
}

/// Resolves DNS queries via iterative name server traversal starting from root hints.
///
/// Unlike `ForwardingResolver`, which delegates resolution to an upstream recursive
/// resolver (e.g. 8.8.8.8), this resolver follows NS delegations itself: it starts
/// with root hints and walks the delegation chain until an authoritative answer is
/// obtained. This eliminates the dependency on an external recursive resolver and
/// reduces exposure to cache poisoning through that resolver.
///
/// Concurrent identical queries are coalesced so that only one iterative traversal
/// is performed per (name, qtype) key at any given time.
///
/// The resolver does not manage root hint loading or priming; that is the caller's
/// responsibility. Pass a pre-loaded [`RootHintStore`] to `new`.
///
/// Clones share every cache, so a clone is a handle to the same resolver.
#[derive(Clone)]
pub struct IterativeResolver {
    roots: Arc<RootHintStore>,
    transport: DnsTransport,
    inflight: Arc<InflightTracker>,
    ns_addr_cache: Arc<NsAddrCache>,
    delegations: Arc<DelegationCache>,
    server_rtt: Arc<ServerRtt>,
    /// NS names whose addresses a background lookup is resolving now.
    target_fetches: Arc<Mutex<HashSet<String>>>,
    max_hops: u8,
    /// Pins specific NS names to fixed addresses.
    ///
    /// When non-empty, a matching entry takes priority over in-bailiwick glue
    /// and out-of-bailiwick recursive resolution. Empty in production.
    ns_addrs: Arc<HashMap<String, SocketAddr>>,
}

impl Default for IterativeResolver {
    /// Creates a resolver with an empty root hint store.
    ///
    /// Call `with_roots` to inject a pre-loaded [`RootHintStore`] before use.
    fn default() -> Self {
        Self {
            roots: Arc::new(RootHintStore::new()),
            transport: DnsTransport::default(),
            inflight: Arc::new(InflightTracker::default()),
            ns_addr_cache: Arc::new(NsAddrCache::new(DEFAULT_FAILURE_BACKOFF)),
            delegations: Arc::default(),
            server_rtt: Arc::default(),
            target_fetches: Arc::default(),
            max_hops: DEFAULT_MAX_HOPS,
            ns_addrs: Arc::default(),
        }
    }
}

impl IterativeResolver {
    /// Sets the root hint store used as the starting point for iteration.
    ///
    /// The store must be populated (via `RootHintStore::load`) before the resolver
    /// processes queries.
    pub fn with_roots(self, roots: Arc<RootHintStore>) -> Self {
        Self { roots, ..self }
    }

    /// Sends queries over `transport`, which sets the reply timeout and the
    /// socket pool.
    pub fn with_transport(self, transport: DnsTransport) -> Self {
        Self { transport, ..self }
    }

    /// Sets the schedule for how long a failed resolution is not attempted again
    /// (RFC 9520 §3.2). It applies to client queries, which are answered with
    /// SERVFAIL meanwhile, and to the addresses of glue-less NS names, which are
    /// skipped meanwhile. The delay grows with each consecutive failure of the
    /// same query or name.
    pub fn with_failure_backoff(self, failure_backoff: ExponentialBackoff) -> Self {
        Self {
            inflight: Arc::new(InflightTracker::new(failure_backoff)),
            ns_addr_cache: Arc::new(NsAddrCache::new(failure_backoff)),
            ..self
        }
    }

    /// Overrides the root hints used as the starting point for iteration.
    ///
    /// Intended for tests that inject a local authoritative server in place of
    /// the real root name servers.
    pub fn with_root_hints(self, hints: Vec<SocketAddr>) -> Self {
        Self {
            roots: Arc::new(store_with_addrs(hints)),
            ..self
        }
    }

    /// Pins each NS name to a fixed address, bypassing glue records and recursive resolution.
    ///
    /// When the resolver encounters a matching NS name in a referral, it uses the
    /// supplied address directly. Intended for tests that inject ephemeral-port
    /// nameservers in place of real ones. Empty by default; has no effect in production.
    pub fn with_ns_addrs(
        self,
        addrs: impl IntoIterator<Item = (impl Into<String>, SocketAddr)>,
    ) -> Self {
        Self {
            ns_addrs: Arc::new(addrs.into_iter().map(|(k, v)| (k.into(), v)).collect()),
            ..self
        }
    }

    /// Entry point for resolving a query wire message, with thundering-herd coalescing.
    async fn forward_inner(&self, request: &[u8]) -> Result<Vec<u8>, IterativeResolverError> {
        let Some(key) = CoalesceKey::from_wire(request) else {
            return self.resolve_from_root(request).await;
        };

        match self.inflight.register(key.clone()) {
            CoalesceRole::Leader => {
                let result = self.resolve_from_root(request).await;
                let shared = result.as_ref().ok().map(|v| Arc::new(v.clone()));
                self.inflight.complete(&key, shared);
                result
            }
            CoalesceRole::Follower(mut rx) => match rx.recv().await {
                // The shared response carries the leader's TXID; patch it to this
                // follower's own request so the client can correlate the response.
                Ok(Some(resp)) => {
                    if request.len() < 2 || resp.len() < 2 {
                        return Err(IterativeResolverError::NoNameservers);
                    }
                    let mut patched = (*resp).clone();
                    patched[0] = request[0];
                    patched[1] = request[1];
                    Ok(patched)
                }
                _ => Err(IterativeResolverError::Coalesced),
            },
            CoalesceRole::RecentlyFailed => Err(IterativeResolverError::RecentlyFailed),
        }
    }

    /// Extracts qname and qtype from the wire request, then begins iteration from root.
    async fn resolve_from_root(&self, request: &[u8]) -> Result<Vec<u8>, IterativeResolverError> {
        let Some(key) = CoalesceKey::from_wire(request) else {
            return Err(IterativeResolverError::NoNameservers);
        };
        let qtype = RecordType::from_u16(key.qtype);
        let mut budget = QueryBudget::default();
        self.resolve_iteratively(&key.name, qtype, request, self.max_hops, &mut budget)
            .await
    }

    /// Iteratively resolves `qname`/`qtype` by walking NS delegations down from
    /// the closest cached zone cut, or from the root when none is cached.
    ///
    /// `orig_request` is the original client wire message; its TXID is preserved
    /// in the final response so the caller can match it.
    ///
    /// `budget` is shared with every nested resolution of the same client query.
    ///
    /// Returns a boxed future to allow recursion (CNAME following and NS address lookups
    /// both call back into this method, which async fn cannot support without boxing).
    fn resolve_iteratively<'a>(
        &'a self,
        qname: &'a str,
        qtype: RecordType,
        orig_request: &'a [u8],
        hops: u8,
        budget: &'a mut QueryBudget,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, IterativeResolverError>> + Send + 'a>> {
        Box::pin(self.resolve_iteratively_inner(qname, qtype, orig_request, hops, budget))
    }

    async fn resolve_iteratively_inner(
        &self,
        qname: &str,
        qtype: RecordType,
        orig_request: &[u8],
        hops: u8,
        budget: &mut QueryBudget,
    ) -> Result<Vec<u8>, IterativeResolverError> {
        if hops == 0 {
            return Err(IterativeResolverError::MaxHopsExceeded);
        }

        let query = match build_iterative_query(qname, qtype) {
            Some(q) => q,
            None => return Err(IterativeResolverError::NoNameservers),
        };

        // A DS RRset belongs to the parent side of its zone cut (RFC 4035
        // §3.1.4.1). The servers of `qname`'s own zone answer a DS query for
        // their apex with a NODATA signed by the child's keys, which no
        // validator can chain from the parent, so the walk starts above the cut.
        let cached = if qtype == RecordType::DS {
            self.delegations.closest_above(qname)
        } else {
            self.delegations.closest(qname)
        };
        // The zone whose servers `nameservers` holds, for judging whether a
        // referral from them moves down towards `qname`.
        let mut zone = cached.as_ref().map_or(".".to_string(), |c| c.zone.clone());
        // Set while `nameservers` still holds a cached delegation that has not
        // produced a usable response, so a stale entry can be dropped.
        let mut unconfirmed_cut = cached.as_ref().map(|c| c.zone.clone());
        let mut nameservers = match cached {
            Some(c) => Delegation::from(c),
            None => Delegation::from_addrs(self.roots.addrs()),
        };
        let mut hops_left = hops;

        loop {
            if hops_left == 0 {
                return Err(IterativeResolverError::MaxHopsExceeded);
            }
            hops_left -= 1;

            // Query the name servers in order, stopping at the first response. A
            // server that responds is not asked again at this step, so an
            // unusable response moves on to the next one.
            let raw = match self
                .query_delegation(&query, &mut nameservers, hops_left, budget)
                .await
            {
                Ok(raw) => raw,
                // Every server of a cached delegation failed: the zone may have
                // moved since it was cached, so forget it and walk from the root.
                Err(
                    IterativeResolverError::AllFailed(_) | IterativeResolverError::NoNameservers,
                ) if unconfirmed_cut.is_some() => {
                    if let Some(cut) = unconfirmed_cut.take() {
                        self.delegations.evict(&cut);
                    }
                    zone = ".".to_string();
                    nameservers = Delegation::from_addrs(self.roots.addrs());
                    continue;
                }
                Err(e) => return Err(e),
            };

            let msg = match DnsMessage::from_bytes(&raw) {
                Ok(m) => m,
                Err(_) => continue,
            };

            match classify(&msg, qtype) {
                Classification::Answer => {
                    // Restore the original client TXID before returning.
                    return restore_client_txid(raw, orig_request);
                }
                Classification::Nxdomain => {
                    return restore_client_txid(raw, orig_request);
                }
                Classification::Cname(target) => {
                    // The redirection and its signatures belong to this zone,
                    // while the target's records come from the recursive call.
                    // A validator needs both to judge each step in its own zone.
                    let alias_records: Vec<DnsResourceRecord> = msg
                        .answers
                        .iter()
                        .filter(|rr| is_alias_record(rr))
                        .cloned()
                        .collect();

                    let target_wire = self
                        .resolve_iteratively(&target, qtype, orig_request, hops_left, budget)
                        .await?;

                    // Synthesize combined response; fall back to raw target wire on parse failure.
                    return Ok(synthesize_cname_response(
                        qname,
                        qtype,
                        alias_records,
                        &target_wire,
                        orig_request,
                    )
                    .unwrap_or(target_wire));
                }
                Classification::Referral(delegated_zone) => {
                    // Extract NS names from the authority section, using compression-aware parsing.
                    let ns_names = msg.authority_ns_names(&raw);
                    if ns_names.is_empty() {
                        return Err(IterativeResolverError::NoNameservers);
                    }

                    let next = self.delegation(&ns_names, &msg, &zone);
                    if next.is_empty() {
                        return Err(IterativeResolverError::NoNameservers);
                    }
                    // Only a referral that moves strictly down from the zone
                    // asked towards `qname` is remembered, so a server cannot
                    // use one answer to take over a zone above or beside its own.
                    if descends(&zone, &delegated_zone, qname) {
                        self.delegations.store(
                            &delegated_zone,
                            next.addrs.iter().copied().collect(),
                            next.unresolved.iter().cloned().collect(),
                            referral_ttl(&msg, &delegated_zone),
                        );
                    }
                    zone = delegated_zone;
                    unconfirmed_cut = None;
                    nameservers = next;
                }
                Classification::Error => {
                    // Non-actionable response; try the next name server on the next iteration.
                    // If nameservers is exhausted this will keep failing; caller handles that.
                    continue;
                }
            }
        }
    }

    /// Builds the delegation for the NS names of a referral sent by the servers
    /// of `queried_zone`.
    ///
    /// Each name is reached through a static override, trusted glue or the NS
    /// address cache when one of them has its addresses. Glue is trusted for
    /// names inside `queried_zone`, the zone the referring servers are
    /// authoritative for: the `com` servers may supply the address of
    /// `ns1.example.com` for a delegation to `example.net`, but the
    /// `example.com` servers may not supply one for `ns1.other.com`.
    ///
    /// Any other name is left to be resolved when the delegation runs out of
    /// addresses, except one whose resolution failed recently, which is
    /// dropped.
    fn delegation(
        &self,
        ns_names: &[String],
        referral: &DnsMessage,
        queried_zone: &str,
    ) -> Delegation {
        let mut delegation = Delegation::default();
        for ns_name in ns_names {
            // Static overrides take priority: used in tests to direct queries to
            // ephemeral-port nameservers without needing glue.
            if let Some(&addr) = self.ns_addrs.get(ns_name) {
                delegation.addrs.push_back(addr);
                continue;
            }
            if is_in_bailiwick(ns_name, queried_zone) {
                let glue = referral.glue_for_ns(ns_name);
                if !glue.is_empty() {
                    delegation.addrs.extend(glue);
                    continue;
                }
            }
            match self.ns_addr_cache.lookup(ns_name) {
                NsAddrLookup::Addrs(addrs) => delegation.addrs.extend(addrs),
                NsAddrLookup::RecentlyFailed => {}
                NsAddrLookup::Unknown => delegation.unresolved.push_back(ns_name.clone()),
            }
        }
        delegation
    }

    /// Sends `query` to the servers of `delegation`, the one expected to answer
    /// soonest first, and returns the first response. Resolves the next
    /// unresolved NS name whenever the known addresses run out, and asks the
    /// servers that stayed silent again once nothing else is left.
    ///
    /// Each server is given the wait its past round trips call for, capped at
    /// the transport's timeout, so one silent server does not hold the query
    /// for the full timeout.
    ///
    /// Servers are taken out of `delegation` as they are tried. Every attempt,
    /// failed or not, is charged to `budget`, since each one puts a packet on the
    /// wire. NS names are resolved with one hop fewer than `hops`.
    ///
    /// While the delegation has a known address, a few of its unresolved NS
    /// names are also resolved in the background. A later query then has
    /// those servers to choose from, instead of staying with the servers that
    /// came with glue however slowly they answer.
    async fn query_delegation(
        &self,
        query: &[u8],
        delegation: &mut Delegation,
        hops: u8,
        budget: &mut QueryBudget,
    ) -> Result<Vec<u8>, IterativeResolverError> {
        let cap = self.transport.timeout;
        let mut last_err = None;
        let mut silent = Vec::new();
        let mut retries_left = SILENT_SERVER_RETRIES;
        delegation.adopt_resolved(&self.ns_addr_cache);
        if budget.fetches_targets && !delegation.addrs.is_empty() {
            self.fetch_targets(&delegation.unresolved, hops);
        }
        loop {
            if let Some(ns) = delegation.take_fastest(&self.server_rtt) {
                budget.spend_exchange()?;
                let wait = self.server_rtt.timeout(ns, cap);
                let sent = Instant::now();
                match self.transport.exchange_within(query, ns, wait).await {
                    Ok(resp) => {
                        self.server_rtt.record_reply(ns, sent.elapsed());
                        return Ok(resp);
                    }
                    Err(e) => {
                        self.server_rtt.record_failure(ns, cap);
                        // A server given less than the full timeout may only
                        // have been late; one that got the full timeout, or
                        // could not be reached, is not asked again.
                        if e.kind() == io::ErrorKind::TimedOut && wait < cap {
                            silent.push(ns);
                        }
                        last_err = Some(e);
                    }
                }
            } else if let Some(ns_name) = delegation.unresolved.pop_front() {
                if let Some(lookup_hops) = hops.checked_sub(1) {
                    let addrs = self.resolve_ns_addrs(&ns_name, lookup_hops, budget).await;
                    delegation.addrs.extend(addrs);
                }
            } else if !silent.is_empty() && retries_left > 0 {
                retries_left -= 1;
                delegation.addrs.extend(silent.drain(..));
            } else {
                break;
            }
        }
        // NS address lookups swallow their errors, so report an exhausted budget
        // here rather than as unreachable name servers.
        Err(match last_err {
            _ if budget.exhausted() => IterativeResolverError::BudgetExhausted,
            Some(e) => IterativeResolverError::AllFailed(e),
            None => IterativeResolverError::NoNameservers,
        })
    }

    /// Starts background lookups of up to [`TARGET_FETCHES_PER_USE`] of
    /// `ns_names` that no other lookup is resolving, storing what they find in
    /// the NS address cache. Each lookup runs on its own small budget, which
    /// starts no further background lookups.
    fn fetch_targets(&self, ns_names: &VecDeque<String>, hops: u8) {
        let Some(lookup_hops) = hops.checked_sub(1) else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut pending = self
            .target_fetches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let names: Vec<String> = ns_names
            .iter()
            .filter(|ns_name| !pending.contains(ns_name.as_str()))
            .take(TARGET_FETCHES_PER_USE)
            .cloned()
            .collect();
        for ns_name in names {
            pending.insert(ns_name.clone());
            let resolver = self.clone();
            runtime.spawn(async move {
                let mut budget = QueryBudget::for_target_fetch();
                resolver
                    .resolve_ns_addrs(&ns_name, lookup_hops, &mut budget)
                    .await;
                resolver
                    .target_fetches
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&ns_name);
            });
        }
    }

    /// Returns the addresses of a name server name, from the NS address cache or
    /// by resolving the name iteratively.
    ///
    /// Addresses carry port 53. Returns nothing when the name cannot be resolved,
    /// failed recently, or `budget` has no NS address lookups left. Errors are
    /// swallowed so that one failing NS never blocks others.
    async fn resolve_ns_addrs(
        &self,
        ns_name: &str,
        hops: u8,
        budget: &mut QueryBudget,
    ) -> Vec<SocketAddr> {
        match self.ns_addr_cache.lookup(ns_name) {
            NsAddrLookup::Addrs(addrs) => return addrs,
            NsAddrLookup::RecentlyFailed => return Vec::new(),
            NsAddrLookup::Unknown => {}
        }
        if hops == 0 || !budget.spend_ns_lookup() {
            return Vec::new();
        }
        match self.look_up_ns_addrs(ns_name, hops, budget).await {
            Ok((addrs, ttl)) if !addrs.is_empty() => {
                self.ns_addr_cache
                    .store_resolved(ns_name, addrs.clone(), ttl);
                addrs
            }
            // These limits belong to the client query that triggered the lookup
            // and say nothing about the name server, so the name is not marked as
            // failed for other queries.
            Err(
                IterativeResolverError::BudgetExhausted | IterativeResolverError::MaxHopsExceeded,
            ) => Vec::new(),
            _ => {
                self.ns_addr_cache.store_failure(ns_name);
                Vec::new()
            }
        }
    }

    /// Resolves both the A and the AAAA records of `ns_name`.
    ///
    /// Returns the IPv4 addresses before the IPv6 ones, all with port 53, and the
    /// smallest TTL among their records. A name server stays usable when one of
    /// the two lookups fails, so an error is returned only when both fail.
    async fn look_up_ns_addrs(
        &self,
        ns_name: &str,
        hops: u8,
        budget: &mut QueryBudget,
    ) -> Result<(Vec<SocketAddr>, Duration), IterativeResolverError> {
        let v4 = self
            .look_up_ns_records(ns_name, RecordType::A, hops, budget)
            .await;
        // A limit hit while resolving A leaves nothing to resolve AAAA with.
        if let Err(
            IterativeResolverError::BudgetExhausted | IterativeResolverError::MaxHopsExceeded,
        ) = v4
        {
            return v4;
        }
        let v6 = self
            .look_up_ns_records(ns_name, RecordType::AAAA, hops, budget)
            .await;
        match (v4, v6) {
            (Ok((mut addrs, v4_ttl)), Ok((v6_addrs, v6_ttl))) => {
                let ttl = match (addrs.is_empty(), v6_addrs.is_empty()) {
                    (false, false) => v4_ttl.min(v6_ttl),
                    (false, true) => v4_ttl,
                    (true, _) => v6_ttl,
                };
                addrs.extend(v6_addrs);
                Ok((addrs, ttl))
            }
            // An empty result says less than the other lookup's error, which may
            // be a limit the caller must not record as a failure of the name.
            (Ok(found), Err(e)) | (Err(e), Ok(found)) if found.0.is_empty() => Err(e),
            (Ok(found), Err(_)) | (Err(_), Ok(found)) => Ok(found),
            // Report a limit hit by the AAAA lookup, since the caller treats
            // limits differently from failures of the name itself.
            (
                Err(_),
                Err(
                    e @ (IterativeResolverError::BudgetExhausted
                    | IterativeResolverError::MaxHopsExceeded),
                ),
            )
            | (Err(e), Err(_)) => Err(e),
        }
    }

    /// Resolves the `qtype` (A or AAAA) records of `ns_name`.
    ///
    /// Returns the addresses with port 53 and the smallest TTL among their records.
    async fn look_up_ns_records(
        &self,
        ns_name: &str,
        qtype: RecordType,
        hops: u8,
        budget: &mut QueryBudget,
    ) -> Result<(Vec<SocketAddr>, Duration), IterativeResolverError> {
        let query =
            build_iterative_query(ns_name, qtype).ok_or(IterativeResolverError::NoNameservers)?;
        let raw = self
            .resolve_from_wire(ns_name, qtype, &query, hops, budget)
            .await?;
        let msg =
            DnsMessage::from_bytes(&raw).map_err(|_| IterativeResolverError::NoNameservers)?;

        let mut addrs = Vec::new();
        let mut ttl = u32::MAX;
        for rr in msg.answers.iter().filter(|rr| rr.record_type == qtype) {
            let ip = match (qtype, rr.rdata.len()) {
                (RecordType::A, 4) => IpAddr::V4(Ipv4Addr::new(
                    rr.rdata[0],
                    rr.rdata[1],
                    rr.rdata[2],
                    rr.rdata[3],
                )),
                (RecordType::AAAA, 16) => {
                    let octets: [u8; 16] = rr.rdata[..16].try_into().unwrap();
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
                _ => continue,
            };
            addrs.push(SocketAddr::new(ip, 53));
            ttl = ttl.min(rr.ttl);
        }
        let ttl = if addrs.is_empty() { 0 } else { ttl };
        Ok((addrs, Duration::from_secs(u64::from(ttl))))
    }

    /// Runs `resolve_iteratively` from root for a given query wire message.
    async fn resolve_from_wire(
        &self,
        qname: &str,
        qtype: RecordType,
        query: &[u8],
        hops: u8,
        budget: &mut QueryBudget,
    ) -> Result<Vec<u8>, IterativeResolverError> {
        // We pass `query` as both the query and orig_request since we don't need
        // TXID preservation for internal NS address lookups.
        self.resolve_iteratively(qname, qtype, query, hops, budget)
            .await
    }
}

impl Resolve for IterativeResolver {
    async fn forward(&self, request: &[u8]) -> super::ResolveResult {
        self.forward_inner(request)
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
    }
}

enum Classification {
    /// Answer section contains matching RRs; return to caller.
    Answer,
    /// RCODE=NXDOMAIN; return to caller.
    Nxdomain,
    /// Answer contains a CNAME; carry the chain target name.
    Cname(String),
    /// Authority section contains NS records; carry the delegated zone name.
    Referral(String),
    /// Unusable response; skip this name server.
    Error,
}

fn classify(msg: &DnsMessage, qtype: RecordType) -> Classification {
    match msg.header.response_code {
        ResponseCode::NameError => return Classification::Nxdomain,
        ResponseCode::NoError => {}
        _ => return Classification::Error,
    }

    // A direct answer: answer section has an RR of the requested type.
    if msg
        .answers
        .iter()
        .any(|rr| rr.record_type == qtype && qtype != RecordType::CNAME)
    {
        return Classification::Answer;
    }

    // CNAME in answer section when qtype is not CNAME: follow the chain.
    if qtype != RecordType::CNAME
        && let Some(cname_rr) = msg
            .answers
            .iter()
            .find(|rr| rr.record_type == RecordType::CNAME)
        && let Some(target) = Domain::from_uncompressed_wire(&cname_rr.rdata)
    {
        // Strip root label normalisation that converts "" to ".".
        let clean = if target == "." { String::new() } else { target };
        if !clean.is_empty() {
            return Classification::Cname(clean);
        }
    }

    // CNAME qtype with a direct answer.
    if qtype == RecordType::CNAME
        && msg
            .answers
            .iter()
            .any(|rr| rr.record_type == RecordType::CNAME)
    {
        return Classification::Answer;
    }

    // Referral: authority section has NS records, no answer.
    if let Some(ns_rr) = msg
        .authority
        .iter()
        .find(|rr| rr.record_type == RecordType::NS)
    {
        let zone = ns_rr.name.to_string();
        return Classification::Referral(zone);
    }

    // NODATA: RCODE=NoError, no answers, no NS referral, authoritative negative
    // for this (name, qtype) pair (RFC 2308 §2.2). Treat as a definitive answer
    // so the empty NoError response is propagated to the client.
    Classification::Answer
}

/// Builds a minimal DNS query with RD=0 (iterative) and DO=1 (DNSSEC OK via EDNS0).
///
/// Returns `None` only if the domain name is too long to encode.
pub(crate) fn build_iterative_query(qname: &str, qtype: RecordType) -> Option<Vec<u8>> {
    let domain = Domain::new(qname);
    if domain.wire_len() > 255 {
        return None;
    }

    let txid: [u8; 2] = rand::random();
    let mut buf = Vec::with_capacity(512);

    // Header: ID, flags (RD=0, all others 0), counts.
    buf.extend_from_slice(&txid);
    buf.extend_from_slice(&[0x00, 0x00]); // flags: RD=0
    buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    buf.extend_from_slice(&[0x00, 0x00]); // ANCOUNT=0
    buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT=0
    buf.extend_from_slice(&[0x00, 0x01]); // ARCOUNT=1 (EDNS OPT)

    // Question section.
    domain.write_qname_to(&mut buf);
    buf.extend_from_slice(&qtype.to_bytes());
    buf.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN

    // OPT RR for EDNS0 with DO=1.
    // NAME=root (0x00), TYPE=41, CLASS=4096 (UDP payload size),
    // TTL: upper 16 bits are extended RCODE (0), lower 16 bits are flags (DO=1 is bit 15 of low word).
    // DO bit lives in the upper byte of the low 16 bits of the TTL field.
    // TTL wire layout: [extended-rcode(1)][version(1)][flags-high(1)][flags-low(1)]
    // DO=1 means flags-high bit 7 = 1 → byte value 0x80.
    buf.push(0x00); // root NAME
    buf.extend_from_slice(&[0x00, 0x29]); // TYPE=OPT (41)
    buf.extend_from_slice(&[0x10, 0x00]); // CLASS=4096
    buf.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // TTL with DO=1
    buf.extend_from_slice(&[0x00, 0x00]); // RDLENGTH=0

    Some(buf)
}

/// Returns true iff `ns_name` is within (or equal to) `zone`.
///
/// Glue is safe to use only from servers whose zone contains the name, since
/// accepting it from anywhere else would let a server inject poisoned
/// addresses for unrelated domains into the resolver's lookup path.
///
/// Examples:
///   `ns1.example.com` in `example.com` → true
///   `ns1.example.com` in `com`         → true
///   `ns1.other.com`   in `example.com` → false
///   `any`             in `.`           → true  (root contains everything)
pub(crate) fn is_in_bailiwick(ns_name: &str, zone: &str) -> bool {
    let ns = ns_name.to_ascii_lowercase();
    let zone = zone.to_ascii_lowercase();
    // Root zone contains every name.
    if zone == "." || zone.is_empty() {
        return true;
    }
    ns == zone || ns.ends_with(&format!(".{zone}"))
}

/// Whether a referral to `child` from the servers of `parent` is a step down
/// towards `qname`: `child` lies strictly below `parent`, and `qname` lies in
/// `child`.
fn descends(parent: &str, child: &str, qname: &str) -> bool {
    let parent = parent.trim_end_matches('.');
    let child = child.trim_end_matches('.');
    let parent = if parent.is_empty() { "." } else { parent };
    !child.is_empty()
        && !child.eq_ignore_ascii_case(parent)
        && is_in_bailiwick(child, parent)
        && is_in_bailiwick(qname.trim_end_matches('.'), child)
}

/// How long the delegation in `referral` may be reused: the smallest TTL among
/// its NS records for `zone`.
fn referral_ttl(referral: &DnsMessage, zone: &str) -> Duration {
    let zone = zone.trim_end_matches('.');
    let ttl = referral
        .authority
        .iter()
        .filter(|rr| rr.record_type == RecordType::NS)
        .filter(|rr| {
            rr.name
                .to_string()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(zone)
        })
        .map(|rr| rr.ttl)
        .min()
        .unwrap_or(0);
    Duration::from_secs(u64::from(ttl))
}

/// Whether glue for `ns_name` in a referral to `delegated_zone` may be trusted.
///
/// Overwrites the TXID in `response` with the one from `orig_request`.
///
/// All iterative queries use random TXIDs internally; this restores the original
/// client TXID before returning so the client can correlate the response.
fn restore_client_txid(
    mut response: Vec<u8>,
    orig_request: &[u8],
) -> Result<Vec<u8>, IterativeResolverError> {
    if orig_request.len() < 2 || response.len() < 2 {
        return Err(IterativeResolverError::NoNameservers);
    }
    response[0] = orig_request[0];
    response[1] = orig_request[1];
    Ok(response)
}

/// Reports whether `rr` redirects a name, or is the RRSIG over such a
/// redirection: the records one hop of a CNAME chain contributes to the answer.
fn is_alias_record(rr: &DnsResourceRecord) -> bool {
    let is_alias = |rtype: RecordType| matches!(rtype, RecordType::CNAME | RecordType::DNAME);
    match rr.record_type {
        // RFC 4034 §3.1: an RRSIG's rdata opens with the type it covers.
        RecordType::RRSIG => rr
            .rdata
            .first_chunk::<2>()
            .is_some_and(|covered| is_alias(RecordType::from_u16(u16::from_be_bytes(*covered)))),
        rtype => is_alias(rtype),
    }
}

/// Answers the client's `qname`/`qtype` question with `alias_records`, one
/// hop's redirection and its signatures, ahead of the answer the redirection
/// led to in `target_wire`.
///
/// The authority section of `target_wire` is kept, because it holds the denial
/// proof when the chain ends at a name without the data; the additional
/// section is dropped. A `target_wire` that is itself a synthesized chain
/// yields the whole chain in order. Returns `None` if `target_wire` cannot be
/// parsed.
fn synthesize_cname_response(
    qname: &str,
    qtype: RecordType,
    alias_records: Vec<DnsResourceRecord>,
    target_wire: &[u8],
    orig_request: &[u8],
) -> Option<Vec<u8>> {
    let target_msg = DnsMessage::from_bytes(target_wire).ok()?;

    let mut answers = alias_records;
    answers.extend(target_msg.answers);

    let qname_domain = Domain::new(qname);
    let question = DnsQuestion {
        size: qname_domain.wire_len() + 4,
        name: qname_domain,
        record_type: qtype,
        record_class: RecordClass::IN,
    };

    let mut header = DnsHeader::new();
    header.query_response = true;
    header.response_code = target_msg.header.response_code;
    header.question_count = 1;
    header.answer_count = answers.len() as u16;
    header.authority_count = target_msg.authority.len() as u16;

    let synthesized = DnsMessage {
        header,
        questions: vec![question],
        answers,
        authority: target_msg.authority,
        additional: vec![],
    };

    restore_client_txid(synthesized.to_bytes(), orig_request).ok()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;
    use crate::dns::dns_message::{
        DnsHeader, DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType, ResponseCode,
    };

    // Serialize a DnsMessage into wire bytes.
    fn wire(msg: &DnsMessage) -> Vec<u8> {
        msg.to_bytes()
    }

    // Build a DnsMessage with the given fields.
    fn make_msg(
        rcode: ResponseCode,
        answers: Vec<DnsResourceRecord>,
        authority: Vec<DnsResourceRecord>,
        additional: Vec<DnsResourceRecord>,
    ) -> DnsMessage {
        let mut h = DnsHeader::new();
        h.query_response = true;
        h.response_code = rcode;
        h.answer_count = answers.len() as u16;
        h.authority_count = authority.len() as u16;
        h.additional_count = additional.len() as u16;
        DnsMessage {
            header: h,
            questions: vec![],
            answers,
            authority,
            additional,
        }
    }

    fn a_rr(name: &str, ip: [u8; 4]) -> DnsResourceRecord {
        DnsResourceRecord::new(
            Domain::new(name),
            RecordType::A,
            RecordClass::IN,
            300,
            ip.to_vec(),
        )
    }

    fn ns_rr(zone: &str, ns_name: &str) -> DnsResourceRecord {
        // NS RDATA: uncompressed wire encoding of ns_name.
        let rdata = Domain::new(ns_name).to_qname_full();
        DnsResourceRecord::new(
            Domain::new(zone),
            RecordType::NS,
            RecordClass::IN,
            3600,
            rdata,
        )
    }

    fn cname_rr(name: &str, target: &str) -> DnsResourceRecord {
        let rdata = Domain::new(target).to_qname_full();
        DnsResourceRecord::new(
            Domain::new(name),
            RecordType::CNAME,
            RecordClass::IN,
            300,
            rdata,
        )
    }

    #[test]
    fn build_iterative_query_sets_rd0() {
        let q = build_iterative_query("example.com", RecordType::A).unwrap();
        // byte 2 = flags high byte: QR=0 Opcode=0 AA=0 TC=0 RD=0 RA=0 ...
        // RD is bit 0 of byte 2 (0-indexed from MSB).
        assert_eq!(q[2] & 0x01, 0, "RD bit must be 0 for iterative queries");
    }

    #[test]
    fn build_iterative_query_sets_do1() {
        let q = build_iterative_query("example.com", RecordType::A).unwrap();
        // OPT RR starts after: 12 (header) + question_wire_len + 1 (root NAME) + 8 (TYPE+CLASS+TTL-3bytes)
        // Find OPT by scanning for TYPE=41 (0x0029).
        let opt_type_pos = q.windows(2).position(|w| w == [0x00, 0x29]);
        assert!(opt_type_pos.is_some(), "OPT RR not found");
        // TTL of OPT: 4 bytes starting at opt_type_pos + 4 (skip TYPE + CLASS).
        let ttl_start = opt_type_pos.unwrap() + 4;
        assert!(ttl_start + 4 <= q.len(), "message too short for OPT TTL");
        // DO bit is bit 15 of the lower 16 bits of TTL, which is byte ttl_start+2 bit 7.
        assert_ne!(
            q[ttl_start + 2] & 0x80,
            0,
            "DO bit must be set in OPT TTL flags"
        );
    }

    #[test]
    fn build_iterative_query_arcount_is_one() {
        let q = build_iterative_query("example.com", RecordType::A).unwrap();
        let arcount = u16::from_be_bytes([q[10], q[11]]);
        assert_eq!(arcount, 1, "ARCOUNT must be 1 for the EDNS OPT record");
    }

    #[test]
    fn authority_ns_names_uncompressed() {
        let msg = make_msg(
            ResponseCode::NoError,
            vec![],
            vec![ns_rr("example.com", "ns1.example.com")],
            vec![],
        );
        let raw = wire(&msg);
        let names = msg.authority_ns_names(&raw);
        assert_eq!(names, vec!["ns1.example.com"]);
    }

    #[test]
    fn authority_ns_names_multiple() {
        let msg = make_msg(
            ResponseCode::NoError,
            vec![],
            vec![
                ns_rr("example.com", "ns1.example.com"),
                ns_rr("example.com", "ns2.example.com"),
            ],
            vec![],
        );
        let raw = wire(&msg);
        let names = msg.authority_ns_names(&raw);
        assert_eq!(names, vec!["ns1.example.com", "ns2.example.com"]);
    }

    #[test]
    fn glue_for_ns_returns_ipv4_addrs() {
        let ns_ip = [192u8, 0, 2, 1];
        let msg = make_msg(
            ResponseCode::NoError,
            vec![],
            vec![ns_rr("example.com", "ns1.example.com")],
            vec![a_rr("ns1.example.com", ns_ip)],
        );
        let addrs = msg.glue_for_ns("ns1.example.com");
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53)
        );
    }

    #[test]
    fn glue_for_ns_ignores_non_matching_names() {
        let msg = make_msg(
            ResponseCode::NoError,
            vec![],
            vec![ns_rr("example.com", "ns1.example.com")],
            // This is for a different name; must not be returned.
            vec![a_rr("ns2.example.com", [10, 0, 0, 1])],
        );
        let addrs = msg.glue_for_ns("ns1.example.com");
        assert!(addrs.is_empty());
    }

    #[test]
    fn in_bailiwick_subdomain() {
        assert!(is_in_bailiwick("ns1.example.com", "example.com"));
    }

    #[test]
    fn in_bailiwick_exact_match() {
        assert!(is_in_bailiwick("example.com", "example.com"));
    }

    #[test]
    fn in_bailiwick_root_contains_all() {
        assert!(is_in_bailiwick("ns1.other.com", "."));
    }

    #[test]
    fn out_of_bailiwick_sibling() {
        assert!(!is_in_bailiwick("ns1.other.com", "example.com"));
    }

    #[test]
    fn out_of_bailiwick_parent_prefix_not_suffix() {
        // "evilexample.com" must not match "example.com".
        assert!(!is_in_bailiwick("evilexample.com", "example.com"));
    }

    #[test]
    fn classify_answer_when_matching_rr_in_answer() {
        let msg = make_msg(
            ResponseCode::NoError,
            vec![a_rr("example.com", [1, 2, 3, 4])],
            vec![],
            vec![],
        );
        assert!(matches!(
            classify(&msg, RecordType::A),
            Classification::Answer
        ));
    }

    #[test]
    fn classify_nxdomain() {
        let msg = make_msg(ResponseCode::NameError, vec![], vec![], vec![]);
        assert!(matches!(
            classify(&msg, RecordType::A),
            Classification::Nxdomain
        ));
    }

    #[test]
    fn classify_cname_when_cname_in_answer_and_qtype_is_a() {
        let msg = make_msg(
            ResponseCode::NoError,
            vec![cname_rr("www.example.com", "example.com")],
            vec![],
            vec![],
        );
        assert!(
            matches!(classify(&msg, RecordType::A), Classification::Cname(t) if t == "example.com")
        );
    }

    #[test]
    fn classify_referral_when_ns_in_authority() {
        let msg = make_msg(
            ResponseCode::NoError,
            vec![],
            vec![ns_rr("example.com", "ns1.example.com")],
            vec![],
        );
        assert!(
            matches!(classify(&msg, RecordType::A), Classification::Referral(z) if z == "example.com")
        );
    }

    #[test]
    fn alias_records_include_their_signatures_only() {
        let rrsig = |covered: RecordType| {
            let mut rdata = covered.to_bytes().to_vec();
            rdata.extend_from_slice(&[0; 16]);
            DnsResourceRecord::new(
                Domain::new("www.example.com"),
                RecordType::RRSIG,
                RecordClass::IN,
                300,
                rdata,
            )
        };
        assert!(is_alias_record(&cname_rr(
            "www.example.com",
            "cdn.example.net"
        )));
        assert!(is_alias_record(&rrsig(RecordType::CNAME)));
        assert!(is_alias_record(&rrsig(RecordType::DNAME)));
        assert!(!is_alias_record(&rrsig(RecordType::A)));
        assert!(!is_alias_record(&a_rr("www.example.com", [192, 0, 2, 1])));
    }

    #[test]
    fn classify_error_on_servfail() {
        let msg = make_msg(ResponseCode::ServerFailure, vec![], vec![], vec![]);
        assert!(matches!(
            classify(&msg, RecordType::A),
            Classification::Error
        ));
    }

    #[test]
    fn glue_out_of_bailiwick_is_ignored_below_root() {
        // A referral from "example.com" to "ns1.other.com" (out-of-bailiwick).
        // The additional section contains a poisoned A record for "ns1.other.com".
        // When the example.com servers send it, is_in_bailiwick must return
        // false, so this glue is never used.
        let delegated_zone = "example.com";
        let ns_name = "ns1.other.com";

        assert!(
            !is_in_bailiwick(ns_name, delegated_zone),
            "ns1.other.com must be out-of-bailiwick for example.com"
        );

        // Even if extract_glue were called, name matching must prevent confusion.
        let msg = make_msg(
            ResponseCode::NoError,
            vec![],
            vec![ns_rr("example.com", ns_name)],
            vec![a_rr(ns_name, [10, 0, 0, 99])],
        );
        // Even without the bailiwick guard, glue_for_ns would find the address by name.
        // This confirms that is_in_bailiwick is the security boundary, not glue_for_ns.
        let poison_addrs = msg.glue_for_ns(ns_name);
        assert!(
            !poison_addrs.is_empty(),
            "poison glue is present in additional"
        );
    }

    #[test]
    fn glue_is_trusted_for_names_inside_the_referring_zone() {
        let resolver = IterativeResolver::default();
        let ns_name = "ns1.other.test".to_string();
        let msg = make_msg(
            ResponseCode::NoError,
            vec![],
            vec![ns_rr("example.test", &ns_name)],
            vec![a_rr(&ns_name, [192, 0, 2, 53])],
        );

        let from_parent = resolver.delegation(std::slice::from_ref(&ns_name), &msg, "test");
        assert_eq!(
            Vec::from(from_parent.addrs),
            vec!["192.0.2.53:53".parse::<SocketAddr>().unwrap()]
        );

        let from_sibling =
            resolver.delegation(std::slice::from_ref(&ns_name), &msg, "example.test");
        assert!(from_sibling.addrs.is_empty());
        assert_eq!(Vec::from(from_sibling.unresolved), vec![ns_name]);
    }

    #[test]
    fn restore_client_txid_copies_request_txid_into_response() {
        let request = vec![0xAB, 0xCD, 0x00, 0x00];
        let response = vec![0x00, 0x00, 0x81, 0x80];
        let patched = restore_client_txid(response, &request).unwrap();
        assert_eq!(&patched[0..2], &[0xAB, 0xCD]);
    }

    #[test]
    fn descends_accepts_a_step_down_towards_qname() {
        assert!(descends(".", "com.", "www.example.com"));
        assert!(descends("com", "example.com", "www.example.com."));
        assert!(descends("com", "example.com", "example.com"));
    }

    #[test]
    fn descends_rejects_referrals_up_sideways_or_away_from_qname() {
        // Upward or same-level: a server must not re-delegate its own parent.
        assert!(!descends("example.com", "com", "www.example.com"));
        assert!(!descends("example.com", "example.com", "www.example.com"));
        // Sideways: a zone outside the one asked.
        assert!(!descends("example.com", "other.net", "www.example.com"));
        // A zone that does not contain the name being resolved.
        assert!(!descends("com", "other.com", "www.example.com"));
    }

    #[test]
    fn referral_ttl_takes_the_smallest_ns_ttl_of_the_zone() {
        let mut short = ns_rr("example.com", "ns2.example.com");
        short.ttl = 60;
        let mut unrelated = ns_rr("other.com", "ns1.other.com");
        unrelated.ttl = 5;
        let msg = make_msg(
            ResponseCode::NoError,
            vec![],
            vec![ns_rr("example.com", "ns1.example.com"), short, unrelated],
            vec![],
        );
        assert_eq!(referral_ttl(&msg, "example.com."), Duration::from_secs(60));
    }

    /// Runs a name server on a loopback port that answers each query with what
    /// `respond` builds from it and the number of queries it has received so
    /// far, counting this one.
    async fn spawn_server(
        respond: impl Fn(&DnsMessage, usize) -> DnsMessage + Send + 'static,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(query) = DnsMessage::from_bytes(&buf[..n]) else {
                    continue;
                };
                let nth = seen.fetch_add(1, Ordering::SeqCst) + 1;
                let mut reply = respond(&query, nth);
                reply.header.id = query.header.id;
                reply.header.question_count = query.questions.len() as u16;
                reply.questions = query.questions.clone();
                let _ = sock.send_to(&reply.to_bytes(), peer).await;
            }
        });
        (addr, count)
    }

    fn referral_to_example_test() -> DnsMessage {
        make_msg(
            ResponseCode::NoError,
            vec![],
            vec![ns_rr("example.test", "ns1.example.test")],
            vec![],
        )
    }

    fn answer_for(query: &DnsMessage) -> DnsMessage {
        let name = query.questions[0].name.to_string();
        make_msg(
            ResponseCode::NoError,
            vec![a_rr(&name, [192, 0, 2, 1])],
            vec![],
            vec![],
        )
    }

    async fn resolve(resolver: &IterativeResolver, id: u16, name: &str) -> Option<DnsMessage> {
        let query = DnsMessage::query(id, name, RecordType::A).to_bytes();
        let raw = resolver.forward_inner(&query).await.ok()?;
        DnsMessage::from_bytes(&raw).ok()
    }

    #[tokio::test]
    async fn later_queries_start_at_the_cached_delegation() {
        use std::sync::atomic::Ordering;
        let (root, root_queries) = spawn_server(|_, _| referral_to_example_test()).await;
        let (leaf, leaf_queries) = spawn_server(|q, _| answer_for(q)).await;
        let resolver = IterativeResolver::default()
            .with_root_hints(vec![root])
            .with_ns_addrs([("ns1.example.test", leaf)]);

        for (id, name) in [
            (1, "a.example.test"),
            (2, "b.example.test"),
            (3, "c.example.test"),
        ] {
            let msg = resolve(&resolver, id, name).await.expect("answer");
            assert_eq!(msg.answers.len(), 1, "{name}");
        }

        assert_eq!(root_queries.load(Ordering::SeqCst), 1);
        assert_eq!(leaf_queries.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn glue_less_name_servers_are_resolved_in_the_background() {
        let (root, _) = spawn_server(|q, _| {
            let question = &q.questions[0];
            if question.name.to_string().starts_with("ns2.other.test") {
                let answers = if question.record_type == RecordType::A {
                    vec![a_rr("ns2.other.test", [192, 0, 2, 53])]
                } else {
                    vec![]
                };
                make_msg(ResponseCode::NoError, answers, vec![], vec![])
            } else {
                make_msg(
                    ResponseCode::NoError,
                    vec![],
                    vec![
                        ns_rr("example.test", "ns1.example.test"),
                        ns_rr("example.test", "ns2.other.test"),
                    ],
                    vec![],
                )
            }
        })
        .await;
        let (leaf, _) = spawn_server(|q, _| answer_for(q)).await;
        let resolver = IterativeResolver::default()
            .with_root_hints(vec![root])
            .with_ns_addrs([("ns1.example.test", leaf)]);

        assert!(resolve(&resolver, 1, "a.example.test").await.is_some());
        // The query was answered by the pinned server without waiting for the
        // glue-less name, whose lookup finishes on its own.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !resolver.target_fetches.lock().unwrap().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let ns2: SocketAddr = "192.0.2.53:53".parse().unwrap();
        assert!(matches!(
            resolver.ns_addr_cache.lookup("ns2.other.test"),
            NsAddrLookup::Addrs(addrs) if addrs == vec![ns2]
        ));
        let mut delegation =
            Delegation::from(resolver.delegations.closest("x.example.test").unwrap());
        delegation.adopt_resolved(&resolver.ns_addr_cache);
        assert!(delegation.addrs.contains(&ns2));
        assert!(delegation.unresolved.is_empty());
    }

    #[tokio::test]
    async fn ds_query_for_a_cached_zone_goes_to_the_parent_servers() {
        use std::sync::atomic::Ordering;
        let (root, root_queries) = spawn_server(|q, _| {
            if q.questions[0].record_type == RecordType::DS {
                let ds = DnsResourceRecord::new(
                    Domain::new("example.test"),
                    RecordType::DS,
                    RecordClass::IN,
                    300,
                    vec![0, 1, 13, 2],
                );
                make_msg(ResponseCode::NoError, vec![ds], vec![], vec![])
            } else {
                referral_to_example_test()
            }
        })
        .await;
        let (leaf, leaf_queries) = spawn_server(|q, _| answer_for(q)).await;
        let resolver = IterativeResolver::default()
            .with_root_hints(vec![root])
            .with_ns_addrs([("ns1.example.test", leaf)]);
        assert!(resolve(&resolver, 1, "a.example.test").await.is_some());

        let query = DnsMessage::query(2, "example.test", RecordType::DS).to_bytes();
        let raw = resolver.forward_inner(&query).await.expect("answer");
        let msg = DnsMessage::from_bytes(&raw).unwrap();

        assert_eq!(msg.answers[0].record_type, RecordType::DS);
        assert_eq!(root_queries.load(Ordering::SeqCst), 2);
        assert_eq!(leaf_queries.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn silent_server_is_skipped_quickly_and_then_asked_last() {
        use std::sync::atomic::Ordering;
        let (root, _) = spawn_server(|_, _| {
            make_msg(
                ResponseCode::NoError,
                vec![],
                vec![
                    ns_rr("example.test", "ns1.example.test"),
                    ns_rr("example.test", "ns2.example.test"),
                ],
                vec![],
            )
        })
        .await;
        // Bound but never read, as a server that drops every query.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (leaf, leaf_queries) = spawn_server(|q, _| answer_for(q)).await;
        let resolver = IterativeResolver::default()
            .with_root_hints(vec![root])
            .with_ns_addrs([
                ("ns1.example.test", silent.local_addr().unwrap()),
                ("ns2.example.test", leaf),
            ]);

        let started = Instant::now();
        assert!(resolve(&resolver, 1, "a.example.test").await.is_some());
        assert!(started.elapsed() < Duration::from_secs(1));

        let started = Instant::now();
        assert!(resolve(&resolver, 2, "b.example.test").await.is_some());
        assert!(started.elapsed() < Duration::from_millis(100));
        assert_eq!(leaf_queries.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cached_delegation_whose_servers_fail_is_walked_again_from_root() {
        use std::sync::atomic::Ordering;
        let (root, root_queries) = spawn_server(|_, _| referral_to_example_test()).await;
        // Answers the first resolution only, then refuses, as a server that
        // stopped serving the zone would.
        let (leaf, _) = spawn_server(|q, nth| {
            if nth == 1 {
                answer_for(q)
            } else {
                make_msg(ResponseCode::Refused, vec![], vec![], vec![])
            }
        })
        .await;
        let resolver = IterativeResolver::default()
            .with_root_hints(vec![root])
            .with_ns_addrs([("ns1.example.test", leaf)]);

        assert!(resolve(&resolver, 1, "a.example.test").await.is_some());
        assert_eq!(root_queries.load(Ordering::SeqCst), 1);

        assert!(resolve(&resolver, 2, "b.example.test").await.is_none());
        assert_eq!(root_queries.load(Ordering::SeqCst), 2);
    }
}
