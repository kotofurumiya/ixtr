//! A counter/gauge/histogram store recorded through cloned `MetricsHandle`s
//! and read through a lock-free snapshot, so recording a metric never
//! contends with a concurrent HTTP scrape.
//!
//! Recording is a relaxed atomic add on hot paths that see every query.
//! Each push-type series keeps one cache-line-sized cell per stripe, and
//! each thread writes to its own stripe, so cores recording the same
//! series do not bounce one cache line between them. A thread finds a
//! series through its own cache keyed by the addresses of the static
//! descriptor and attribute list, and takes the registry lock only the
//! first time it records to that series.
//!
//! A background timer sums the stripes into a `DoubleBuffer` snapshot on a
//! fixed interval rather than per observation, since scrapers only need a
//! recent-enough snapshot.
//!
//! The data model mirrors OpenTelemetry (key-value attributes, descriptors
//! carrying name/unit/description, push vs. observable instruments, a
//! process-wide `Resource`) without depending on the `opentelemetry`
//! crate. Attribute keys and values are `&'static str` so a high-cardinality
//! value (client IP, qname) cannot be passed as an attribute without an
//! explicit `Box::leak`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinHandle;

use super::container::{DoubleBuffer, Replace};

/// How often the background task republishes its live state into the
/// snapshot `HttpApi`/other readers observe.
const PUBLISH_INTERVAL: Duration = Duration::from_secs(1);

/// Number of cells each push-type counter and histogram is split into.
/// Threads are spread over the stripes round-robin, so up to this many
/// threads record to the same series without sharing a cache line.
const STRIPES: usize = 16;

/// Slots in one histogram stripe: the finite buckets, the `+Inf` bucket,
/// and the running sum, all in one 128-byte cache line.
const HISTOGRAM_ROW: usize = 16;

/// Index of the running sum (as `f64` bits) in a histogram stripe.
const HISTOGRAM_SUM_SLOT: usize = HISTOGRAM_ROW - 1;

/// Most finite bounds a [`HistogramDescriptor`] may declare, so its bucket
/// counts and sum fit in one stripe.
pub const MAX_HISTOGRAM_BUCKETS: usize = HISTOGRAM_ROW - 2;

/// A key-value attribute list attached to one observation.
///
/// Keys and values are `&'static str` so a per-request value (client IP,
/// qname, connection id) cannot be passed without an explicit, conspicuous
/// `Box::leak`. Values bounded by operator action rather than request
/// volume (e.g. a zone name) may still leak-and-intern once.
pub type MetricAttributes = &'static [(&'static str, &'static str)];

/// Static identity of a counter or gauge: name, unit, and human-readable
/// purpose. See [`HistogramDescriptor`] for the histogram equivalent.
///
/// `name` is dot-namespaced with no unit suffix (OTel convention, e.g.
/// `dns.query.duration` not `dns_query_duration_seconds`); `unit` is a
/// short UCUM-style code (`"1"`, `"s"`, `"By"`). Prometheus rendering
/// synthesizes the `_total`/`_seconds`-style suffixes from these.
pub struct MetricDescriptor {
    pub name: &'static str,
    pub unit: &'static str,
    pub description: &'static str,
}

/// Static identity of a histogram, including its bucket boundaries.
///
/// A separate type from [`MetricDescriptor`] rather than an
/// `Option<&[f64]>` field, since having buckets is a defining property of
/// the histogram instrument kind. Callers pass a reference to a `static`
/// instance, so a histogram name can only ever have one set of bucket
/// boundaries in the whole codebase.
pub struct HistogramDescriptor {
    pub name: &'static str,
    pub unit: &'static str,
    pub description: &'static str,
    /// Finite bucket upper bounds, ascending, at most
    /// [`MAX_HISTOGRAM_BUCKETS`] of them. Must not include `f64::INFINITY`;
    /// the catch-all bucket above the last bound is implicit.
    pub buckets: &'static [f64],
}

/// Attributes describing the process as a whole (service name, version),
/// held once per snapshot rather than repeated on every metric.
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize)]
pub struct Resource {
    pub attributes: &'static [(&'static str, &'static str)],
}

/// This process's `Resource`, attached to every published snapshot.
static RESOURCE: Resource = Resource {
    attributes: &[
        ("service.name", "ixtr"),
        ("service.version", env!("CARGO_PKG_VERSION")),
    ],
};

/// A callback invoked at each publish tick to read the current value of an
/// observable (pull-type) gauge. See [`MetricsHandle::register_observable_gauge`].
type ObservableGaugeCallback = Box<dyn Fn() -> f64 + Send + Sync>;

/// A callback invoked at each publish tick to read the current cumulative
/// value of an observable (pull-type) counter. See
/// [`MetricsHandle::register_observable_counter`].
type ObservableCounterCallback = Box<dyn Fn() -> u64 + Send + Sync>;

/// Keeps a stripe on its own cache line. 128 bytes covers the adjacent-line
/// prefetch on x86 and the line size on Apple silicon.
#[repr(align(128))]
struct CacheLine<T>(T);

static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// The stripe this thread records to, assigned on its first recording.
    static STRIPE: usize = NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) % STRIPES;
}

fn current_stripe() -> usize {
    STRIPE.with(|stripe| *stripe)
}

/// Live state of one push-type counter series.
struct CounterSeries {
    unit: &'static str,
    cells: Box<[CacheLine<AtomicU64>]>,
}

impl CounterSeries {
    fn new(unit: &'static str) -> Self {
        Self {
            unit,
            cells: (0..STRIPES).map(|_| CacheLine(AtomicU64::new(0))).collect(),
        }
    }

    fn add(&self, delta: u64) {
        self.cells[current_stripe()]
            .0
            .fetch_add(delta, Ordering::Relaxed);
    }

    fn value(&self) -> u64 {
        self.cells
            .iter()
            .map(|cell| cell.0.load(Ordering::Relaxed))
            .sum()
    }
}

/// Live state of one push-type gauge series. A gauge is a last-write-wins
/// value, so it has no stripes to sum.
struct GaugeSeries {
    unit: &'static str,
    bits: AtomicU64,
}

/// Live state of one histogram series (a name + attribute combination).
///
/// Each stripe holds one count per finite bucket, then the implicit `+Inf`
/// catch-all, and the running sum in its last slot. The series total is the
/// sum of the bucket counts rather than a separate counter, so a snapshot
/// taken mid-observation can never report more observations in the buckets
/// than in the total.
struct HistogramSeries {
    buckets: &'static [f64],
    unit: &'static str,
    rows: Box<[CacheLine<[AtomicU64; HISTOGRAM_ROW]>]>,
}

impl HistogramSeries {
    /// Panics when `descriptor` declares more than
    /// [`MAX_HISTOGRAM_BUCKETS`] bounds.
    fn new(descriptor: &'static HistogramDescriptor) -> Self {
        assert!(
            descriptor.buckets.len() <= MAX_HISTOGRAM_BUCKETS,
            "histogram {} declares {} buckets, more than the {MAX_HISTOGRAM_BUCKETS} a stripe holds",
            descriptor.name,
            descriptor.buckets.len(),
        );
        Self {
            buckets: descriptor.buckets,
            unit: descriptor.unit,
            rows: (0..STRIPES)
                .map(|_| CacheLine(std::array::from_fn(|_| AtomicU64::new(0))))
                .collect(),
        }
    }

    fn observe(&self, value: f64) {
        let row = &self.rows[current_stripe()].0;
        // No match means value exceeds every finite bound; it belongs in
        // the implicit +Inf catch-all right after the finite buckets.
        let bucket = self
            .buckets
            .iter()
            .position(|&bound| value <= bound)
            .unwrap_or(self.buckets.len());
        row[bucket].fetch_add(1, Ordering::Relaxed);
        // Only threads sharing this stripe compete here, so the retry loop
        // almost never runs twice.
        let _ = row[HISTOGRAM_SUM_SLOT].try_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
            Some((f64::from_bits(bits) + value).to_bits())
        });
    }

    /// Sums the stripes into one published point.
    ///
    /// `buckets` holds cumulative ("observations <= bound") counts for the
    /// finite bounds only, matching Prometheus histogram semantics: the
    /// `+Inf` bucket's cumulative count is always the total, which the point
    /// carries as `count`.
    fn point(&self, name: &'static str, attributes: MetricAttributes) -> HistogramPoint {
        let mut counts = vec![0u64; self.buckets.len() + 1];
        let mut sum = 0.0;
        for row in &self.rows {
            for (total, slot) in counts.iter_mut().zip(&row.0) {
                *total += slot.load(Ordering::Relaxed);
            }
            sum += f64::from_bits(row.0[HISTOGRAM_SUM_SLOT].load(Ordering::Relaxed));
        }
        let mut cumulative = 0u64;
        let buckets = self
            .buckets
            .iter()
            .zip(&counts)
            .map(|(&bound, &count)| {
                cumulative += count;
                (bound, cumulative)
            })
            .collect();
        HistogramPoint {
            name,
            unit: self.unit,
            attributes,
            buckets,
            sum,
            count: counts.iter().sum(),
        }
    }
}

/// One published counter series: a name, its attributes, and current value.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct CounterPoint {
    pub name: &'static str,
    pub unit: &'static str,
    pub attributes: MetricAttributes,
    pub value: u64,
}

/// One published gauge series: a name, its attributes, and current value.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct GaugePoint {
    pub name: &'static str,
    pub unit: &'static str,
    pub attributes: MetricAttributes,
    pub value: f64,
}

/// One published histogram series: `buckets` holds `(upper_bound,
/// cumulative_count)` pairs in ascending bound order, covering only finite
/// bounds so every entry stays a plain JSON number. The implicit `+Inf`
/// bucket's cumulative count is always `count`, the field below.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HistogramPoint {
    pub name: &'static str,
    pub unit: &'static str,
    pub attributes: MetricAttributes,
    pub buckets: Vec<(f64, u64)>,
    pub sum: f64,
    pub count: u64,
}

/// A point-in-time copy of every metric a `MetricsRegistry` has recorded,
/// as of its last publish. Each `Vec` is always sorted by `(name,
/// attributes)`, so exposition output (and tests asserting on it) does
/// not depend on `HashMap`'s unspecified iteration order.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct MetricsSnapshot {
    pub resource: Resource,
    pub counters: Vec<CounterPoint>,
    pub gauges: Vec<GaugePoint>,
    pub histograms: Vec<HistogramPoint>,
}

/// Renders `attributes` as Prometheus label syntax, e.g. `{transport="udp"}`,
/// or an empty string when there are no attributes. Dots in keys are
/// replaced with underscores, matching Prometheus's identifier grammar.
fn prometheus_labels(attributes: MetricAttributes) -> String {
    if attributes.is_empty() {
        return String::new();
    }
    let mut out = String::from("{");
    for (i, (key, value)) in attributes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}=\"{value}\"", key.replace('.', "_"));
    }
    out.push('}');
    out
}

/// Converts a dot-namespaced descriptor name to Prometheus's underscore
/// convention, e.g. `dns.query.count` -> `dns_query_count`.
fn prometheus_base_name(name: &str) -> String {
    name.replace('.', "_")
}

/// The Prometheus name suffix conventionally implied by a unit, e.g.
/// seconds-denominated metrics end in `_seconds`. Units with no
/// established suffix convention contribute nothing.
fn prometheus_unit_suffix(unit: &str) -> &'static str {
    match unit {
        "s" => "_seconds",
        "By" => "_bytes",
        _ => "",
    }
}

impl MetricsSnapshot {
    /// Renders this snapshot in Prometheus's text exposition format.
    ///
    /// <https://github.com/prometheus/docs/blob/main/docs/instrumenting/exposition_formats.md>
    pub fn to_prometheus_text(&self) -> String {
        let mut out = String::new();

        // Prometheus has no Resource concept; bridge it the way OTel's
        // Prometheus exporter does, as a value-1 gauge carrying the
        // attributes as labels.
        let _ = writeln!(out, "# TYPE target_info gauge");
        let _ = writeln!(
            out,
            "target_info{} 1",
            prometheus_labels(self.resource.attributes)
        );

        let mut last_name = None;
        for point in &self.counters {
            let full_name = format!(
                "{}{}_total",
                prometheus_base_name(point.name),
                prometheus_unit_suffix(point.unit)
            );
            if last_name != Some(point.name) {
                let _ = writeln!(out, "# TYPE {full_name} counter");
                last_name = Some(point.name);
            }
            let _ = writeln!(
                out,
                "{full_name}{} {}",
                prometheus_labels(point.attributes),
                point.value
            );
        }

        let mut last_name = None;
        for point in &self.gauges {
            let full_name = format!(
                "{}{}",
                prometheus_base_name(point.name),
                prometheus_unit_suffix(point.unit)
            );
            if last_name != Some(point.name) {
                let _ = writeln!(out, "# TYPE {full_name} gauge");
                last_name = Some(point.name);
            }
            let _ = writeln!(
                out,
                "{full_name}{} {}",
                prometheus_labels(point.attributes),
                point.value
            );
        }

        let mut last_name = None;
        for point in &self.histograms {
            let full_name = format!(
                "{}{}",
                prometheus_base_name(point.name),
                prometheus_unit_suffix(point.unit)
            );
            if last_name != Some(point.name) {
                let _ = writeln!(out, "# TYPE {full_name} histogram");
                last_name = Some(point.name);
            }
            let labels = prometheus_labels(point.attributes);
            // A bucket line needs "le" folded into the label set, not
            // appended after it: `{a="b",le="..."}`, never two adjacent
            // `{...}` groups.
            let bucket_labels = |le: &str| {
                if labels.is_empty() {
                    format!("{{le=\"{le}\"}}")
                } else {
                    format!("{},le=\"{le}\"}}", &labels[..labels.len() - 1])
                }
            };
            for (bound, count) in &point.buckets {
                let _ = writeln!(
                    out,
                    "{full_name}_bucket{} {count}",
                    bucket_labels(&bound.to_string())
                );
            }
            // The `+Inf` bucket is required by the Prometheus histogram
            // format but omitted from `point.buckets`: its count always
            // equals the series total, so it is rendered from `point.count`
            // directly instead of a redundant stored entry.
            let _ = writeln!(
                out,
                "{full_name}_bucket{} {}",
                bucket_labels("+Inf"),
                point.count
            );
            let _ = writeln!(out, "{full_name}_sum{labels} {}", point.sum);
            let _ = writeln!(out, "{full_name}_count{labels} {}", point.count);
        }

        out
    }
}

/// Every series a registry has seen, keyed by name and attribute contents.
///
/// Only touched when a thread records to a series for the first time, at
/// registration, and at each publish, never per observation.
#[derive(Default)]
struct SeriesTable {
    counters: HashMap<(&'static str, MetricAttributes), Arc<CounterSeries>>,
    gauges: HashMap<(&'static str, MetricAttributes), Arc<GaugeSeries>>,
    histograms: HashMap<(&'static str, MetricAttributes), Arc<HistogramSeries>>,
    observable_gauges: Vec<(
        &'static MetricDescriptor,
        MetricAttributes,
        ObservableGaugeCallback,
    )>,
    observable_counters: Vec<(
        &'static MetricDescriptor,
        MetricAttributes,
        ObservableCounterCallback,
    )>,
}

impl SeriesTable {
    fn counter(
        &mut self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
    ) -> &Arc<CounterSeries> {
        self.counters
            .entry((descriptor.name, attributes))
            .or_insert_with(|| Arc::new(CounterSeries::new(descriptor.unit)))
    }

    fn gauge(
        &mut self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
    ) -> &Arc<GaugeSeries> {
        self.gauges
            .entry((descriptor.name, attributes))
            .or_insert_with(|| {
                Arc::new(GaugeSeries {
                    unit: descriptor.unit,
                    bits: AtomicU64::new(0.0f64.to_bits()),
                })
            })
    }

    fn histogram(
        &mut self,
        descriptor: &'static HistogramDescriptor,
        attributes: MetricAttributes,
    ) -> &Arc<HistogramSeries> {
        self.histograms
            .entry((descriptor.name, attributes))
            .or_insert_with(|| Arc::new(HistogramSeries::new(descriptor)))
    }

    /// Reads every series into a snapshot, each list sorted by
    /// `(name, attributes)`.
    fn snapshot(&self) -> MetricsSnapshot {
        let mut counters: Vec<CounterPoint> = self
            .counters
            .iter()
            .map(|(&(name, attributes), series)| CounterPoint {
                name,
                unit: series.unit,
                attributes,
                value: series.value(),
            })
            .chain(
                self.observable_counters
                    .iter()
                    .map(|(descriptor, attributes, callback)| CounterPoint {
                        name: descriptor.name,
                        unit: descriptor.unit,
                        attributes,
                        value: callback(),
                    }),
            )
            .collect();
        counters.sort_unstable_by_key(|p| (p.name, p.attributes));

        let mut gauges: Vec<GaugePoint> = self
            .gauges
            .iter()
            .map(|(&(name, attributes), series)| GaugePoint {
                name,
                unit: series.unit,
                attributes,
                value: f64::from_bits(series.bits.load(Ordering::Relaxed)),
            })
            .chain(
                self.observable_gauges
                    .iter()
                    .map(|(descriptor, attributes, callback)| GaugePoint {
                        name: descriptor.name,
                        unit: descriptor.unit,
                        attributes,
                        value: callback(),
                    }),
            )
            .collect();
        gauges.sort_unstable_by_key(|p| (p.name, p.attributes));

        let mut histograms: Vec<HistogramPoint> = self
            .histograms
            .iter()
            .map(|(&(name, attributes), series)| series.point(name, attributes))
            .collect();
        histograms.sort_unstable_by_key(|p| (p.name, p.attributes));

        MetricsSnapshot {
            resource: RESOURCE,
            counters,
            gauges,
            histograms,
        }
    }
}

/// The state one `MetricsRegistry` shares with all of its handles.
struct Shared {
    /// Distinguishes this registry's entries in the per-thread series cache
    /// from those of registries created earlier on the same thread.
    id: u64,
    table: Mutex<SeriesTable>,
    snapshot: DoubleBuffer<MetricsSnapshot>,
}

impl Shared {
    fn table(&self) -> std::sync::MutexGuard<'_, SeriesTable> {
        // Every table update is a single insert, so a panic elsewhere while
        // the lock was held cannot leave the table half-updated.
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn publish(&self) {
        let snapshot = self.table().snapshot();
        self.snapshot.write(Replace(snapshot));
    }
}

static NEXT_REGISTRY_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SeriesKind {
    Counter,
    Gauge,
    Histogram,
}

/// Identifies a series by the addresses of its static descriptor and
/// attribute list. Two call sites that spell the same attributes in
/// different statics get two keys, and both resolve to the one series the
/// registry's table holds for those contents.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SeriesKey {
    registry: u64,
    kind: SeriesKind,
    descriptor: usize,
    attributes: usize,
    attributes_len: usize,
}

enum SeriesRef {
    Counter(Arc<CounterSeries>),
    Gauge(Arc<GaugeSeries>),
    Histogram(Arc<HistogramSeries>),
}

/// Hashes the per-thread cache keys, which are already distinct machine
/// words. SipHash on these would cost more than the atomic add it guards.
#[derive(Default)]
struct WordHasher(u64);

impl Hasher for WordHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }

    fn write_u64(&mut self, word: u64) {
        // The multiply-rotate mix of rustc's FxHasher.
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    fn write_usize(&mut self, word: usize) {
        self.write_u64(word as u64);
    }
}

thread_local! {
    /// Series this thread has recorded to, so a recording skips the
    /// registry lock after the first one per series.
    static SERIES_CACHE: RefCell<HashMap<SeriesKey, SeriesRef, BuildHasherDefault<WordHasher>>> =
        RefCell::default();
}

/// A cheap, cloneable handle for recording metrics and reading the latest
/// published snapshot.
///
/// Recording methods are synchronous and wait on nothing: after a thread's
/// first observation of a series, each one is a relaxed atomic update.
#[derive(Clone)]
pub struct MetricsHandle {
    shared: Arc<Shared>,
}

impl MetricsHandle {
    /// Runs `record` on the series behind `key`, creating the series with
    /// `register` when this thread has not recorded to it before.
    fn with_series(
        &self,
        key: SeriesKey,
        register: impl FnOnce(&mut SeriesTable) -> SeriesRef,
        record: impl FnOnce(&SeriesRef),
    ) {
        SERIES_CACHE.with_borrow_mut(|cache| {
            let series = cache
                .entry(key)
                .or_insert_with(|| register(&mut self.shared.table()));
            record(series);
        });
    }

    fn key<D>(
        &self,
        kind: SeriesKind,
        descriptor: &'static D,
        attributes: MetricAttributes,
    ) -> SeriesKey {
        SeriesKey {
            registry: self.shared.id,
            kind,
            descriptor: std::ptr::from_ref(descriptor).addr(),
            attributes: attributes.as_ptr().addr(),
            attributes_len: attributes.len(),
        }
    }

    pub fn increment_counter(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        delta: u64,
    ) {
        self.with_series(
            self.key(SeriesKind::Counter, descriptor, attributes),
            |table| SeriesRef::Counter(Arc::clone(table.counter(descriptor, attributes))),
            |series| {
                if let SeriesRef::Counter(counter) = series {
                    counter.add(delta);
                }
            },
        );
    }

    pub fn set_gauge(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        value: f64,
    ) {
        self.with_series(
            self.key(SeriesKind::Gauge, descriptor, attributes),
            |table| SeriesRef::Gauge(Arc::clone(table.gauge(descriptor, attributes))),
            |series| {
                if let SeriesRef::Gauge(gauge) = series {
                    gauge.bits.store(value.to_bits(), Ordering::Relaxed);
                }
            },
        );
    }

    pub fn observe_histogram(
        &self,
        descriptor: &'static HistogramDescriptor,
        attributes: MetricAttributes,
        value: f64,
    ) {
        self.with_series(
            self.key(SeriesKind::Histogram, descriptor, attributes),
            |table| SeriesRef::Histogram(Arc::clone(table.histogram(descriptor, attributes))),
            |series| {
                if let SeriesRef::Histogram(histogram) = series {
                    histogram.observe(value);
                }
            },
        );
    }

    /// Registers `callback` to be invoked at every publish tick to read an
    /// observable (pull-type) gauge's current value.
    ///
    /// The name and attributes must not also be recorded with
    /// [`Self::set_gauge`], or the snapshot lists the series twice.
    pub fn register_observable_gauge(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        callback: impl Fn() -> f64 + Send + Sync + 'static,
    ) {
        self.shared
            .table()
            .observable_gauges
            .push((descriptor, attributes, Box::new(callback)));
    }

    /// Registers `callback` to be invoked at every publish tick to read an
    /// observable (pull-type) counter's current cumulative value.
    ///
    /// Use this instead of [`Self::increment_counter`] when the true count
    /// is already tracked as an atomic inside another component (e.g. a
    /// cache's own rejected-insert counter) and threading a `MetricsHandle`
    /// into that component just to push each increment would be more
    /// plumbing than the metric is worth. The name and attributes must not
    /// also be recorded with [`Self::increment_counter`], or the snapshot
    /// lists the series twice.
    pub fn register_observable_counter(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        callback: impl Fn() -> u64 + Send + Sync + 'static,
    ) {
        self.shared
            .table()
            .observable_counters
            .push((descriptor, attributes, Box::new(callback)));
    }

    /// Seeds a counter series at zero so it is present in every snapshot
    /// from startup, rather than only once its attribute combination is
    /// first observed. Safe to call before or after real traffic: a no-op
    /// if the series already has a value.
    pub fn pre_register_counter(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
    ) {
        self.shared.table().counter(descriptor, attributes);
    }

    /// Seeds a histogram series with an empty state; see
    /// [`Self::pre_register_counter`].
    pub fn pre_register_histogram(
        &self,
        descriptor: &'static HistogramDescriptor,
        attributes: MetricAttributes,
    ) {
        self.shared.table().histogram(descriptor, attributes);
    }

    /// Publishes a snapshot immediately rather than waiting for the next
    /// timer tick. Call after startup registration so the first readable
    /// snapshot reflects it deterministically, instead of racing the
    /// periodic timer.
    pub fn publish_now(&self) {
        self.shared.publish();
    }

    /// Returns the most recently published snapshot. May lag up to one
    /// publish interval behind the latest recorded observations.
    pub fn snapshot(&self) -> MetricsSnapshot {
        self.shared.snapshot.read().clone()
    }
}

/// Owns the series store and the timer that periodically republishes its
/// snapshot. Must be constructed from within a tokio runtime context.
pub struct MetricsRegistry {
    handle: MetricsHandle,
    publish_timer: JoinHandle<()>,
}

impl MetricsRegistry {
    pub fn spawn() -> Self {
        let shared = Arc::new(Shared {
            id: NEXT_REGISTRY_ID.fetch_add(1, Ordering::Relaxed),
            table: Mutex::default(),
            snapshot: DoubleBuffer::new(MetricsSnapshot::default()),
        });

        let timer_shared = Arc::clone(&shared);
        let publish_timer = tokio::spawn(async move {
            let mut interval = tokio::time::interval(PUBLISH_INTERVAL);
            // The first tick fires immediately and skips the empty startup
            // state, which `publish_now` or the next tick replaces anyway.
            interval.tick().await;
            loop {
                interval.tick().await;
                timer_shared.publish();
            }
        });

        Self {
            handle: MetricsHandle { shared },
            publish_timer,
        }
    }

    /// Returns a new cloneable handle for recording and reading metrics.
    pub fn handle(&self) -> MetricsHandle {
        self.handle.clone()
    }

    /// Stops the publish timer after publishing once more, so the final
    /// snapshot reflects every observation recorded before this call.
    pub fn shutdown(self) {
        self.publish_timer.abort();
        self.handle.publish_now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_COUNTER: MetricDescriptor = MetricDescriptor {
        name: "test.queries",
        unit: "1",
        description: "test counter",
    };
    static TEST_GAUGE: MetricDescriptor = MetricDescriptor {
        name: "test.cache_size",
        unit: "By",
        description: "test gauge",
    };
    static TEST_HISTOGRAM: HistogramDescriptor = HistogramDescriptor {
        name: "test.query_duration",
        unit: "s",
        description: "test histogram",
        buckets: &[0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0],
    };
    const TRANSPORT_UDP: MetricAttributes = &[("transport", "udp")];
    const NO_ATTRS: MetricAttributes = &[];

    #[tokio::test]
    async fn snapshot_is_empty_before_any_publish() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        assert_eq!(handle.snapshot(), MetricsSnapshot::default());

        registry.shutdown();
    }

    #[tokio::test]
    async fn shutdown_publishes_observations_recorded_before_it() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 3);
        handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 2);
        handle.set_gauge(&TEST_GAUGE, NO_ATTRS, 42.0);
        handle.observe_histogram(&TEST_HISTOGRAM, NO_ATTRS, 0.002);

        registry.shutdown();

        let snapshot = handle.snapshot();
        let counter = snapshot
            .counters
            .iter()
            .find(|p| p.name == "test.queries")
            .expect("counter recorded");
        assert_eq!(counter.value, 5);
        let gauge = snapshot
            .gauges
            .iter()
            .find(|p| p.name == "test.cache_size")
            .expect("gauge recorded");
        assert_eq!(gauge.value, 42.0);
        let histogram = snapshot
            .histograms
            .iter()
            .find(|p| p.name == "test.query_duration")
            .expect("histogram recorded");
        assert_eq!(histogram.count, 1);
        assert_eq!(histogram.sum, 0.002);
    }

    #[tokio::test]
    async fn distinct_attributes_are_distinct_series() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.increment_counter(&TEST_COUNTER, TRANSPORT_UDP, 3);
        handle.increment_counter(&TEST_COUNTER, &[("transport", "tcp")], 1);
        handle.increment_counter(&TEST_COUNTER, TRANSPORT_UDP, 4);

        registry.shutdown();

        let snapshot = handle.snapshot();
        let udp = snapshot
            .counters
            .iter()
            .find(|p| p.attributes == TRANSPORT_UDP)
            .expect("udp series recorded");
        assert_eq!(udp.value, 7);
        let tcp = snapshot
            .counters
            .iter()
            .find(|p| p.attributes == [("transport", "tcp")])
            .expect("tcp series recorded");
        assert_eq!(tcp.value, 1);
    }

    #[tokio::test]
    async fn histogram_buckets_are_cumulative() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        // 0.0007 falls in the 0.001 bucket; 0.2 falls in the 0.5 bucket.
        // Every bucket at or above each value's own bucket must count it.
        handle.observe_histogram(&TEST_HISTOGRAM, NO_ATTRS, 0.0007);
        handle.observe_histogram(&TEST_HISTOGRAM, NO_ATTRS, 0.2);

        registry.shutdown();

        let histogram = handle
            .snapshot()
            .histograms
            .into_iter()
            .find(|p| p.name == "test.query_duration")
            .expect("histogram recorded");
        let at = |bound: f64| {
            histogram
                .buckets
                .iter()
                .find(|(b, _)| *b == bound)
                .map(|(_, count)| *count)
                .unwrap()
        };
        assert_eq!(at(0.0005), 0);
        assert_eq!(at(0.001), 1);
        assert_eq!(at(0.1), 1);
        assert_eq!(at(0.5), 2);
        assert_eq!(histogram.count, 2);
    }

    #[tokio::test]
    async fn histogram_values_above_every_bound_land_in_the_infinite_bucket() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.observe_histogram(&TEST_HISTOGRAM, NO_ATTRS, 5.0);

        registry.shutdown();

        let histogram = handle
            .snapshot()
            .histograms
            .into_iter()
            .find(|p| p.name == "test.query_duration")
            .expect("histogram recorded");
        assert!(
            histogram
                .buckets
                .iter()
                .all(|&(bound, _)| bound.is_finite()),
            "buckets must only hold finite bounds"
        );
        assert_eq!(
            histogram.count, 1,
            "a value above the last finite bound must still count toward the implicit +Inf bucket"
        );
    }

    #[tokio::test]
    async fn prometheus_text_includes_type_and_value_lines() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 7);
        handle.set_gauge(&TEST_GAUGE, NO_ATTRS, 1.5);
        handle.observe_histogram(&TEST_HISTOGRAM, NO_ATTRS, 0.02);

        registry.shutdown();

        let text = handle.snapshot().to_prometheus_text();
        assert!(text.contains("# TYPE test_queries_total counter"));
        assert!(text.contains("test_queries_total 7"));
        assert!(text.contains("# TYPE test_cache_size_bytes gauge"));
        assert!(text.contains("test_cache_size_bytes 1.5"));
        assert!(text.contains("# TYPE test_query_duration_seconds histogram"));
        assert!(text.contains("test_query_duration_seconds_bucket{le=\"0.05\"} 1"));
        assert!(text.contains("test_query_duration_seconds_bucket{le=\"+Inf\"} 1"));
        assert!(text.contains("test_query_duration_seconds_sum 0.02"));
        assert!(text.contains("test_query_duration_seconds_count 1"));
    }

    #[tokio::test]
    async fn prometheus_text_folds_attributes_into_labels() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.increment_counter(&TEST_COUNTER, TRANSPORT_UDP, 3);
        handle.observe_histogram(&TEST_HISTOGRAM, TRANSPORT_UDP, 0.02);

        registry.shutdown();

        let text = handle.snapshot().to_prometheus_text();
        assert!(text.contains("test_queries_total{transport=\"udp\"} 3"));
        assert!(
            text.contains("test_query_duration_seconds_bucket{transport=\"udp\",le=\"0.05\"} 1")
        );
        assert!(text.contains("test_query_duration_seconds_sum{transport=\"udp\"} 0.02"));
    }

    #[tokio::test]
    async fn prometheus_text_includes_target_info_resource_gauge() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        registry.shutdown();

        let text = handle.snapshot().to_prometheus_text();
        assert!(text.contains("# TYPE target_info gauge"));
        assert!(text.contains("service_name=\"ixtr\""));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn observations_from_many_threads_are_all_counted() {
        let registry = MetricsRegistry::spawn();
        let threads: Vec<_> = (0..STRIPES + 4)
            .map(|_| {
                let handle = registry.handle();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 1);
                        handle.observe_histogram(&TEST_HISTOGRAM, NO_ATTRS, 0.25);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let handle = registry.handle();
        registry.shutdown();

        let snapshot = handle.snapshot();
        let expected = (STRIPES as u64 + 4) * 1000;
        let counter = snapshot
            .counters
            .iter()
            .find(|p| p.name == TEST_COUNTER.name)
            .expect("counter recorded");
        assert_eq!(counter.value, expected);
        let histogram = snapshot
            .histograms
            .iter()
            .find(|p| p.name == TEST_HISTOGRAM.name)
            .expect("histogram recorded");
        assert_eq!(histogram.count, expected);
        assert_eq!(histogram.sum, expected as f64 * 0.25);
    }

    #[tokio::test]
    async fn equal_attributes_from_different_statics_are_one_series() {
        static FIRST: MetricAttributes = &[("transport", "udp")];
        static SECOND: MetricAttributes = &[("transport", "udp")];
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.increment_counter(&TEST_COUNTER, FIRST, 1);
        handle.increment_counter(&TEST_COUNTER, SECOND, 2);

        registry.shutdown();

        let series: Vec<_> = handle
            .snapshot()
            .counters
            .into_iter()
            .filter(|p| p.name == TEST_COUNTER.name)
            .collect();
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].value, 3);
    }

    #[tokio::test]
    async fn a_new_registry_does_not_see_an_earlier_registrys_series() {
        let first = MetricsRegistry::spawn();
        first.handle().increment_counter(&TEST_COUNTER, NO_ATTRS, 5);
        first.shutdown();

        let second = MetricsRegistry::spawn();
        let handle = second.handle();
        handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 1);
        second.shutdown();

        let value = handle
            .snapshot()
            .counters
            .into_iter()
            .find(|p| p.name == TEST_COUNTER.name)
            .map(|p| p.value);
        assert_eq!(value, Some(1));
    }

    #[test]
    #[should_panic(expected = "more than")]
    fn a_histogram_with_too_many_buckets_is_refused() {
        static WIDE: HistogramDescriptor = HistogramDescriptor {
            name: "test.wide",
            unit: "1",
            description: "test histogram with too many buckets",
            buckets: &[
                1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0,
            ],
        };
        HistogramSeries::new(&WIDE);
    }

    #[tokio::test]
    async fn observable_gauge_is_read_at_each_publish() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.register_observable_gauge(&TEST_GAUGE, NO_ATTRS, || 42.0);

        registry.shutdown();

        let value = handle
            .snapshot()
            .gauges
            .into_iter()
            .find(|p| p.name == TEST_GAUGE.name)
            .map(|p| p.value);
        assert_eq!(value, Some(42.0));
    }

    #[tokio::test]
    async fn observable_counter_is_read_at_each_publish() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        let total = Arc::new(AtomicU64::new(7));

        let total_for_callback = Arc::clone(&total);
        handle.register_observable_counter(&TEST_COUNTER, NO_ATTRS, move || {
            total_for_callback.load(Ordering::Relaxed)
        });
        handle.publish_now();

        // The callback returns the absolute cumulative total, so a later publish
        // must overwrite rather than add to the previous reading: if it wrongly
        // accumulated, this second tick would report 18 instead of 11.
        total.store(11, Ordering::Relaxed);
        registry.shutdown();

        let value = handle
            .snapshot()
            .counters
            .into_iter()
            .find(|p| p.name == TEST_COUNTER.name)
            .map(|p| p.value);
        assert_eq!(value, Some(11));
    }

    #[tokio::test]
    async fn pre_registered_counter_appears_at_zero_before_any_observation() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.pre_register_counter(&TEST_COUNTER, NO_ATTRS);

        registry.shutdown();

        let point = handle
            .snapshot()
            .counters
            .into_iter()
            .find(|p| p.name == TEST_COUNTER.name)
            .expect("pre-registered counter must appear in the snapshot");
        assert_eq!(point.value, 0);
    }

    #[tokio::test]
    async fn pre_registering_a_counter_does_not_clobber_a_real_observation() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 5);
        handle.pre_register_counter(&TEST_COUNTER, NO_ATTRS);

        registry.shutdown();

        let point = handle
            .snapshot()
            .counters
            .into_iter()
            .find(|p| p.name == TEST_COUNTER.name)
            .expect("counter must appear in the snapshot");
        assert_eq!(
            point.value, 5,
            "pre-registering after a real observation must not reset it"
        );
    }

    #[tokio::test]
    async fn pre_registered_histogram_appears_empty_before_any_observation() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.pre_register_histogram(&TEST_HISTOGRAM, NO_ATTRS);

        registry.shutdown();

        let point = handle
            .snapshot()
            .histograms
            .into_iter()
            .find(|p| p.name == TEST_HISTOGRAM.name)
            .expect("pre-registered histogram must appear in the snapshot");
        assert_eq!(point.count, 0);
        assert_eq!(point.sum, 0.0);
        assert!(point.buckets.iter().all(|&(_, count)| count == 0));
    }
}
