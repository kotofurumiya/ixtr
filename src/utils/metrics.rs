//! A counter/gauge/histogram collector fed by cloned `MetricsHandle`s and
//! read through a lock-free snapshot, so recording a metric never contends
//! with a concurrent HTTP scrape.
//!
//! A single background task (via `MessageSink`) owns the live state. The
//! channel drops observations under backpressure rather than blocking
//! callers, and the task republishes into a `DoubleBuffer` on a fixed
//! interval rather than per observation, since scrapers only need a
//! recent-enough snapshot.
//!
//! The data model mirrors OpenTelemetry (key-value attributes, descriptors
//! carrying name/unit/description, push vs. observable instruments, a
//! process-wide `Resource`) without depending on the `opentelemetry`
//! crate. Attribute keys and values are `&'static str` so a high-cardinality
//! value (client IP, qname) cannot be passed as an attribute without an
//! explicit `Box::leak`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::container::DoubleBuffer;
use super::message_sink::{Capacity, MessageHandler, MessageSender, MessageSink, OverflowPolicy};

/// How often the background task republishes its live state into the
/// snapshot `HttpApi`/other readers observe.
const PUBLISH_INTERVAL: Duration = Duration::from_secs(1);

/// How many observations queue up before new ones are dropped. Sized well
/// above what one publish interval should ever see under normal load; a
/// full queue means the collector is falling behind, and dropping is
/// preferable to letting every metric call site start blocking.
const QUEUE_SIZE: usize = 4096;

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
    /// Finite bucket upper bounds, ascending. Must not include
    /// `f64::INFINITY`; the catch-all bucket above the last bound is
    /// implicit.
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

/// Counts observations dropped because `MetricsCollector`'s bounded queue
/// was full. Folded into every snapshot as `ixtr.metrics.dropped` so the
/// pipeline's own data loss is visible rather than silent undercounting.
static IXTR_METRICS_DROPPED: MetricDescriptor = MetricDescriptor {
    name: "ixtr.metrics.dropped",
    unit: "1",
    description: "Observations dropped because the metrics collector's queue was full.",
};

/// A callback invoked at each publish tick to read the current value of an
/// observable (pull-type) gauge. See [`MetricsHandle::register_observable_gauge`].
type ObservableGaugeCallback = Arc<dyn Fn() -> f64 + Send + Sync>;

/// A callback invoked at each publish tick to read the current cumulative
/// value of an observable (pull-type) counter. See
/// [`MetricsHandle::register_observable_counter`].
type ObservableCounterCallback = Arc<dyn Fn() -> u64 + Send + Sync>;

/// A single observation sent into a `MetricsCollector`.
enum MetricEvent {
    Counter {
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        delta: u64,
    },
    Gauge {
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        value: f64,
    },
    Histogram {
        descriptor: &'static HistogramDescriptor,
        attributes: MetricAttributes,
        value: f64,
    },
    /// Registers a callback the collector invokes at every `Publish` tick
    /// to read an observable gauge's current value. No unregister: every
    /// current use case lives for the process's whole lifetime.
    RegisterObservableGauge {
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        callback: ObservableGaugeCallback,
    },
    /// Registers a callback the collector invokes at every `Publish` tick
    /// to read an observable counter's current cumulative value. Unlike
    /// [`MetricEvent::Counter`], the callback returns the absolute total
    /// rather than a delta, for series whose true count lives in another
    /// component's own atomic and is never pushed per-event. No unregister,
    /// for the same reason as [`MetricEvent::RegisterObservableGauge`].
    RegisterObservableCounter {
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        callback: ObservableCounterCallback,
    },
    /// Seeds a counter series at zero so it appears in every snapshot from
    /// startup rather than only once first observed. A no-op if the series
    /// already has a value.
    PreRegisterCounter {
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
    },
    /// Seeds a histogram series with an empty state; see
    /// [`MetricEvent::PreRegisterCounter`].
    PreRegisterHistogram {
        descriptor: &'static HistogramDescriptor,
        attributes: MetricAttributes,
    },
    /// Sent only by the internal publish timer, never by callers.
    Publish,
}

/// Live accumulator for one histogram series (a name + attribute
/// combination). `bucket_counts` has one more entry than `buckets`: the
/// last entry is the implicit `+Inf` catch-all.
struct HistogramState {
    buckets: &'static [f64],
    bucket_counts: Vec<u64>,
    sum: f64,
    count: u64,
    unit: &'static str,
}

impl HistogramState {
    fn new(descriptor: &'static HistogramDescriptor) -> Self {
        Self {
            buckets: descriptor.buckets,
            bucket_counts: vec![0; descriptor.buckets.len() + 1],
            sum: 0.0,
            count: 0,
            unit: descriptor.unit,
        }
    }

    fn observe(&mut self, value: f64) {
        self.sum += value;
        self.count += 1;
        // No match means value exceeds every finite bound; it belongs in
        // the implicit +Inf catch-all, the last entry of bucket_counts.
        let bucket = self
            .buckets
            .iter()
            .position(|&bound| value <= bound)
            .unwrap_or(self.buckets.len());
        self.bucket_counts[bucket] += 1;
    }

    /// Converts per-bucket counts into cumulative ("observations <= bound")
    /// counts, matching Prometheus histogram semantics. Only finite bounds
    /// are included: the omitted `+Inf` bucket's cumulative count is always
    /// equal to `self.count`, so callers needing it can read that field
    /// instead of carrying a redundant, non-finite entry through this list.
    fn snapshot(&self) -> Vec<(f64, u64)> {
        let mut cumulative = 0u64;
        self.buckets
            .iter()
            .zip(&self.bucket_counts)
            .map(|(&bound, &count)| {
                cumulative += count;
                (bound, cumulative)
            })
            .collect()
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

/// A point-in-time copy of every metric a `MetricsCollector` has recorded,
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

/// Applies `MetricEvent`s to live counters/gauges/histograms, republishing
/// a snapshot on every `Publish` event rather than on every observation.
struct MetricsCollector {
    counters: HashMap<(&'static str, MetricAttributes), (u64, &'static str)>,
    gauges: HashMap<(&'static str, MetricAttributes), (f64, &'static str)>,
    histograms: HashMap<(&'static str, MetricAttributes), HistogramState>,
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
    snapshot: Arc<DoubleBuffer<MetricsSnapshot>>,
    dropped: Arc<AtomicU64>,
}

impl MessageHandler for MetricsCollector {
    type Message = MetricEvent;

    const CAPACITY: Capacity = Capacity::Bounded {
        size: QUEUE_SIZE,
        on_full: OverflowPolicy::Discard,
    };

    fn handle(&mut self, event: MetricEvent) {
        match event {
            MetricEvent::Counter {
                descriptor,
                attributes,
                delta,
            } => {
                let entry = self
                    .counters
                    .entry((descriptor.name, attributes))
                    .or_insert((0, descriptor.unit));
                entry.0 += delta;
            }
            MetricEvent::Gauge {
                descriptor,
                attributes,
                value,
            } => {
                self.gauges
                    .insert((descriptor.name, attributes), (value, descriptor.unit));
            }
            MetricEvent::Histogram {
                descriptor,
                attributes,
                value,
            } => {
                self.histograms
                    .entry((descriptor.name, attributes))
                    .or_insert_with(|| HistogramState::new(descriptor))
                    .observe(value);
            }
            MetricEvent::RegisterObservableGauge {
                descriptor,
                attributes,
                callback,
            } => {
                self.observable_gauges
                    .push((descriptor, attributes, callback));
            }
            MetricEvent::RegisterObservableCounter {
                descriptor,
                attributes,
                callback,
            } => {
                self.observable_counters
                    .push((descriptor, attributes, callback));
            }
            MetricEvent::PreRegisterCounter {
                descriptor,
                attributes,
            } => {
                self.counters
                    .entry((descriptor.name, attributes))
                    .or_insert((0, descriptor.unit));
            }
            MetricEvent::PreRegisterHistogram {
                descriptor,
                attributes,
            } => {
                self.histograms
                    .entry((descriptor.name, attributes))
                    .or_insert_with(|| HistogramState::new(descriptor));
            }
            MetricEvent::Publish => self.publish(),
        }
    }
}

impl MetricsCollector {
    fn publish(&mut self) {
        // Pull-type gauges only have a value at the moment they are read,
        // so refresh them into the shared map right before snapshotting.
        for (descriptor, attributes, callback) in &self.observable_gauges {
            self.gauges.insert(
                (descriptor.name, *attributes),
                (callback(), descriptor.unit),
            );
        }

        // Pull-type counters report their own absolute cumulative total, so
        // each tick overwrites rather than accumulates a delta (unlike
        // `MetricEvent::Counter`, whose `entry().or_insert() += delta` adds
        // to whatever was there before).
        for (descriptor, attributes, callback) in &self.observable_counters {
            self.counters.insert(
                (descriptor.name, *attributes),
                (callback(), descriptor.unit),
            );
        }

        let mut counters: Vec<CounterPoint> = self
            .counters
            .iter()
            .map(|(&(name, attributes), &(value, unit))| CounterPoint {
                name,
                unit,
                attributes,
                value,
            })
            .collect();
        counters.push(CounterPoint {
            name: IXTR_METRICS_DROPPED.name,
            unit: IXTR_METRICS_DROPPED.unit,
            attributes: &[],
            value: self.dropped.load(Ordering::Relaxed),
        });
        counters.sort_unstable_by_key(|p| (p.name, p.attributes));

        let mut gauges: Vec<GaugePoint> = self
            .gauges
            .iter()
            .map(|(&(name, attributes), &(value, unit))| GaugePoint {
                name,
                unit,
                attributes,
                value,
            })
            .collect();
        gauges.sort_unstable_by_key(|p| (p.name, p.attributes));

        let mut histograms: Vec<HistogramPoint> = self
            .histograms
            .iter()
            .map(|(&(name, attributes), state)| HistogramPoint {
                name,
                unit: state.unit,
                attributes,
                buckets: state.snapshot(),
                sum: state.sum,
                count: state.count,
            })
            .collect();
        histograms.sort_unstable_by_key(|p| (p.name, p.attributes));

        let snapshot = MetricsSnapshot {
            resource: RESOURCE,
            counters,
            gauges,
            histograms,
        };
        self.snapshot.write_fn(move |current| *current = snapshot);
    }
}

/// A cheap, cloneable handle for recording metrics and reading the latest
/// published snapshot. Every call site is expected to hold its own clone.
///
/// Recording methods are synchronous: the underlying channel is bounded
/// with `OverflowPolicy::Discard`, so a full queue drops the observation
/// instead of making the caller wait.
#[derive(Clone)]
pub struct MetricsHandle {
    sender: mpsc::Sender<MetricEvent>,
    snapshot: Arc<DoubleBuffer<MetricsSnapshot>>,
    dropped: Arc<AtomicU64>,
}

impl MetricsHandle {
    pub fn increment_counter(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        delta: u64,
    ) {
        if self
            .sender
            .try_send(MetricEvent::Counter {
                descriptor,
                attributes,
                delta,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn set_gauge(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        value: f64,
    ) {
        if self
            .sender
            .try_send(MetricEvent::Gauge {
                descriptor,
                attributes,
                value,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn observe_histogram(
        &self,
        descriptor: &'static HistogramDescriptor,
        attributes: MetricAttributes,
        value: f64,
    ) {
        if self
            .sender
            .try_send(MetricEvent::Histogram {
                descriptor,
                attributes,
                value,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Registers `callback` to be invoked at every publish tick to read an
    /// observable (pull-type) gauge's current value.
    ///
    /// Uses a blocking send, unlike the push-type recording methods: this
    /// is a one-time startup call, and dropping it would leave the gauge
    /// permanently missing rather than merely late.
    pub async fn register_observable_gauge(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        callback: impl Fn() -> f64 + Send + Sync + 'static,
    ) {
        let _ = self
            .sender
            .send(MetricEvent::RegisterObservableGauge {
                descriptor,
                attributes,
                callback: Arc::new(callback),
            })
            .await;
    }

    /// Registers `callback` to be invoked at every publish tick to read an
    /// observable (pull-type) counter's current cumulative value.
    ///
    /// Use this instead of [`Self::increment_counter`] when the true count
    /// is already tracked as an atomic inside another component (e.g. a
    /// cache's own rejected-insert counter) and threading a `MetricsHandle`
    /// into that component just to push each increment would be more
    /// plumbing than the metric is worth.
    ///
    /// Uses a blocking send for the same reason as
    /// [`Self::register_observable_gauge`].
    pub async fn register_observable_counter(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
        callback: impl Fn() -> u64 + Send + Sync + 'static,
    ) {
        let _ = self
            .sender
            .send(MetricEvent::RegisterObservableCounter {
                descriptor,
                attributes,
                callback: Arc::new(callback),
            })
            .await;
    }

    /// Seeds a counter series at zero so it is present in every snapshot
    /// from startup, rather than only once its attribute combination is
    /// first observed. Safe to call before or after real traffic: a no-op
    /// if the series already has a value.
    ///
    /// Uses a blocking send for the same reason as
    /// [`Self::register_observable_gauge`].
    pub async fn pre_register_counter(
        &self,
        descriptor: &'static MetricDescriptor,
        attributes: MetricAttributes,
    ) {
        let _ = self
            .sender
            .send(MetricEvent::PreRegisterCounter {
                descriptor,
                attributes,
            })
            .await;
    }

    /// Seeds a histogram series with an empty state; see
    /// [`Self::pre_register_counter`].
    pub async fn pre_register_histogram(
        &self,
        descriptor: &'static HistogramDescriptor,
        attributes: MetricAttributes,
    ) {
        let _ = self
            .sender
            .send(MetricEvent::PreRegisterHistogram {
                descriptor,
                attributes,
            })
            .await;
    }

    /// Publishes a snapshot immediately rather than waiting for the next
    /// timer tick. Call after startup registration so the first readable
    /// snapshot reflects it deterministically, instead of racing the
    /// periodic timer.
    pub async fn publish_now(&self) {
        let _ = self.sender.send(MetricEvent::Publish).await;
    }

    /// Returns the most recently published snapshot. May lag up to one
    /// publish interval behind the latest recorded observations.
    pub fn snapshot(&self) -> MetricsSnapshot {
        self.snapshot.read().clone()
    }
}

/// Owns the `MetricsCollector` background task and the timer that
/// periodically tells it to publish. Must be constructed from within a
/// tokio runtime context.
pub struct MetricsRegistry {
    handle: MetricsHandle,
    publish_timer: JoinHandle<()>,
    sink: MessageSink<MetricsCollector>,
}

impl MetricsRegistry {
    pub fn spawn() -> Self {
        let snapshot = Arc::new(DoubleBuffer::new(MetricsSnapshot::default()));
        let dropped = Arc::new(AtomicU64::new(0));
        let collector = MetricsCollector {
            counters: HashMap::new(),
            gauges: HashMap::new(),
            histograms: HashMap::new(),
            observable_gauges: Vec::new(),
            observable_counters: Vec::new(),
            snapshot: Arc::clone(&snapshot),
            dropped: Arc::clone(&dropped),
        };
        let sink = MessageSink::spawn(collector, |failure| {
            eprintln!("MetricsCollector: handler panicked: {}", failure.message);
        });
        // MetricsCollector::CAPACITY is always Bounded, so the sink always
        // hands back this variant.
        let MessageSender::Bounded { sender, .. } = sink.sender() else {
            unreachable!("MetricsCollector::CAPACITY is always Capacity::Bounded")
        };
        let handle = MetricsHandle {
            sender,
            snapshot,
            dropped,
        };

        let publish_sender = handle.sender.clone();
        let publish_timer = tokio::spawn(async move {
            let mut interval = tokio::time::interval(PUBLISH_INTERVAL);
            // interval fires its first tick immediately; any snapshot that
            // predates startup registration is simply overwritten by the
            // next tick or by `publish_now`, so there is no reason to delay.
            loop {
                interval.tick().await;
                // A full queue means the collector is overloaded already;
                // skip this tick rather than displace a caller's observation.
                let _ = publish_sender.try_send(MetricEvent::Publish);
            }
        });

        Self {
            handle,
            publish_timer,
            sink,
        }
    }

    /// Returns a new cloneable handle for recording and reading metrics.
    pub fn handle(&self) -> MetricsHandle {
        self.handle.clone()
    }

    /// Stops the publish timer and the background task, publishing once
    /// more first so the final snapshot reflects everything queued before
    /// this call.
    ///
    /// Uses a blocking send rather than `try_send`, which could drop this
    /// final publish under a full queue exactly when there is a backlog to
    /// report.
    pub async fn join(self) {
        self.publish_timer.abort();
        let _ = self.handle.sender.send(MetricEvent::Publish).await;
        self.sink.join().await;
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

        registry.join().await;
    }

    #[tokio::test]
    async fn join_publishes_pending_observations_before_stopping() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 3);
        handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 2);
        handle.set_gauge(&TEST_GAUGE, NO_ATTRS, 42.0);
        handle.observe_histogram(&TEST_HISTOGRAM, NO_ATTRS, 0.002);

        registry.join().await;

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

        registry.join().await;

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

        registry.join().await;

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

        registry.join().await;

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

        registry.join().await;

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

        registry.join().await;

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
        registry.join().await;

        let text = handle.snapshot().to_prometheus_text();
        assert!(text.contains("# TYPE target_info gauge"));
        assert!(text.contains("service_name=\"ixtr\""));
    }

    #[tokio::test]
    async fn overload_drops_observations_instead_of_blocking_the_caller() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        // Far more than QUEUE_SIZE, sent without ever needing to wait: proves
        // increment_counter cannot block the caller under sustained load.
        for _ in 0..QUEUE_SIZE * 4 {
            handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 1);
        }

        registry.join().await;

        let total = handle
            .snapshot()
            .counters
            .into_iter()
            .find(|p| p.name == "test.queries")
            .map(|p| p.value);
        assert!(total.is_some_and(|n| n > 0 && n <= (QUEUE_SIZE * 4) as u64));
    }

    #[tokio::test]
    async fn overload_is_reported_via_ixtr_metrics_dropped() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        for _ in 0..QUEUE_SIZE * 4 {
            handle.increment_counter(&TEST_COUNTER, NO_ATTRS, 1);
        }

        registry.join().await;

        let dropped = handle
            .snapshot()
            .counters
            .into_iter()
            .find(|p| p.name == "ixtr.metrics.dropped")
            .map(|p| p.value);
        assert!(
            dropped.is_some_and(|n| n > 0),
            "queue overload must be visible via ixtr.metrics.dropped"
        );
    }

    #[tokio::test]
    async fn observable_gauge_is_read_at_each_publish() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();

        handle
            .register_observable_gauge(&TEST_GAUGE, NO_ATTRS, || 42.0)
            .await;

        registry.join().await;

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
        handle
            .register_observable_counter(&TEST_COUNTER, NO_ATTRS, move || {
                total_for_callback.load(Ordering::Relaxed)
            })
            .await;
        handle.publish_now().await;

        // The callback returns the absolute cumulative total, so a later publish
        // must overwrite rather than add to the previous reading: if it wrongly
        // accumulated, this second tick would report 18 instead of 11.
        total.store(11, Ordering::Relaxed);
        registry.join().await;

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

        handle.pre_register_counter(&TEST_COUNTER, NO_ATTRS).await;

        registry.join().await;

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
        handle.pre_register_counter(&TEST_COUNTER, NO_ATTRS).await;

        registry.join().await;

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

        handle
            .pre_register_histogram(&TEST_HISTOGRAM, NO_ATTRS)
            .await;

        registry.join().await;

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
