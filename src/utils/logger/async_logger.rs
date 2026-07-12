use std::sync::Arc;

use tokio::sync::mpsc;

use crate::utils::message_sink::{MessageHandler, MessageSender, MessageSink};
use crate::utils::time::{Clock, RealClock};

use super::{LogLevel, LogRecord, Logger};

/// Applies each record it receives to the wrapped `Logger`, in send order.
struct RecordHandler<L: Logger> {
    inner: L,
}

impl<L: Logger> MessageHandler for RecordHandler<L> {
    type Message = LogRecord;

    fn handle(&mut self, record: LogRecord) {
        self.inner.log(record);
    }
}

/// A `Logger` that hands each record to a background task instead of
/// writing it on the caller's thread, so logging never blocks the caller
/// on `inner`'s I/O. Records reach `inner` in the order they were sent.
///
/// Stamps each record's timestamp itself, at the moment `log` is called,
/// rather than leaving it to `inner`: `inner.log` runs later on the
/// background task, and stamping there would have the timestamp reflect
/// queue delay instead of when the message was actually logged.
///
/// If `inner.log` panics on a record, the failure is printed to stderr
/// rather than routed back through this logger's own channel, since a
/// logger cannot report its own failure without looping back on itself.
pub struct AsyncLogger<L: Logger, C: Clock = RealClock> {
    sender: mpsc::UnboundedSender<LogRecord>,
    min_level: LogLevel,
    clock: Arc<C>,
    sink: MessageSink<RecordHandler<L>>,
}

impl<L: Logger> AsyncLogger<L, RealClock> {
    /// Spawns the background task that owns `inner`. Must be called from
    /// within a tokio runtime context.
    pub fn new(inner: L) -> Self {
        Self::with_clock(inner, Arc::new(RealClock))
    }
}

impl<L: Logger, C: Clock> AsyncLogger<L, C> {
    /// Like `new`, but with an injectable clock for deterministic tests.
    pub fn with_clock(inner: L, clock: Arc<C>) -> Self {
        let min_level = inner.min_level();
        let sink = MessageSink::spawn(RecordHandler { inner }, |failure| {
            eprintln!("AsyncLogger: handler panicked: {}", failure.message);
        });
        // RecordHandler::CAPACITY is the trait default (Unbounded), so the
        // sink always hands back this variant.
        let MessageSender::Unbounded(sender) = sink.sender() else {
            unreachable!("RecordHandler::CAPACITY is always Capacity::Unbounded")
        };

        Self {
            sender,
            min_level,
            clock,
            sink,
        }
    }

    /// Signals the background task to stop, applies any records already
    /// queued, and returns the wrapped logger.
    pub async fn join(self) -> L {
        self.sink.join().await.inner
    }
}

impl<L: Logger, C: Clock> Logger for AsyncLogger<L, C> {
    fn log(&self, mut record: LogRecord) {
        record.stamp_timestamp(&*self.clock);
        let _ = self.sender.send(record);
    }

    fn min_level(&self) -> LogLevel {
        self.min_level
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::utils::logger::LogRecord;
    use crate::utils::time::FakeClock;

    struct RecordingLogger {
        received: Arc<Mutex<Vec<String>>>,
        min_level: LogLevel,
    }

    impl Logger for RecordingLogger {
        fn log(&self, record: LogRecord) {
            self.received
                .lock()
                .unwrap()
                .push(record.message.into_owned());
        }

        fn min_level(&self) -> LogLevel {
            self.min_level
        }
    }

    #[tokio::test]
    async fn records_reach_the_inner_logger_in_order() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let logger = AsyncLogger::new(RecordingLogger {
            received: received.clone(),
            min_level: LogLevel::Debug,
        });

        logger.info("first");
        logger.info("second");
        logger.join().await;

        assert_eq!(*received.lock().unwrap(), vec!["first", "second"]);
    }

    #[tokio::test]
    async fn min_level_mirrors_the_inner_logger() {
        let logger = AsyncLogger::new(RecordingLogger {
            received: Arc::new(Mutex::new(Vec::new())),
            min_level: LogLevel::Warn,
        });

        assert_eq!(logger.min_level(), LogLevel::Warn);
    }

    #[tokio::test]
    async fn join_returns_the_inner_logger() {
        let logger = AsyncLogger::new(RecordingLogger {
            received: Arc::new(Mutex::new(Vec::new())),
            min_level: LogLevel::Debug,
        });

        logger.info("only");
        let inner = logger.join().await;

        assert_eq!(*inner.received.lock().unwrap(), vec!["only"]);
    }

    /// Blocks in `log` until released via `gate`, to make sure the record
    /// under test has already been dequeued (proving any timestamp on it
    /// was fixed before that point) before a test advances the clock.
    struct GatedTimestampLogger {
        gate: Mutex<std::sync::mpsc::Receiver<()>>,
        started: std::sync::mpsc::Sender<()>,
        timestamps: Arc<Mutex<Vec<Option<u64>>>>,
    }

    impl Logger for GatedTimestampLogger {
        fn log(&self, record: LogRecord) {
            let _ = self.started.send(());
            let _ = self.gate.lock().unwrap().recv();
            self.timestamps.lock().unwrap().push(record.timestamp);
        }

        fn min_level(&self) -> LogLevel {
            LogLevel::Debug
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timestamp_reflects_when_log_was_called_not_when_it_was_processed() {
        let (gate_tx, gate_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let timestamps = Arc::new(Mutex::new(Vec::new()));
        let clock = Arc::new(FakeClock::new(1_000));
        let logger = AsyncLogger::with_clock(
            GatedTimestampLogger {
                gate: Mutex::new(gate_rx),
                started: started_tx,
                timestamps: timestamps.clone(),
            },
            clock.clone(),
        );

        logger.info("event"); // stamped with clock = 1_000 right here, synchronously

        started_rx.recv().unwrap(); // the background task has dequeued it and is blocked in log()
        clock.set(9_000); // advancing the clock now must not affect the already-stamped record
        gate_tx.send(()).unwrap();
        logger.join().await;

        assert_eq!(*timestamps.lock().unwrap(), vec![Some(1_000)]);
    }
}
