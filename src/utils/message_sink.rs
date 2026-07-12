//! A single-consumer message processor: many cloned `MessageSender`s feed
//! one background task that owns a `MessageHandler`, turning concurrent
//! writers into a single-writer problem with no shared lock.

use std::panic::{AssertUnwindSafe, catch_unwind};

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// How many in-flight messages a `MessageSink` queues before applying
/// backpressure or dropping messages.
#[derive(Debug, Clone, Copy)]
pub enum Capacity {
    Unbounded,
    Bounded {
        size: usize,
        on_full: OverflowPolicy,
    },
}

/// What a `Bounded` `MessageSink` does once its queue is full.
#[derive(Debug, Clone, Copy)]
pub enum OverflowPolicy {
    Block,
    Discard,
}

pub trait MessageHandler: Send + 'static {
    type Message: Send + 'static;

    /// Defaults to `Unbounded`, matching the common case (logging) where a
    /// send must never block the caller.
    const CAPACITY: Capacity = Capacity::Unbounded;

    fn handle(&mut self, message: Self::Message);
}

/// A `MessageHandler::handle` panic, caught per message so one bad message
/// doesn't take the consumer down for every sender. Reporting is left to
/// the caller of `MessageSink::spawn` because a handler that is itself a
/// logger cannot report through its own channel without looping back on
/// itself.
#[derive(Debug, Clone)]
pub struct HandlerFailure {
    pub message: String,
}

impl HandlerFailure {
    fn from_panic(panic: Box<dyn std::any::Any + Send>) -> Self {
        let message = panic
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "handler panicked with a non-string payload".to_string());
        Self { message }
    }
}

/// A cloneable handle for sending messages into a `MessageSink`. Each call
/// site is expected to hold its own clone.
pub enum MessageSender<T> {
    Unbounded(mpsc::UnboundedSender<T>),
    Bounded {
        sender: mpsc::Sender<T>,
        on_full: OverflowPolicy,
    },
}

impl<T> MessageSender<T> {
    /// Sends a message. Only `Bounded` + `OverflowPolicy::Block` can
    /// actually suspend; every other case resolves on the first poll.
    pub async fn send(&self, message: T) {
        match self {
            Self::Unbounded(sender) => {
                let _ = sender.send(message);
            }
            Self::Bounded {
                sender,
                on_full: OverflowPolicy::Block,
            } => {
                let _ = sender.send(message).await;
            }
            Self::Bounded {
                sender,
                on_full: OverflowPolicy::Discard,
            } => {
                let _ = sender.try_send(message);
            }
        }
    }
}

impl<T> Clone for MessageSender<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Unbounded(sender) => Self::Unbounded(sender.clone()),
            Self::Bounded { sender, on_full } => Self::Bounded {
                sender: sender.clone(),
                on_full: *on_full,
            },
        }
    }
}

/// Unifies the two receiver types `tokio::sync::mpsc` uses for bounded and
/// unbounded channels behind a single `recv` call for the consumer loop.
enum MessageReceiver<T> {
    Unbounded(mpsc::UnboundedReceiver<T>),
    Bounded(mpsc::Receiver<T>),
}

impl<T> MessageReceiver<T> {
    async fn recv(&mut self) -> Option<T> {
        match self {
            Self::Unbounded(receiver) => receiver.recv().await,
            Self::Bounded(receiver) => receiver.recv().await,
        }
    }

    fn try_recv(&mut self) -> Result<T, mpsc::error::TryRecvError> {
        match self {
            Self::Unbounded(receiver) => receiver.try_recv(),
            Self::Bounded(receiver) => receiver.try_recv(),
        }
    }
}

/// Owns a `MessageHandler` and a background task that applies messages sent
/// through cloned `MessageSender`s to it, one at a time, in send order.
/// Must be constructed from within a tokio runtime context.
///
/// Shutdown is driven by `join`, not by every `MessageSender` clone being
/// dropped: clones are commonly held all over an application (e.g. by every
/// component that logs), so requiring the caller to track and drop each one
/// would be fragile.
pub struct MessageSink<H: MessageHandler> {
    sender: MessageSender<H::Message>,
    cancel: CancellationToken,
    join_handle: JoinHandle<H>,
}

impl<H: MessageHandler> MessageSink<H> {
    /// Spawns the background task owning `handler`. `on_panic` runs on that
    /// task whenever `handler.handle` unwinds, after which the loop
    /// continues with the next message.
    pub fn spawn(mut handler: H, on_panic: impl Fn(HandlerFailure) + Send + 'static) -> Self {
        // tokio's bounded and unbounded channels are distinct types, so each
        // capacity mode builds its own matching sender/receiver pair here.
        let (sender, receiver) = match H::CAPACITY {
            Capacity::Unbounded => {
                let (tx, rx) = mpsc::unbounded_channel();
                (MessageSender::Unbounded(tx), MessageReceiver::Unbounded(rx))
            }
            Capacity::Bounded { size, on_full } => {
                let (tx, rx) = mpsc::channel(size);
                (
                    MessageSender::Bounded {
                        sender: tx,
                        on_full,
                    },
                    MessageReceiver::Bounded(rx),
                )
            }
        };

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let join_handle = tokio::spawn(async move {
            let mut receiver = receiver;
            // Catch per message so one panicking message doesn't kill the
            // consumer for every other sender; both loops below share this.
            let process = move |handler: &mut H, message: H::Message| {
                if let Err(panic) = catch_unwind(AssertUnwindSafe(|| handler.handle(message))) {
                    on_panic(HandlerFailure::from_panic(panic));
                }
            };

            loop {
                let message = tokio::select! {
                    () = task_cancel.cancelled() => break,
                    message = receiver.recv() => match message {
                        Some(message) => message,
                        None => break,
                    },
                };
                process(&mut handler, message);
            }

            // Cancellation stops the loop above but not messages already
            // queued ahead of it; hand those to the handler before exiting.
            while let Ok(message) = receiver.try_recv() {
                process(&mut handler, message);
            }

            handler
        });

        Self {
            sender,
            cancel,
            join_handle,
        }
    }

    /// Returns a new cloneable handle for sending messages into this sink.
    pub fn sender(&self) -> MessageSender<H::Message> {
        self.sender.clone()
    }

    /// Signals the consumer to stop, drains messages already queued, and
    /// returns the handler once it's done. Safe to call with outstanding
    /// `MessageSender` clones still alive elsewhere; a send racing with or
    /// following this call is not guaranteed to be delivered.
    pub async fn join(self) -> H {
        self.cancel.cancel();
        self.join_handle.await.expect("message sink task panicked")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;

    struct RecordingHandler {
        received: Arc<Mutex<Vec<u32>>>,
    }

    impl MessageHandler for RecordingHandler {
        type Message = u32;

        fn handle(&mut self, message: u32) {
            self.received.lock().unwrap().push(message);
        }
    }

    /// Blocks in `handle` until released via `gate`, to make queue
    /// occupancy deterministic; signals `started` first so a test can wait
    /// for a slot to actually free up.
    struct GatedHandler {
        gate: std::sync::mpsc::Receiver<()>,
        started: std::sync::mpsc::Sender<()>,
        received: Arc<Mutex<Vec<u32>>>,
    }

    impl GatedHandler {
        const fn capacity(size: usize, on_full: OverflowPolicy) -> Capacity {
            Capacity::Bounded { size, on_full }
        }
    }

    struct GatedBlockHandler(GatedHandler);

    impl MessageHandler for GatedBlockHandler {
        type Message = u32;
        const CAPACITY: Capacity = GatedHandler::capacity(1, OverflowPolicy::Block);

        fn handle(&mut self, message: u32) {
            let _ = self.0.started.send(());
            let _ = self.0.gate.recv();
            self.0.received.lock().unwrap().push(message);
        }
    }

    struct GatedDiscardHandler(GatedHandler);

    impl MessageHandler for GatedDiscardHandler {
        type Message = u32;
        const CAPACITY: Capacity = GatedHandler::capacity(1, OverflowPolicy::Discard);

        fn handle(&mut self, message: u32) {
            let _ = self.0.started.send(());
            let _ = self.0.gate.recv();
            self.0.received.lock().unwrap().push(message);
        }
    }

    struct PanicOnHandler {
        panic_on: u32,
        received: Arc<Mutex<Vec<u32>>>,
    }

    impl MessageHandler for PanicOnHandler {
        type Message = u32;

        fn handle(&mut self, message: u32) {
            if message == self.panic_on {
                panic!("boom");
            }
            self.received.lock().unwrap().push(message);
        }
    }

    #[test]
    fn default_capacity_is_unbounded() {
        struct DefaultHandler;
        impl MessageHandler for DefaultHandler {
            type Message = ();
            fn handle(&mut self, _message: ()) {}
        }
        assert!(matches!(DefaultHandler::CAPACITY, Capacity::Unbounded));
    }

    #[tokio::test]
    async fn unbounded_send_never_waits_on_the_consumer() {
        let (gate_tx, gate_rx) = std::sync::mpsc::channel();
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = MessageSink::spawn(
            GatedBlockHandlerUnbounded {
                gate: gate_rx,
                received: received.clone(),
            },
            |_| {},
        );
        let sender = sink.sender();

        tokio::time::timeout(Duration::from_millis(200), async {
            sender.send(1).await;
            sender.send(2).await;
            sender.send(3).await;
        })
        .await
        .expect("unbounded sends should not block on a stuck consumer");

        gate_tx.send(()).unwrap();
        gate_tx.send(()).unwrap();
        gate_tx.send(()).unwrap();
        sink.join().await;

        assert_eq!(*received.lock().unwrap(), vec![1, 2, 3]);
    }

    struct GatedBlockHandlerUnbounded {
        gate: std::sync::mpsc::Receiver<()>,
        received: Arc<Mutex<Vec<u32>>>,
    }

    impl MessageHandler for GatedBlockHandlerUnbounded {
        type Message = u32;

        fn handle(&mut self, message: u32) {
            let _ = self.gate.recv();
            self.received.lock().unwrap().push(message);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bounded_block_applies_backpressure() {
        let (gate_tx, gate_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = MessageSink::spawn(
            GatedBlockHandler(GatedHandler {
                gate: gate_rx,
                started: started_tx,
                received: received.clone(),
            }),
            |_| {},
        );
        let sender = sink.sender();

        sender.send(1).await;
        started_rx.recv().unwrap(); // message 1 dequeued, handler blocked on the gate
        sender.send(2).await; // fills the one-slot queue

        // No free slot and the consumer is busy: polling this send once must
        // not resolve it. `tokio_test` polls with a mock waker directly,
        // rather than inferring "still pending" from elapsed wall-clock time.
        let pending_sender = sender.clone();
        let mut send_task = tokio_test::task::spawn(pending_sender.send(3));
        tokio_test::assert_pending!(send_task.poll());

        gate_tx.send(()).unwrap(); // unblocks handle(1)
        started_rx.recv().unwrap(); // message 2 dequeued: a slot just freed up
        assert!(send_task.is_woken());
        tokio_test::assert_ready!(send_task.poll()); // message 3 now enqueued

        gate_tx.send(()).unwrap(); // unblocks handle(2)
        started_rx.recv().unwrap(); // message 3 dequeued
        gate_tx.send(()).unwrap(); // unblocks handle(3)

        let handler = sink.join().await;

        assert_eq!(*handler.0.received.lock().unwrap(), vec![1, 2, 3]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bounded_discard_drops_messages_once_full() {
        let (gate_tx, gate_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = MessageSink::spawn(
            GatedDiscardHandler(GatedHandler {
                gate: gate_rx,
                started: started_tx,
                received: received.clone(),
            }),
            |_| {},
        );
        let sender = sink.sender();

        // `try_send` isn't synchronized with the consumer dequeuing, so wait
        // on `started` to know a slot has actually freed up.
        sender.send(1).await;
        started_rx.recv().unwrap();
        sender.send(2).await; // fills the one-slot queue
        sender.send(3).await; // queue full: dropped

        gate_tx.send(()).unwrap();
        started_rx.recv().unwrap();
        gate_tx.send(()).unwrap();
        let handler = sink.join().await;

        assert_eq!(*handler.0.received.lock().unwrap(), vec![1, 2]);
    }

    #[tokio::test]
    async fn panics_are_isolated_per_message() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let failures = Arc::new(Mutex::new(Vec::new()));
        let failures_for_callback = failures.clone();
        let sink = MessageSink::spawn(
            PanicOnHandler {
                panic_on: 2,
                received: received.clone(),
            },
            move |failure| failures_for_callback.lock().unwrap().push(failure.message),
        );
        let sender = sink.sender();

        for message in [1, 2, 3] {
            sender.send(message).await;
        }
        sink.join().await;

        assert_eq!(*received.lock().unwrap(), vec![1, 3]);
        assert_eq!(failures.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn cloned_senders_deliver_to_a_single_handler() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = MessageSink::spawn(
            RecordingHandler {
                received: received.clone(),
            },
            |_| {},
        );
        let first = sink.sender();
        let second = sink.sender();

        first.send(1).await;
        second.send(2).await;
        sink.join().await;

        let mut got = received.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, vec![1, 2]);
    }

    #[tokio::test]
    async fn join_returns_the_handler_even_while_a_sender_is_still_held() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = MessageSink::spawn(
            RecordingHandler {
                received: received.clone(),
            },
            |_| {},
        );
        // `join` must not depend on this clone being dropped: senders are
        // commonly held elsewhere in an application for its entire lifetime.
        let sender = sink.sender();
        sender.send(42).await;

        let handler = tokio::time::timeout(Duration::from_millis(200), sink.join())
            .await
            .expect("join should not wait for outstanding senders to be dropped");
        assert_eq!(*handler.received.lock().unwrap(), vec![42]);
    }
}
