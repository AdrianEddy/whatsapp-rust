//! WF30: a socket's teardown answers every send job still queued. The sender
//! task's future owns the queue's receiving end ([`SendQueue`]), whose drop
//! closes the queue and drops the jobs left in it, so a caller whose job was
//! still queued when the task was aborted reads `channel_closed` from
//! [`NoiseSocket::await_send`] instead of waiting for good, as the
//! unified-session task did when the link's 515 tore the registration
//! connection down under its queued `<ib>`.
//!
//! The runtime holds each task it is given until the test starts it, so a test
//! decides whether the sender ever ran, and it reports a task's end once the
//! task's future is gone. The transport's write never completes, so the sender
//! holds the job it writes and every later one stays queued. Nothing waits on a
//! clock.

use super::*;
use crate::socket::error::EncryptSendErrorKind;
use async_trait::async_trait;
use bytes::Bytes;
use futures::FutureExt as _;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A task the runtime was given: held, unpolled, until the test starts it on
/// tokio.
enum Spawned {
    Held(Task),
    Running(tokio::task::AbortHandle),
    Aborted,
}

/// A task's future whose end is heard once the future itself is dropped,
/// whatever ended it: its completion, an abort, or a drop before its first poll.
struct Reported {
    future: Option<Task>,
    ended: Option<oneshot::Sender<()>>,
}

impl Future for Reported {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.future
            .as_mut()
            .expect("a task is polled only before its drop")
            .as_mut()
            .poll(cx)
    }
}

impl Drop for Reported {
    fn drop(&mut self) {
        // The future first, so its end is heard only once it is gone.
        drop(self.future.take());
        drop(self.ended.take());
    }
}

/// A task the runtime was given: its state, and the receiver that hears its
/// end.
struct Given {
    task: Arc<Mutex<Spawned>>,
    ended: oneshot::Receiver<()>,
}

/// The runtime double (the module doc). An abort before the start drops the
/// task's future at once, unpolled, as an executor drops a task cancelled
/// before its first poll; after it, tokio drops it.
#[derive(Default)]
struct HeldRuntime {
    given: Mutex<Vec<Given>>,
}

impl HeldRuntime {
    /// The one task the socket gave the runtime, its sender, started on tokio
    /// when `start`: the receiver that hears its end.
    fn sender(&self, start: bool) -> oneshot::Receiver<()> {
        let mut given = self.given.lock().expect("the runtime's tasks");
        assert_eq!(given.len(), 1, "a socket spawns its sender alone");
        let Given { task, ended } = given.pop().expect("one task");
        if start {
            let mut task = task.lock().expect("the sender's task");
            let Spawned::Held(future) = std::mem::replace(&mut *task, Spawned::Aborted) else {
                panic!("the sender is held until started");
            };
            *task = Spawned::Running(tokio::spawn(future).abort_handle());
        }
        ended
    }
}

#[async_trait]
impl Runtime for HeldRuntime {
    fn spawn(&self, future: Task) -> AbortHandle {
        let (ended_tx, ended) = oneshot::channel();
        let reported: Task = Box::pin(Reported {
            future: Some(future),
            ended: Some(ended_tx),
        });
        let task = Arc::new(Mutex::new(Spawned::Held(reported)));
        self.given.lock().expect("the runtime's tasks").push(Given {
            task: task.clone(),
            ended,
        });
        AbortHandle::new(move || {
            let was = std::mem::replace(&mut *task.lock().expect("the task"), Spawned::Aborted);
            match was {
                Spawned::Held(future) => drop(future),
                Spawned::Running(running) => running.abort(),
                Spawned::Aborted => {}
            }
        })
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(tokio::time::sleep(duration))
    }

    fn spawn_blocking(
        &self,
        f: Box<dyn FnOnce() + Send + 'static>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(f)
                .await
                .expect("the blocking work");
        })
    }

    fn yield_now(&self) -> Option<Pin<Box<dyn Future<Output = ()> + Send>>> {
        None
    }
}

/// A transport whose writes never complete; the first tells the test it began.
#[derive(Default)]
struct StalledTransport {
    writing: Mutex<Option<oneshot::Sender<()>>>,
}

#[async_trait]
impl Transport for StalledTransport {
    async fn send(&self, _data: Bytes) -> std::result::Result<(), anyhow::Error> {
        let writing = self.writing.lock().expect("the write's signal").take();
        if let Some(writing) = writing {
            let _ = writing.send(());
        }
        std::future::pending().await
    }

    async fn disconnect(&self) {}
}

fn cipher() -> NoiseCipher {
    NoiseCipher::new(&[0x30; 32]).expect("a 32-byte key")
}

/// What `receiver`'s caller reads now; `None` while it still waits.
fn answer(receiver: oneshot::Receiver<SendResult>) -> Option<SendResult> {
    NoiseSocket::await_send(receiver).now_or_never()
}

fn assert_closed(what: &str, answer: Option<SendResult>) {
    match answer {
        Some(Err(error)) if matches!(error.kind, EncryptSendErrorKind::ChannelClosed) => {}
        other => panic!("{what}: answered {other:?}, not channel_closed"),
    }
}

/// Jobs queued behind a write the teardown cuts: the sender holds the first
/// in a write that never completes, two more wait in the queue, and the
/// socket's teardown (`abort_sender`) answers all three `channel_closed` once
/// the task's future is gone. A send after the teardown is refused at once.
#[tokio::test]
async fn jobs_queued_behind_a_write_the_teardown_cuts_are_answered() {
    let runtime = Arc::new(HeldRuntime::default());
    let (writing, wrote) = oneshot::channel();
    let transport = Arc::new(StalledTransport {
        writing: Mutex::new(Some(writing)),
    });
    let socket = NoiseSocket::new(runtime.clone(), transport, cipher(), cipher());
    let sender_ended = runtime.sender(true);

    let held = socket
        .enqueue_send(Bytes::from_static(b"held by the write"))
        .await
        .expect("queued");
    wrote.await.expect("the sender writes the first job");
    let queued = [
        socket
            .enqueue_send(Bytes::from_static(b"queued behind it"))
            .await
            .expect("queued"),
        socket
            .enqueue_send(Bytes::from_static(b"and behind that"))
            .await
            .expect("queued"),
    ];

    socket.abort_sender();
    assert!(
        sender_ended.await.is_err(),
        "a task's end is its future's drop, never a message"
    );
    assert_closed("the job the write held", answer(held));
    for (at, receiver) in queued.into_iter().enumerate() {
        assert_closed(&format!("queued job {at}"), answer(receiver));
    }
    let after = socket
        .enqueue_send(Bytes::from_static(b"after the teardown"))
        .await;
    assert!(
        matches!(&after, Err(error) if matches!(error.kind, EncryptSendErrorKind::ChannelClosed)),
        "a send after the teardown: {after:?}"
    );
}

/// A job queued before the sender ever ran, the link's race at no latency (the
/// frame queued and the sender woken, but not yet run, when the 515's teardown
/// aborts it): the abort drops the sender's future unpolled, and the job's
/// caller is answered `channel_closed`.
#[tokio::test]
async fn a_job_queued_before_the_sender_ever_ran_is_answered() {
    let runtime = Arc::new(HeldRuntime::default());
    let socket = NoiseSocket::new(
        runtime.clone(),
        Arc::new(StalledTransport::default()),
        cipher(),
        cipher(),
    );
    let mut sender_ended = runtime.sender(false);
    let queued = socket
        .enqueue_send(Bytes::from_static(b"queued"))
        .await
        .expect("queued");

    socket.abort_sender();
    assert!(
        sender_ended.try_recv().is_err(),
        "the abort dropped the sender's future, which never ran"
    );
    assert_closed("the queued job", answer(queued));
}
