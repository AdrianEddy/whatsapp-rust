//! WF8: `<call>` stanzas through `CallDurabilityHook`, acknowledged only after
//! the hook has committed them.
//!
//! Stanzas enter where the read loop hands them over, `Client::process_node`,
//! and run through the real `should_ack` gate, router and call handler. The
//! transport captures what reaches the wire. Every wait is on an event: a hook
//! call, a published event or a sent frame. They hold with and without the
//! call registry; `mc_voip_tests` adds, on this fixture, what only the
//! registry decides.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use crate::client::Client;
use crate::transport::mock::{CapturingMockTransport, CapturingMockTransportFactory};
use crate::types::call_durability::CallDurabilityHook;
use wacore::store::commands::DeviceCommand;
use wacore::types::call::{CallAction, IncomingCall};
use wacore::types::events::{Event, EventHandler, EventInterest, EventKind, Subscription};
use wacore_binary::builder::NodeBuilder;
use wacore_binary::{Jid, Node, Server};

/// The local device.
fn own_device() -> Jid {
    Jid::pn_device("15550000001", 3)
}

/// The caller, by the LID calls arrive from.
pub(super) fn caller() -> Jid {
    Jid::new("111111111111111", Server::Lid)
}

/// What the hook does with one call, in call order.
pub(super) enum Step {
    Commit,
    /// Commit once the test releases it, holding the stanza mid-commit.
    CommitWhenReleased,
    Fail,
}

/// Reports each call it is given, then does what the script says. A call the
/// test did not script fails, so it is reported and visible, never hidden.
struct ScriptedHook {
    steps: Mutex<VecDeque<Step>>,
    calls: async_channel::Sender<IncomingCall>,
    release: async_channel::Receiver<()>,
}

#[async_trait::async_trait]
impl CallDurabilityHook for ScriptedHook {
    async fn on_call(&self, call: &IncomingCall) -> anyhow::Result<()> {
        let step = self.steps.lock().expect("script lock").pop_front();
        self.calls
            .try_send(call.clone())
            .expect("the test holds the call receiver");
        match step {
            Some(Step::Commit) => Ok(()),
            Some(Step::CommitWhenReleased) => {
                self.release
                    .recv()
                    .await
                    .expect("the test releases the held commit");
                Ok(())
            }
            Some(Step::Fail) => Err(anyhow::anyhow!("the store refused the commit")),
            None => Err(anyhow::anyhow!("a hook call the test did not script")),
        }
    }
}

/// Forwards the dispatched events of some kinds to the test.
struct Forward {
    kinds: Vec<EventKind>,
    events: async_channel::Sender<Arc<Event>>,
}

impl EventHandler for Forward {
    fn handle_event(&self, event: Arc<Event>) {
        let _ = self.events.try_send(event);
    }

    fn interest(&self) -> EventInterest {
        EventInterest::of(&self.kinds)
    }
}

/// A connected, logged-in client over a capturing transport, its call
/// durability hook scripted, its sent frames and call events forwarded.
pub(super) struct Fixture {
    pub(super) client: Arc<Client>,
    transport: Arc<CapturingMockTransport>,
    pub(super) calls: async_channel::Receiver<IncomingCall>,
    release: async_channel::Sender<()>,
    frames: async_channel::Receiver<Arc<Event>>,
    pub(super) call_events: async_channel::Receiver<Arc<Event>>,
    _subscriptions: [Subscription; 2],
    _frame_forwarding: crate::SentFrameLease,
}

pub(super) async fn fixture<const N: usize>(steps: [Step; N]) -> Fixture {
    use crate::store::persistence_manager::PersistenceManager;
    use wacore::handshake::NoiseCipher;

    let (calls_tx, calls) = async_channel::unbounded();
    let (release, release_rx) = async_channel::unbounded();
    let hook = Arc::new(ScriptedHook {
        steps: Mutex::new(VecDeque::from(steps)),
        calls: calls_tx,
        release: release_rx,
    });

    let persistence = Arc::new(
        PersistenceManager::new(crate::test_utils::create_test_backend().await)
            .await
            .expect("persistence manager"),
    );
    let factory = CapturingMockTransportFactory::new();
    let transport = factory.transport();
    let (client, _sync_tasks) = Client::builder()
        .with_runtime_arc(Arc::new(crate::runtime_impl::TokioRuntime))
        .with_persistence_manager(persistence)
        .with_transport_factory_arc(Arc::new(factory))
        .with_http_client_arc(Arc::new(crate::test_utils::MockHttpClient))
        .with_call_durability_hook_arc(hook)
        .build()
        .await
        .expect("client builds")
        .into_parts();

    // Wired to the client's observers as the real socket is, so every frame
    // that reaches the transport is also an `Event::SentFrame`.
    let socket = crate::socket::NoiseSocket::with_observers(
        client.runtime.clone(),
        transport.clone() as Arc<dyn crate::transport::Transport>,
        NoiseCipher::new(&[0u8; 32]).expect("32-byte key"),
        NoiseCipher::new(&[0u8; 32]).expect("32-byte key"),
        crate::socket::noise_socket::SendObservers::with_stats(client.stats.clone())
            .with_sent_frames(client.sent_frame_tap.clone()),
    );
    *client.noise_socket.lock().expect("socket slot") = Some(Arc::new(socket));
    client.set_connected_for_test(true);
    client.set_driver_running_for_test(true, std::sync::atomic::Ordering::Release);
    client.enter_live_mode_for_tests();
    client
        .persistence_manager
        .process_command(DeviceCommand::SetId(Some(own_device())))
        .await;

    let (frames_tx, frames) = async_channel::unbounded();
    let (call_events_tx, call_events) = async_channel::unbounded();
    let subscriptions = [
        client.subscribe_handler(Arc::new(Forward {
            kinds: vec![EventKind::SentFrame],
            events: frames_tx,
        })),
        client.subscribe_handler(Arc::new(Forward {
            kinds: vec![EventKind::IncomingCall, EventKind::MissedCall],
            events: call_events_tx,
        })),
    ];
    let frame_forwarding = client.acquire_sent_frame_forwarding();
    Fixture {
        client,
        transport,
        calls,
        release,
        frames,
        call_events,
        _subscriptions: subscriptions,
        _frame_forwarding: frame_forwarding,
    }
}

/// One stanza on the wire: its tag, attributes and its children's tags.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Sent {
    tag: String,
    attrs: BTreeMap<String, String>,
    children: Vec<String>,
}

fn decode(packed: &[u8]) -> Sent {
    let node = wacore_binary::marshal::unmarshal_packed_ref(packed).expect("a sent frame decodes");
    Sent {
        tag: node.tag.as_ref().to_owned(),
        attrs: node
            .attrs
            .iter()
            .map(|(key, value)| (key.as_ref().to_owned(), value.to_string()))
            .collect(),
        children: node
            .children()
            .unwrap_or_default()
            .iter()
            .map(|child| child.tag.as_ref().to_owned())
            .collect(),
    }
}

impl Fixture {
    pub(super) async fn deliver(&self, stanza: &Node) {
        self.client
            .process_node(crate::test_utils::node_to_owned_ref(stanza))
            .await;
    }

    /// Everything that reached the wire so far, in wire order.
    fn wire(&self) -> Vec<Sent> {
        crate::test_utils::decrypt_wire_frames(&self.transport.sent(), &[0u8; 32])
            .iter()
            .map(|packed| decode(packed))
            .collect()
    }

    /// The acks on the wire, and that none is on its way there. Sound at any
    /// instant: an ack holds an outbound-flush guard from before it is queued
    /// until after the transport took its frame.
    fn acks_settled(&self) -> Vec<Sent> {
        assert_eq!(
            self.client.outbound_flush.pending(),
            0,
            "no ack may be on its way"
        );
        self.wire()
            .into_iter()
            .filter(|sent| sent.tag == "ack")
            .collect()
    }

    /// The next frame that reaches the transport.
    async fn next_frame(&self) -> Sent {
        let event = self.frames.recv().await.expect("the bus stays subscribed");
        let Event::SentFrame(sent) = &*event else {
            panic!("only sent frames are forwarded here");
        };
        decode(&sent.plaintext)
    }

    /// The frames that reached the transport until the next ack, that ack last.
    pub(super) async fn frames_until_ack(&self) -> Vec<Sent> {
        let mut frames = Vec::new();
        loop {
            let frame = self.next_frame().await;
            let is_ack = frame.tag == "ack";
            frames.push(frame);
            if is_ack {
                return frames;
            }
        }
    }
}

/// A live 1:1 offer as the server delivers it.
fn offer(stanza_id: &str, call_id: &str) -> Node {
    NodeBuilder::new("call")
        .attr("from", caller())
        .attr("id", stanza_id)
        .attr("t", "1766847151")
        .children([NodeBuilder::new("offer")
            .attr("call-creator", caller())
            .attr("call-id", call_id)
            .children([NodeBuilder::new("audio")
                .attr("enc", "opus")
                .attr("rate", "16000")
                .build()])
            .build()])
        .build()
}

/// The generic ack the router sends for a `<call>` from the caller.
fn call_ack(stanza_id: &str) -> Sent {
    generic_ack(stanza_id, &caller())
}

/// The generic ack the router sends for a `<call>` from `from`.
pub(super) fn generic_ack(stanza_id: &str, from: &Jid) -> Sent {
    Sent {
        tag: "ack".to_owned(),
        attrs: [
            ("class", "call".to_owned()),
            ("id", stanza_id.to_owned()),
            ("to", from.to_string()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
        children: Vec::new(),
    }
}

/// The receipt a live offer is answered with: not an acknowledgement of the
/// stanza, so not gated by the hook.
fn is_offer_receipt(sent: &Sent, stanza_id: &str) -> bool {
    sent.tag == "receipt"
        && sent.attrs.get("id").map(String::as_str) == Some(stanza_id)
        && sent.children == ["offer"]
}

#[tokio::test]
async fn call_hook_before_ack() {
    let fixture = fixture([Step::CommitWhenReleased]).await;
    let delivering = {
        let client = Arc::clone(&fixture.client);
        let stanza = crate::test_utils::node_to_owned_ref(&offer("STANZA-1", "CALL-1"));
        tokio::spawn(async move { client.process_node(stanza).await })
    };

    let call = fixture.calls.recv().await.expect("the hook is called");
    assert!(
        matches!(&call.action, CallAction::Offer { call_id, .. } if call_id == "CALL-1"),
        "{call:?}"
    );
    assert!(!call.offline);
    assert!(
        fixture.acks_settled().is_empty(),
        "no ack while the hook holds the commit"
    );
    // The handler has done its work: the offer was published before the
    // hook was asked.
    let published = fixture
        .call_events
        .recv()
        .await
        .expect("the bus stays subscribed");
    assert!(matches!(&*published, Event::IncomingCall(call) if call.stanza_id == "STANZA-1"));

    fixture.release.try_send(()).expect("the hook waits");
    delivering.await.expect("delivery completes");
    let frames = fixture.frames_until_ack().await;
    assert_eq!(frames.last(), Some(&call_ack("STANZA-1")));
    assert!(fixture.calls.is_empty(), "the hook was asked once");
}

#[tokio::test]
async fn call_hook_error_withholds_ack() {
    let fixture = fixture([Step::Fail, Step::Commit]).await;
    let stanza = offer("STANZA-2", "CALL-2");

    fixture.deliver(&stanza).await;
    let call = fixture.calls.try_recv().expect("the hook was asked");
    assert_eq!(call.stanza_id, "STANZA-2");
    assert!(
        fixture.acks_settled().is_empty(),
        "a refused commit leaves the stanza unacknowledged"
    );
    // The live offer rang, and its receipt answers the ring whatever the hook
    // said.
    let wire = fixture.wire();
    assert_eq!(wire.len(), 1, "{wire:?}");
    assert!(is_offer_receipt(&wire[0], "STANZA-2"), "{wire:?}");

    // The server delivers the stanza again; this time the commit holds.
    fixture.deliver(&stanza).await;
    let call = fixture.calls.try_recv().expect("the hook was asked again");
    assert_eq!(call.stanza_id, "STANZA-2");
    let frames = fixture.frames_until_ack().await;
    assert_eq!(frames.last(), Some(&call_ack("STANZA-2")));
}

#[tokio::test]
async fn offline_offer_reaches_hook_with_video_and_group() {
    let fixture = fixture([Step::Commit, Step::Commit]).await;
    let group: Jid = "120363000000000077@g.us".parse().expect("a group JID");

    // An offer of a group video call, replayed from the offline queue.
    let offline_offer = NodeBuilder::new("call")
        .attr("from", caller())
        .attr("id", "STANZA-3")
        .attr("t", "1766847151")
        .attr("offline", "0")
        .children([NodeBuilder::new("offer")
            .attr("call-creator", caller())
            .attr("call-id", "CALL-3")
            .attr("group-jid", group.clone())
            .children([
                NodeBuilder::new("audio")
                    .attr("enc", "opus")
                    .attr("rate", "16000")
                    .build(),
                NodeBuilder::new("video").attr("enc", "vp8").build(),
            ])
            .build()])
        .build();
    fixture.deliver(&offline_offer).await;
    let call = fixture.calls.try_recv().expect("the hook was asked");
    assert!(call.offline);
    let CallAction::Offer {
        call_id,
        is_video,
        group_jid,
        ..
    } = &call.action
    else {
        panic!("expected the offer, got {call:?}");
    };
    assert_eq!(call_id, "CALL-3");
    assert!(is_video, "the hook sees the call's media");
    assert_eq!(group_jid.as_ref(), Some(&group), "and its group");
    // The bus has only the missed call, without either.
    let published = fixture
        .call_events
        .recv()
        .await
        .expect("the bus stays subscribed");
    assert!(
        matches!(&*published, Event::MissedCall(_)),
        "an offline offer reaches the bus as a missed call: {published:?}"
    );
    let frames = fixture.frames_until_ack().await;
    assert_eq!(
        frames,
        [call_ack("STANZA-3")],
        "no receipt for a call long over"
    );

    // A group call's offer notice, replayed too.
    let offline_notice = NodeBuilder::new("call")
        .attr("from", caller())
        .attr("id", "STANZA-4")
        .attr("t", "1766847152")
        .attr("offline", "0")
        .children([NodeBuilder::new("offer_notice")
            .attr("call-creator", caller())
            .attr("call-id", "CALL-4")
            .attr("media", "video")
            .attr("type", "group")
            .build()])
        .build();
    fixture.deliver(&offline_notice).await;
    let call = fixture.calls.try_recv().expect("the hook was asked");
    assert!(call.offline);
    assert!(
        matches!(
            &call.action,
            CallAction::OfferNotice { call_id, is_video: true, is_group: true, .. }
                if call_id == "CALL-4"
        ),
        "{call:?}"
    );
    let frames = fixture.frames_until_ack().await;
    assert_eq!(frames, [call_ack("STANZA-4")]);
    assert!(
        fixture.calls.is_empty(),
        "each stanza was put to the hook once"
    );
}
