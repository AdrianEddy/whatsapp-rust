//! WF31: a live receive's new Signal state is durable only after the plaintext
//! it produced is. A client over a probe of an `InMemoryBackend` that the test
//! also reads (the store of each "process" in turn), with an inbound durability
//! hook and in live mode, receives a peer's messages through
//! `handle_incoming_message` while the store parks or refuses the message's
//! journal row (`replace_pending_inbound_batch_if`, the commit's one write
//! before the hook). Every live flush path then runs (the coalesced
//! write-behind's and session establishment's batch-safe flush,
//! `flush_pending_signal_state`, a send's pre-wire gate with a lease raised on
//! another address, the teardown's settle), and the store must still hold the
//! peer's session, or group sender key, as it was before the message. Then the
//! row lands and the advance follows it; or the process ends before it (the
//! delivery's task aborted, or the refused stanza ended) and a second client on
//! the same store, standing for the next process, decrypts the redelivery again
//! and commits it once. At the pin the flushes wrote the advance, and the
//! redelivery decrypted as a duplicate that the client acknowledged with
//! nothing committed. A stanza that the drain's end or a reconnect overtakes
//! (its permit suspended for an identity recovery while the drain ends; a live
//! worker that outlives a teardown) holds what it decrypts afterwards, and a
//! plaintext whose refused row a later plaintext of the message commits is
//! journaled by that commit. Under a receive's scope the store adapter refuses
//! a commit that carries no checkout key. Every wait is on an event: the parked
//! write's arrival, a parked stanza's announcement, the delivery's end, the
//! hook's commit.
//!
//! WF33, at the end: a drain decrypt that a teardown's timed-out settle
//! overtakes between its coverage decision and its stores keeps nothing (the
//! cache refuses its stores under the recovery epoch it sampled before the
//! decision), and a refused store, that or a stale checkout's restore, is an
//! interruption: nothing reports the stanza undecryptable or answers it, on the
//! next connection's socket or anywhere, and the redelivery decrypts again. The
//! settle's timeout runs on the test's paused clock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::client::Client;
use crate::flush_scope::DrainOutcome;
use crate::store::release::tests::ProbeBackend;
use crate::store::signal_adapter::SignalProtocolStoreAdapter;
use crate::transport::mock::CapturingMockTransport;
use crate::types::durability_hook::{InboundDurabilityHook, InboundMessage, UndecryptableCause};
use wacore::libsignal::protocol::{
    CiphertextMessage, GenericSignedPreKey as _, IdentityKey, KeyPair, PreKeyBundle, PreKeyRecord,
    PreKeyStore as _, ProtocolAddress, SessionCheckoutStoreResult, SessionRecord,
    SessionStore as _, SignedPreKeyStore as _, UsePQRatchet,
    create_sender_key_distribution_message, group_encrypt, message_encrypt, process_prekey_bundle,
};
use wacore::session_engine::publication::SignalCommitOutcome;
use wacore::store::commands::DeviceCommand;
use wacore::store::in_memory::InMemoryBackend;
use wacore::store::traits::SignalStore as _;
use wacore::types::jid::{JidExt as _, make_sender_key_name};
use wacore_binary::builder::NodeBuilder;
use wacore_binary::{Jid, Node};
use waproto::whatsapp as wa;

/// The commit's journal-row write, which the probe parks or refuses.
const JOURNAL_ROW: &str = "replace_pending_inbound_batch_if";
/// A fixed stanza time, old enough that nothing asks the primary phone.
const STANZA_TIME: &str = "1700000000";
const ALICE: &str = "15550003101@s.whatsapp.net";
const BOB: &str = "15550003102@s.whatsapp.net";
const GROUP: &str = "120363000000003101@g.us";

fn own_device() -> Jid {
    Jid::pn_device("15550003100", 3)
}

fn jid(text: &str) -> Jid {
    text.parse().expect("a JID")
}

/// The ids of the messages the hook committed, in commit order, and of those
/// reported to it undecryptable.
#[derive(Default)]
struct Hook {
    committed: Mutex<Vec<String>>,
    undecryptable: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl InboundDurabilityHook for Hook {
    async fn on_messages(
        &self,
        _client: Arc<Client>,
        batch: &[InboundMessage],
    ) -> anyhow::Result<()> {
        self.committed
            .lock()
            .unwrap()
            .extend(batch.iter().map(|item| item.info.id.to_string()));
        Ok(())
    }

    async fn on_undecryptable(
        &self,
        _client: Arc<Client>,
        info: &wacore::types::message::MessageInfo,
        _cause: UndecryptableCause,
    ) -> anyhow::Result<()> {
        self.undecryptable.lock().unwrap().push(info.id.to_string());
        Ok(())
    }
}

impl Hook {
    fn times(&self, id: &str) -> usize {
        self.committed
            .lock()
            .unwrap()
            .iter()
            .filter(|committed| *committed == id)
            .count()
    }

    fn reported_undecryptable(&self, id: &str) -> bool {
        self.undecryptable
            .lock()
            .unwrap()
            .iter()
            .any(|reported| reported == id)
    }
}

/// One process on the store: its client, its hook, and the probe's control of
/// the journal-row write.
struct Process {
    client: Arc<Client>,
    hook: Arc<Hook>,
    /// The row write parks while set: it announces itself on `parked`, then
    /// waits for `release`.
    park: Arc<AtomicBool>,
    parked: async_channel::Receiver<()>,
    release: async_channel::Sender<()>,
    /// The row write is refused, before it applies, while set.
    refuse: Arc<AtomicBool>,
}

impl Process {
    /// A process on `store`: a client logged in as [`own_device`], connected
    /// over a capturing transport, in live mode, with the hook registered,
    /// its device saved (the next process loads it).
    async fn on(store: &Arc<InMemoryBackend>) -> Self {
        Self::parking(store, JOURNAL_ROW).await
    }

    /// [`Self::on`], with the probe parking the store's `method` instead of
    /// the journal-row write (which it still refuses on request).
    async fn parking(store: &Arc<InMemoryBackend>, method: &'static str) -> Self {
        let (mut probe, _) = ProbeBackend::new();
        probe.backend = store.clone();
        let park = Arc::new(AtomicBool::new(false));
        let refuse = Arc::new(AtomicBool::new(false));
        let (parked_tx, parked) = async_channel::unbounded();
        let (release, release_rx) = async_channel::unbounded();
        probe.gate_method = method;
        probe.gate_enabled = Some(park.clone());
        probe.entered = Some(parked_tx);
        probe.gate = Some(release_rx);
        probe.fail_before_method = Some((JOURNAL_ROW, refuse.clone()));
        let client = crate::test_utils::create_test_client_with_backend(Arc::new(probe)).await;
        let hook = Arc::new(Hook::default());
        client
            .inbound_durability_hook
            .set(hook.clone())
            .ok()
            .expect("no hook yet");
        connect(&client);
        client
            .persistence_manager
            .process_command(DeviceCommand::SetId(Some(own_device())))
            .await;
        client
            .persistence_manager
            .flush()
            .await
            .expect("the device is saved");
        Self {
            client,
            hook,
            park,
            parked,
            release,
            refuse,
        }
    }

    /// The next connection's socket, as a reconnect installs it; its
    /// transport records what is written to it.
    fn reconnect(&self) -> Arc<CapturingMockTransport> {
        connect(&self.client)
    }

    /// The stanza, received to its end.
    async fn receive(&self, stanza: &Node) {
        self.client
            .clone()
            .handle_incoming_message(crate::test_utils::node_to_owned_ref(stanza))
            .await;
    }

    /// Every live flush path, each completing: the batch-safe flush the
    /// coalesced write-behind and session establishment run,
    /// `flush_pending_signal_state`, a send's pre-wire gate (a lease raised
    /// on bob's session makes it flush), and the teardown's settle.
    async fn flush_every_way(&self) {
        self.client
            .flush_signal_cache_batch_safe()
            .await
            .expect("the coalesced flush");
        self.client
            .flush_pending_signal_state()
            .await
            .expect("flush_pending_signal_state");
        let mut leased = SessionRecord::new_fresh();
        leased.reserve_sender_chain_counters(0);
        self.client
            .signal_cache
            .put_session(&jid(BOB).to_protocol_address(), leased)
            .await;
        assert!(
            matches!(
                self.client.confirm_signal_state_pre_wire().await,
                Ok(SignalCommitOutcome::CommittedWrite)
            ),
            "the pre-wire gate flushed for the raised lease"
        );
        assert_eq!(
            self.client
                .teardown_inbound_commits_bounded(std::time::Duration::from_secs(3600))
                .await,
            DrainOutcome::Completed,
            "the teardown's settle flushed"
        );
    }
}

/// Connects `client` over a capturing transport, which it returns.
fn connect(client: &Client) -> Arc<CapturingMockTransport> {
    let transport = Arc::new(CapturingMockTransport::new());
    let socket = crate::socket::NoiseSocket::new(
        Arc::new(crate::runtime_impl::TokioRuntime),
        transport.clone(),
        wacore::handshake::NoiseCipher::new(&[0; 32]).unwrap(),
        wacore::handshake::NoiseCipher::new(&[0; 32]).unwrap(),
    );
    *client.noise_socket.lock().unwrap() = Some(Arc::new(socket));
    client.set_connected_for_test(true);
    transport
}

/// The peer, a client of its own holding its side of the sessions.
struct Peer {
    address: ProtocolAddress,
    /// The client under test, as the peer addresses it.
    target: ProtocolAddress,
    stores: SignalProtocolStoreAdapter,
    _client: Arc<Client>,
}

impl Peer {
    /// Opens the peer's side of a session from a bundle of `client`'s keys
    /// with a fresh one-time prekey `prekey_id`.
    async fn new(client: &Arc<Client>, jid_text: &str, prekey_id: u32) -> Self {
        let mut rng = rand::make_rng::<rand::rngs::StdRng>();
        let snapshot = client.persistence_manager.get_device_snapshot();
        let own = snapshot.pn.clone().expect("the process sets its own JID");
        let mut adapter = client.signal_adapter();
        let signed = adapter
            .signed_pre_key_store
            .get_signed_pre_key(1.into())
            .await
            .expect("the client's signed prekey");
        let prekey = KeyPair::generate(&mut rng);
        adapter
            .pre_key_store
            .save_pre_key(
                prekey_id.into(),
                &PreKeyRecord::new(prekey_id.into(), &prekey),
            )
            .await
            .expect("the one-time prekey is stored");
        let bundle = PreKeyBundle::new(
            snapshot.core.registration_id,
            u32::from(own.device).into(),
            Some((prekey_id.into(), prekey.public_key)),
            1.into(),
            signed.public_key().expect("signed prekey public key"),
            signed.signature().expect("signed prekey signature"),
            IdentityKey::new(snapshot.core.identity_key.public_key),
        )
        .expect("a valid bundle");
        let peer_client = crate::test_utils::create_test_client().await;
        let mut stores = peer_client.signal_adapter();
        let target = own.to_non_ad().to_protocol_address();
        process_prekey_bundle(
            &target,
            &mut stores.session_store,
            &mut stores.identity_store,
            &bundle,
            &mut rng,
            UsePQRatchet::No,
        )
        .await
        .expect("the peer accepts the bundle");
        Self {
            address: jid(jid_text).to_protocol_address(),
            target,
            stores,
            _client: peer_client,
        }
    }

    /// `message` encrypted as the stanza's next session `<enc>`.
    async fn encrypt(&mut self, message: &wa::Message) -> (&'static str, Vec<u8>) {
        let ciphertext = message_encrypt(
            &wacore::messages::MessageUtils::encode_and_pad(message),
            &self.target,
            &mut self.stores.session_store,
            &mut self.stores.identity_store,
        )
        .await
        .expect("the peer encrypts");
        match ciphertext {
            CiphertextMessage::PreKeySignalMessage(message) => {
                ("pkmsg", message.serialized().to_vec())
            }
            CiphertextMessage::SignalMessage(message) => ("msg", message.serialized().to_vec()),
            _ => panic!("a session ciphertext"),
        }
    }

    /// A one-to-one text stanza.
    async fn text(&mut self, id: &str) -> Node {
        let enc = self.encrypt(&text(id)).await;
        stanza(ALICE, None, id, &[enc])
    }

    /// The group stanza that hands the client the peer's sender key for
    /// [`GROUP`] (a session `<enc>` carrying the distribution) and its first
    /// text with it.
    async fn joining_group_text(&mut self, id: &str) -> Node {
        let mut rng = rand::make_rng::<rand::rngs::StdRng>();
        let chain = self.chain();
        let distribution = create_sender_key_distribution_message(
            &chain,
            &mut self.stores.sender_key_store,
            &mut rng,
        )
        .await
        .expect("the peer creates its sender key");
        let mut skdm = wa::message::SenderKeyDistributionMessage::default();
        skdm.group_id = Some(GROUP.to_owned());
        skdm.axolotl_sender_key_distribution_message = Some(distribution.serialized().to_vec());
        let mut carrier = wa::Message::default();
        carrier.sender_key_distribution_message = buffa::MessageField::some(skdm);
        let session = self.encrypt(&carrier).await;
        let group = self.group_enc(id).await;
        stanza(GROUP, Some(ALICE), id, &[session, group])
    }

    /// A group text stanza on the sender key the peer already distributed.
    async fn group_text(&mut self, id: &str) -> Node {
        let enc = self.group_enc(id).await;
        stanza(GROUP, Some(ALICE), id, &[enc])
    }

    async fn group_enc(&mut self, id: &str) -> (&'static str, Vec<u8>) {
        let mut rng = rand::make_rng::<rand::rngs::StdRng>();
        let chain = self.chain();
        let ciphertext = group_encrypt(
            &mut self.stores.sender_key_store,
            &chain,
            &wacore::messages::MessageUtils::encode_and_pad(&text(id)),
            &mut rng,
        )
        .await
        .expect("the peer encrypts for the group");
        ("skmsg", ciphertext.serialized().to_vec())
    }

    /// The peer's sender-key chain in [`GROUP`], as both sides name it.
    fn chain(&self) -> wacore::libsignal::store::sender_key_name::SenderKeyName {
        make_sender_key_name(&jid(GROUP), &self.address)
    }
}

fn text(id: &str) -> wa::Message {
    let mut message = wa::Message::default();
    message.conversation = Some(format!("text {id}"));
    message
}

fn stanza(from: &str, participant: Option<&str>, id: &str, encs: &[(&str, Vec<u8>)]) -> Node {
    let mut node = NodeBuilder::new("message")
        .attr("from", from)
        .attr("id", id)
        .attr("t", STANZA_TIME)
        .attr("type", "text");
    if let Some(participant) = participant {
        node = node.attr("participant", participant);
    }
    node.children(encs.iter().map(|(kind, bytes)| {
        NodeBuilder::new("enc")
            .attr("v", "2")
            .attr("type", *kind)
            .bytes(bytes.clone())
            .build()
    }))
    .build()
}

/// The state the store holds for what the scenario's message advances: alice's
/// session, or her sender key in the group.
#[derive(Clone, Copy)]
enum Ratchet {
    Session,
    SenderKey,
}

impl Ratchet {
    async fn stored(self, store: &InMemoryBackend, peer: &Peer) -> Option<Vec<u8>> {
        match self {
            Self::Session => store
                .get_session(peer.address.as_str())
                .await
                .unwrap()
                .map(|bytes| bytes.to_vec()),
            Self::SenderKey => store
                .get_sender_key(peer.chain().cache_key())
                .await
                .unwrap(),
        }
    }

    /// The peer's first message, which sets the ratchet up: the session's
    /// first text, or the group's join and first text.
    async fn setup(self, peer: &mut Peer) -> Node {
        match self {
            Self::Session => peer.text("WF31-SETUP").await,
            Self::SenderKey => peer.joining_group_text("WF31-SETUP").await,
        }
    }

    async fn message(self, peer: &mut Peer, id: &str) -> Node {
        match self {
            Self::Session => peer.text(id).await,
            Self::SenderKey => peer.group_text(id).await,
        }
    }
}

/// The first process with alice's ratchet set up and flushed: the process, the
/// peer, and the ratchet's stored bytes.
async fn settled(store: &Arc<InMemoryBackend>, ratchet: Ratchet) -> (Process, Peer, Vec<u8>) {
    let process = Process::on(store).await;
    let mut alice = Peer::new(&process.client, ALICE, 31_001).await;
    process.receive(&ratchet.setup(&mut alice).await).await;
    assert_eq!(
        process.hook.times("WF31-SETUP"),
        1,
        "the setup text committed"
    );
    process
        .client
        .flush_signal_cache()
        .await
        .expect("the setup's advance flushed");
    let settled = ratchet
        .stored(store, &alice)
        .await
        .expect("the ratchet is stored");
    (process, alice, settled)
}

/// While a live message's journal row is being written, no flush makes its
/// ratchet advance durable; once the row lands, the next flush does.
async fn advance_waits_for_its_row(ratchet: Ratchet) {
    let store = Arc::new(InMemoryBackend::new());
    let (process, mut alice, settled) = settled(&store, ratchet).await;
    let m = ratchet.message(&mut alice, "WF31-ROW").await;
    process.park.store(true, Ordering::SeqCst);
    let delivery = tokio::spawn({
        let client = process.client.clone();
        let node = crate::test_utils::node_to_owned_ref(&m);
        async move { client.handle_incoming_message(node).await }
    });
    process
        .parked
        .recv()
        .await
        .expect("the journal row's write parks");
    process.flush_every_way().await;
    assert_eq!(
        ratchet.stored(&store, &alice).await,
        Some(settled.clone()),
        "the message's advance is not durable while its journal row isn't"
    );
    process.release.send(()).await.unwrap();
    delivery.await.expect("the delivery ends");
    assert_eq!(process.hook.times("WF31-ROW"), 1);
    process.client.flush_signal_cache().await.unwrap();
    assert_ne!(
        ratchet.stored(&store, &alice).await,
        Some(settled),
        "the advance follows its durable row"
    );
}

/// A live message's journal row is being written when the process ends: no
/// flush made its advance durable meanwhile, so the next process decrypts the
/// redelivery again and commits it once.
async fn process_ends_before_the_row(ratchet: Ratchet) {
    let store = Arc::new(InMemoryBackend::new());
    let (process, mut alice, settled) = settled(&store, ratchet).await;
    let m = ratchet.message(&mut alice, "WF31-END").await;
    process.park.store(true, Ordering::SeqCst);
    let delivery = tokio::spawn({
        let client = process.client.clone();
        let node = crate::test_utils::node_to_owned_ref(&m);
        async move { client.handle_incoming_message(node).await }
    });
    process
        .parked
        .recv()
        .await
        .expect("the journal row's write parks");
    process.flush_every_way().await;
    let at_the_end = ratchet.stored(&store, &alice).await;
    // The process ends here, its row never written.
    delivery.abort();
    assert!(delivery.await.expect_err("aborted").is_cancelled());
    let next = Process::on(&store).await;
    next.receive(&m).await;
    assert_eq!(
        next.hook.times("WF31-END"),
        1,
        "the redelivery decrypts again and commits the message once"
    );
    assert_eq!(process.hook.times("WF31-END"), 0);
    assert_eq!(
        at_the_end,
        Some(settled),
        "the message's advance was not durable when its process ended"
    );
}

/// The store refuses a live message's journal row: the stanza ends with its
/// plaintext in this process alone, every flush after it leaves the ratchet
/// as it was before the message, and after a restart the redelivery decrypts
/// again and commits once.
async fn refused_row_then_a_restart(ratchet: Ratchet) {
    let store = Arc::new(InMemoryBackend::new());
    let (process, mut alice, settled) = settled(&store, ratchet).await;
    let m = ratchet.message(&mut alice, "WF31-REFUSED").await;
    process.refuse.store(true, Ordering::SeqCst);
    process.receive(&m).await;
    assert_eq!(process.hook.times("WF31-REFUSED"), 0, "nothing committed");
    process.refuse.store(false, Ordering::SeqCst);
    process.flush_every_way().await;
    let after_the_flushes = ratchet.stored(&store, &alice).await;
    let next = Process::on(&store).await;
    next.receive(&m).await;
    assert_eq!(
        next.hook.times("WF31-REFUSED"),
        1,
        "the redelivery decrypts again and commits the message once"
    );
    assert_eq!(
        after_the_flushes,
        Some(settled),
        "the refused message's advance never reached the store"
    );
}

/// A live stanza is admitted, and before it decrypts a teardown runs to its
/// end (the generation bump, the settle, the next connection's drain pool and
/// batcher). Decrypting under its retired permit, the stanza isn't covered by
/// that drain, so every flush, the drain's own among them, leaves the ratchet
/// as it was before the message; after the process ends, the redelivery
/// decrypts again and commits once.
async fn admitted_before_a_reconnect(ratchet: Ratchet) {
    let store = Arc::new(InMemoryBackend::new());
    let (process, mut alice, settled) = settled(&store, ratchet).await;
    let m = ratchet.message(&mut alice, "WF31-STRADDLE").await;
    let retention = &process.client.inbound_commit_batch.live_retention;
    retention.admitted_pause.arm();
    retention.pause_stage.store(true, Ordering::Release);
    let delivery = tokio::spawn({
        let client = process.client.clone();
        let node = crate::test_utils::node_to_owned_ref(&m);
        async move { client.handle_incoming_message(node).await }
    });
    retention.admitted_pause.reached().await;
    process.client.cleanup_connection_state().await;
    assert!(
        process.client.inbound_commit_batch.is_active(),
        "the next connection drains"
    );
    retention.admitted_pause.release();
    // Decrypted; its plaintext isn't enqueued yet.
    retention.stage_ready.notified().await;
    process.flush_every_way().await;
    let at_the_end = ratchet.stored(&store, &alice).await;
    // The process ends here, the message's row never written.
    delivery.abort();
    assert!(delivery.await.expect_err("aborted").is_cancelled());
    let next = Process::on(&store).await;
    next.receive(&m).await;
    assert_eq!(
        next.hook.times("WF31-STRADDLE"),
        1,
        "the redelivery decrypts again and commits the message once"
    );
    assert_eq!(
        at_the_end,
        Some(settled),
        "what the stanza decrypted after the teardown was not durable when its process ended"
    );
}

#[tokio::test]
async fn a_stanza_admitted_before_a_reconnect_holds_what_it_decrypts_after_it() {
    admitted_before_a_reconnect(Ratchet::Session).await;
}

#[tokio::test]
async fn a_group_stanza_admitted_before_a_reconnect_holds_what_it_decrypts_after_it() {
    admitted_before_a_reconnect(Ratchet::SenderKey).await;
}

/// During the drain alice's text meets an untrusted identity, and while the
/// identity recovery has the stanza's permit suspended the drain ends (the
/// tail commit and the batcher's switch to live, then the live pool). The
/// stanza comes back on a live permit, so its retry decrypt is held: every
/// live flush while its row is being written leaves alice's session as it
/// was, and after the process ends the redelivery decrypts again and commits
/// once.
#[tokio::test]
async fn an_identity_recovery_that_resumes_live_holds_its_retry() {
    use crate::store::signal_adapter::strict_identity_fixture::Rejection;
    let store = Arc::new(InMemoryBackend::new());
    let (process, mut alice, settled) = settled(&store, Ratchet::Session).await;
    let m = alice.text("WF31-RESUMED").await;
    let client = &process.client;
    client.enter_drain_mode_for_tests();
    let generation = client.connection_generation.load(Ordering::Acquire);
    let suspension = client.inbound_commit_batch.suspension_pause();
    suspension.arm();
    process.park.store(true, Ordering::SeqCst);
    let rejection = Rejection::after_checks(alice.address.clone(), 0);
    let delivery = tokio::spawn({
        let client = client.clone();
        let node = crate::test_utils::node_to_owned_ref(&m);
        async move { client.handle_incoming_message(node).await }
    });
    suspension.reached().await;
    assert!(
        rejection.happened(),
        "the stanza is in its identity recovery"
    );
    assert!(
        client
            .flush_inbound_commits_under_permit(true, None, Some(generation))
            .await,
        "the drain's tail commits and the batcher goes live"
    );
    client.swap_to_live_semaphore();
    suspension.release();
    process
        .parked
        .recv()
        .await
        .expect("the retry's journal row parks");
    process.flush_every_way().await;
    let at_the_end = Ratchet::Session.stored(&store, &alice).await;
    // The process ends here, the message's row never written.
    delivery.abort();
    assert!(delivery.await.expect_err("aborted").is_cancelled());
    drop(rejection);
    let next = Process::on(&store).await;
    next.receive(&m).await;
    assert_eq!(
        next.hook.times("WF31-RESUMED"),
        1,
        "the redelivery decrypts again and commits the message once"
    );
    assert_eq!(
        at_the_end,
        Some(settled),
        "the retry's advance was not durable when its process ended"
    );
}

/// One stanza carries two of alice's texts under one message id. The store
/// refuses the first plaintext's journal row; the second plaintext's commit
/// writes both rows, the first from the live retention. That commit makes
/// both plaintexts journaled, so the receive is too, and every flush after
/// it writes alice's advanced session.
#[tokio::test]
async fn a_refused_part_that_the_next_part_commits_journals_the_advance() {
    let store = Arc::new(InMemoryBackend::new());
    let (process, mut alice, settled) = settled(&store, Ratchet::Session).await;
    let first = alice.encrypt(&text("WF31-PARTS 1")).await;
    let second = alice.encrypt(&text("WF31-PARTS 2")).await;
    let m = stanza(ALICE, None, "WF31-PARTS", &[first, second]);
    process.park.store(true, Ordering::SeqCst);
    let delivery = tokio::spawn({
        let client = process.client.clone();
        let node = crate::test_utils::node_to_owned_ref(&m);
        async move { client.handle_incoming_message(node).await }
    });
    process
        .parked
        .recv()
        .await
        .expect("the first plaintext's row write parks");
    process.refuse.store(true, Ordering::SeqCst);
    process.release.send(()).await.unwrap();
    process
        .parked
        .recv()
        .await
        .expect("the second plaintext's commit writes the rows");
    process.refuse.store(false, Ordering::SeqCst);
    process.park.store(false, Ordering::SeqCst);
    process.release.send(()).await.unwrap();
    delivery.await.expect("the delivery ends");
    assert!(
        process.hook.times("WF31-PARTS") > 0,
        "the second commit reached the hook"
    );
    process.flush_every_way().await;
    assert_ne!(
        Ratchet::Session.stored(&store, &alice).await,
        Some(settled),
        "the advance follows the rows the second commit made durable"
    );
}

#[tokio::test]
async fn a_session_advance_waits_for_its_journal_row() {
    advance_waits_for_its_row(Ratchet::Session).await;
}

#[tokio::test]
async fn a_sender_key_advance_waits_for_its_journal_row() {
    advance_waits_for_its_row(Ratchet::SenderKey).await;
}

#[tokio::test]
async fn a_session_message_whose_process_ends_before_its_row_decrypts_again() {
    process_ends_before_the_row(Ratchet::Session).await;
}

#[tokio::test]
async fn a_group_message_whose_process_ends_before_its_row_decrypts_again() {
    process_ends_before_the_row(Ratchet::SenderKey).await;
}

#[tokio::test]
async fn a_session_message_whose_row_is_refused_decrypts_again_after_a_restart() {
    refused_row_then_a_restart(Ratchet::Session).await;
}

#[tokio::test]
async fn a_group_message_whose_row_is_refused_decrypts_again_after_a_restart() {
    refused_row_then_a_restart(Ratchet::SenderKey).await;
}

/// A commit under a receive's scope that carries no checkout key (none that
/// this adapter issues: each of its checkouts has one) is refused, not handed
/// back to libsignal, whose keyless fallback would store the advance unheld
/// and flushable before its plaintext is journaled. Nothing is stored for the
/// address, held or not: once the receive settles, the address reads empty.
#[tokio::test]
async fn a_keyless_store_under_a_receives_scope_is_refused() {
    let client = crate::test_utils::create_test_client().await;
    let hold = client
        .signal_cache
        .begin_live_receive(Arc::clone(&client.runtime));
    let mut adapter = client.signal_adapter();
    adapter.set_receive(Some(hold.scope()));
    let address = jid(ALICE).to_protocol_address();
    let result = adapter.session_store.try_store_received_session_replacing(
        &address,
        SessionRecord::new_fresh(),
        SessionRecord::new_fresh(),
        None,
        false,
        None,
    );
    assert!(
        matches!(result, SessionCheckoutStoreResult::Rejected),
        "a keyless commit under a receive's scope is refused"
    );
    hold.journaled();
    let snapshot = client.persistence_manager.get_device_snapshot();
    assert!(
        client
            .signal_cache
            .peek_session(&address, &*snapshot.backend)
            .await
            .expect("the cache reads the address")
            .is_none(),
        "nothing was stored for the address"
    );
}

// WF33: a store whose decision predates a lossy clear keeps nothing, and a
// refused store is an interruption.

/// During the drain a stanza decides that the drain covers its decrypt and
/// parks before its stores; a teardown times its settle out on the stanza's
/// permit (the test's paused clock), clears the cache lossily and installs the
/// next connection's drain. The stanza then decrypts under the recovery epoch
/// it sampled before its decision, which the clear has passed, so the cache
/// refuses its store: it keeps nothing, and it is an interruption, reported
/// to nobody as undecryptable and answered on no socket. The next
/// connection's drain flush leaves the ratchet as it was before the message,
/// and the redelivery decrypts again and commits once. At the pin the decrypt
/// stored its advance after the clear, unheld, that flush wrote it before the
/// stanza's plaintext reached a batch, and the redelivery decrypted as a
/// duplicate acknowledged with nothing committed.
async fn drain_decrypt_across_a_timed_out_settle(ratchet: Ratchet) {
    let store = Arc::new(InMemoryBackend::new());
    let (process, mut alice, settled) = settled(&store, ratchet).await;
    let m = ratchet.message(&mut alice, "WF33-SETTLE").await;
    let client = &process.client;
    client.enter_drain_mode_for_tests();
    let decision = client.inbound_commit_batch.decision_pause();
    decision.arm();
    let retention = &client.inbound_commit_batch.live_retention;
    retention.pause_stage.store(true, Ordering::Release);
    let mut delivery = tokio::spawn({
        let client = client.clone();
        let node = crate::test_utils::node_to_owned_ref(&m);
        async move { client.handle_incoming_message(node).await }
    });
    decision.reached().await;
    assert_eq!(
        client.cleanup_connection_state().await,
        DrainOutcome::TimedOut,
        "the settle times out on the stanza's permit"
    );
    assert!(
        client.inbound_commit_batch.is_active(),
        "the next connection drains"
    );
    let next_socket = process.reconnect();
    decision.release();
    // Refused, the delivery ends; at the pin the stanza decrypted, and parks
    // with its plaintext not yet enqueued.
    let ended = tokio::select! {
        () = retention.stage_ready.notified() => false,
        ended = &mut delivery => {
            ended.expect("the delivery ends");
            true
        }
    };
    client
        .flush_signal_cache_batch_safe()
        .await
        .expect("the next drain's flush");
    assert_eq!(
        ratchet.stored(&store, &alice).await,
        Some(settled),
        "the next drain's flush wrote nothing of the message"
    );
    assert!(ended, "the refused stanza's delivery ended");
    assert!(
        !process.hook.reported_undecryptable("WF33-SETTLE"),
        "a refusal is not reported undecryptable"
    );
    assert_eq!(process.hook.times("WF33-SETTLE"), 0, "nothing committed");
    let next = Process::on(&store).await;
    next.receive(&m).await;
    assert_eq!(
        next.hook.times("WF33-SETTLE"),
        1,
        "the redelivery decrypts again and commits the message once"
    );
    assert_eq!(
        next_socket.sent_count(),
        0,
        "nothing answered the stanza on the next connection's socket"
    );
}

#[tokio::test(start_paused = true)]
async fn a_drain_session_decrypt_across_a_timed_out_settle_keeps_nothing() {
    drain_decrypt_across_a_timed_out_settle(Ratchet::Session).await;
}

#[tokio::test(start_paused = true)]
async fn a_drain_group_decrypt_across_a_timed_out_settle_keeps_nothing() {
    drain_decrypt_across_a_timed_out_settle(Ratchet::SenderKey).await;
}

/// During the drain a stanza has alice's session checked out for its decrypt,
/// which waits on the store for alice's identity (out of the cache, nothing
/// lost), when a teardown times its settle out on the stanza's permit and
/// clears the cache: the cache refuses the checkout's restore, whose key the
/// clear made stale. The decrypt kept nothing, and it is an interruption:
/// nothing reports the stanza undecryptable or nacks it, on the next
/// connection's socket or anywhere, and the redelivery decrypts again and
/// commits once. At the pin (and upstream) the refusal fell through to the
/// receive path's catch-all, which reported the message undecryptable to the
/// hook and nacked it `UnhandledError` on whatever socket was current, the
/// next connection's here.
#[tokio::test(start_paused = true)]
async fn a_restore_the_cache_refuses_is_an_interruption() {
    let store = Arc::new(InMemoryBackend::new());
    let process = Process::parking(&store, "load_identity").await;
    let mut alice = Peer::new(&process.client, ALICE, 31_001).await;
    process
        .receive(&Ratchet::Session.setup(&mut alice).await)
        .await;
    assert_eq!(process.hook.times("WF31-SETUP"), 1);
    let client = &process.client;
    client
        .flush_signal_cache()
        .await
        .expect("the setup flushed");
    client.signal_cache.clear_after_flush().await;
    let m = alice.text("WF33-STALE").await;
    client.enter_drain_mode_for_tests();
    process.park.store(true, Ordering::SeqCst);
    let delivery = tokio::spawn({
        let client = client.clone();
        let node = crate::test_utils::node_to_owned_ref(&m);
        async move { client.handle_incoming_message(node).await }
    });
    process
        .parked
        .recv()
        .await
        .expect("the decrypt's identity read parks");
    assert!(
        matches!(
            client.signal_cache.try_checkout_session(&alice.address),
            Some(Err(_))
        ),
        "the decrypt has alice's session checked out"
    );
    assert_eq!(
        client.cleanup_connection_state().await,
        DrainOutcome::TimedOut,
        "the settle times out on the stanza's permit"
    );
    let next_socket = process.reconnect();
    process.park.store(false, Ordering::SeqCst);
    process.release.send(()).await.unwrap();
    delivery.await.expect("the delivery ends");
    assert!(
        !process.hook.reported_undecryptable("WF33-STALE"),
        "a refused restore is not reported undecryptable"
    );
    assert_eq!(process.hook.times("WF33-STALE"), 0, "nothing committed");
    let next = Process::on(&store).await;
    next.receive(&m).await;
    assert_eq!(
        next.hook.times("WF33-STALE"),
        1,
        "the redelivery decrypts again and commits the message once"
    );
    assert_eq!(
        next_socket.sent_count(),
        0,
        "nothing answered the stanza on the next connection's socket"
    );
}
