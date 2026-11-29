//! WF32: every whole-cache Signal flush is ordered against the teardown that
//! installs the next connection's drain, and against the drain itself.
//!
//! The offline drain's batch rule leaves a covered decrypt's advance (one made
//! under a permit of the current drain pool, `Client::drain_covers`) unheld in
//! the cache until its stanza has enqueued the plaintext and let go of the
//! permit; only a flush under that pool's quiescence, after the batch commit,
//! may write it. Each test leaves such an advance in the cache, its stanza
//! still holding its permit, while a flush runs that the rule doesn't order: a
//! batch-safe flush that found the batcher live and is overtaken by a teardown
//! before it writes; a drain commit whose flush comes after a teardown timed
//! its settle out on the commit's quiescence and installed the next drain; the
//! PN→LID migration's flush during a drain, which holds no quiescence. None of
//! them may write the advance (`Client::signal_flush_order`), and once the
//! stanza lets go the drain's own flush does. At the pin each of them wrote
//! it, so a crash then left the store past a message with no journal row, and
//! the redelivery decrypted as a duplicate the client acknowledged. Every wait
//! is on an event or a poll: a flush's pause point, a teardown's end, and for
//! the settle's timeout the test's own paused clock.

use std::sync::Arc;

use crate::client::Client;
use crate::flush_scope::DrainOutcome;
use wacore::libsignal::protocol::{ProtocolAddress, SessionRecord};
use wacore::store::in_memory::InMemoryBackend;
use wacore::store::traits::SignalStore as _;
use wacore::types::jid::JidExt as _;
use wacore_binary::Jid;

/// A client on `backend`, connected over a capturing transport so that its
/// teardown runs.
async fn connected(backend: &Arc<InMemoryBackend>) -> Arc<Client> {
    let client = crate::test_utils::create_test_client_with_backend(backend.clone()).await;
    let transport = Arc::new(crate::transport::mock::CapturingMockTransport::new());
    let socket = crate::socket::NoiseSocket::new(
        Arc::new(crate::runtime_impl::TokioRuntime),
        transport,
        wacore::handshake::NoiseCipher::new(&[0; 32]).unwrap(),
        wacore::handshake::NoiseCipher::new(&[0; 32]).unwrap(),
    );
    *client.noise_socket.lock().unwrap() = Some(Arc::new(socket));
    client.set_connected_for_test(true);
    client
}

/// What a decrypt the current drain covers leaves in the cache: the session's
/// advance, dirty and unheld, its plaintext not in a committed batch yet.
async fn covered_advance(client: &Client, user: &str) -> ProtocolAddress {
    let address = ProtocolAddress::new(user, 1.into());
    client
        .signal_cache
        .put_session(&address, SessionRecord::new_fresh())
        .await;
    address
}

async fn stored(backend: &InMemoryBackend, address: &ProtocolAddress) -> bool {
    backend
        .get_session(address.as_str())
        .await
        .expect("backend read")
        .is_some()
}

/// A batch-safe flush finds the batcher live, and before it writes a teardown
/// runs to its end: the next connection's drain pool and the batcher's re-arm.
/// A stanza of that drain then holds its permit with a covered advance in the
/// cache. Under the flush gate the flush finds the drain and waits for its
/// quiescence instead of writing, and once the stanza lets go it writes the
/// advance after the drain's batch.
#[tokio::test]
async fn a_live_flush_that_a_teardown_overtakes_waits_for_the_next_drain() {
    let backend = Arc::new(InMemoryBackend::new());
    let client = connected(&backend).await;
    client.enter_live_mode_for_tests();
    let pause = client.inbound_commit_batch.live_flush_pause();
    pause.arm();
    let mut flush = Box::pin(client.flush_pending_signal_state());
    assert!(
        futures::poll!(flush.as_mut()).is_pending(),
        "the flush parks once it has found the batcher live"
    );
    pause.reached().await;
    client.cleanup_connection_state().await;
    assert!(
        client.inbound_commit_batch.is_active(),
        "the next connection drains"
    );
    let stanza = client.acquire_message_processing_permit().await;
    let address = covered_advance(&client, "15550003201").await;
    pause.release();
    assert!(
        futures::poll!(flush.as_mut()).is_pending(),
        "the flush waits for the drain's quiescence"
    );
    assert!(
        !stored(&backend, &address).await,
        "the covered advance isn't written while its stanza holds its permit"
    );
    drop(stanza);
    flush
        .await
        .expect("the flush goes through the drain's batch");
    assert!(
        stored(&backend, &address).await,
        "the advance follows the drain's batch commit"
    );
}

/// A drain commit holds its pool's quiescence, its rows durable and its flush
/// not made yet, when a teardown times its settle out on that quiescence (the
/// test's paused clock) and installs the next connection's drain. A stanza of
/// that drain then holds its permit with a covered advance in the cache. The
/// commit's quiescence is of a retired pool, so its flush is refused and the
/// commit isn't durable; the next drain's own flush writes the advance once
/// the stanza lets go.
#[tokio::test(start_paused = true)]
async fn a_drain_flush_that_outlives_a_timed_out_settle_writes_nothing_of_the_next_drain() {
    let backend = Arc::new(InMemoryBackend::new());
    let client = connected(&backend).await;
    client.enter_drain_mode_for_tests();
    let pause = client.inbound_commit_batch.drain_flush_pause();
    pause.arm();
    let mut commit = Box::pin(client.flush_inbound_commits_under_permit(false, None, None));
    assert!(
        futures::poll!(commit.as_mut()).is_pending(),
        "the commit parks before its flush, holding the drain's quiescence"
    );
    pause.reached().await;
    assert_eq!(
        client.cleanup_connection_state().await,
        DrainOutcome::TimedOut,
        "the settle times out on the commit's quiescence"
    );
    assert!(
        client.inbound_commit_batch.is_active(),
        "the next connection drains"
    );
    let stanza = client.acquire_message_processing_permit().await;
    let address = covered_advance(&client, "15550003202").await;
    pause.release();
    assert!(!commit.await, "the retired pool's commit isn't durable");
    assert!(
        !stored(&backend, &address).await,
        "the retired pool's flush wrote nothing of the next drain"
    );
    drop(stanza);
    client
        .flush_signal_cache_batch_safe()
        .await
        .expect("the next drain's flush");
    assert!(
        stored(&backend, &address).await,
        "the advance follows the next drain's batch commit"
    );
}

/// During the drain a decrypt migrates its sender's PN sessions to the LID
/// (`migrate_signal_sessions_on_lid_discovery`, which the decrypt path runs
/// under its stanza's own permit) while another stanza holds its permit with a
/// covered advance in the cache. Holding no quiescence, the migration leaves
/// its flush to the drain's next batch flush, which writes both once the
/// stanza lets go.
#[tokio::test]
async fn a_migration_during_the_drain_leaves_its_flush_to_the_batch() {
    let backend = Arc::new(InMemoryBackend::new());
    let client = crate::test_utils::create_test_client_with_backend(backend.clone()).await;
    client.enter_drain_mode_for_tests();
    let phone = "15550003203";
    let pn_address = Jid::pn(phone).to_protocol_address();
    client
        .signal_cache
        .put_session(&pn_address, SessionRecord::new_fresh())
        .await;
    let stanza = client.acquire_message_processing_permit().await;
    let address = covered_advance(&client, "15550003204").await;
    client
        .migrate_signal_sessions_on_lid_discovery(phone, "100000000003203")
        .await;
    assert!(
        !stored(&backend, &address).await,
        "the migration wrote no covered advance"
    );
    assert!(
        !stored(&backend, &pn_address).await,
        "nor its own pending write"
    );
    drop(stanza);
    client
        .flush_signal_cache_batch_safe()
        .await
        .expect("the drain's flush");
    assert!(stored(&backend, &address).await);
    assert!(stored(&backend, &pn_address).await);
}

/// The lock order: a drain commit holds its pool's quiescence, its rows durable
/// and its flush not made yet, when a teardown begins and waits for that
/// quiescence. The commit then takes the flush gate for its flush. The
/// teardown takes the gate only after its settle's quiescence, so the commit
/// finishes, and the settle completes after it instead of timing out (the
/// test's paused clock would run it out). At the pin the drain flush took no
/// gate; this pins the order the gate came with.
#[tokio::test(start_paused = true)]
async fn a_teardown_waits_for_a_drain_commits_flush_and_settles() {
    let backend = Arc::new(InMemoryBackend::new());
    let client = connected(&backend).await;
    client.enter_drain_mode_for_tests();
    let address = covered_advance(&client, "15550003205").await;
    let pause = client.inbound_commit_batch.drain_flush_pause();
    pause.arm();
    let mut commit = Box::pin(client.flush_inbound_commits_under_permit(false, None, None));
    assert!(
        futures::poll!(commit.as_mut()).is_pending(),
        "the commit parks before its flush, holding the drain's quiescence"
    );
    pause.reached().await;
    let (_, pool) = client.read_message_semaphore();
    let mut teardown = Box::pin(client.cleanup_connection_state());
    // The settle collects the pool's quiescence under its collector lock.
    while pool.quiesce_lock.try_lock().is_some() {
        assert!(
            futures::poll!(teardown.as_mut()).is_pending(),
            "the teardown waits for the commit's quiescence"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    pause.release();
    let (durable, settled) = futures::join!(commit, teardown);
    assert!(durable, "the commit's flush ran under the gate");
    assert_eq!(
        settled,
        DrainOutcome::Completed,
        "the settle followed the commit"
    );
    assert!(stored(&backend, &address).await);
}
