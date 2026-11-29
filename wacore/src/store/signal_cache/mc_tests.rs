//! WF31: a live receive's advance stays out of the store until the plaintexts
//! it produced are journaled ([`LiveReceiveHold`]). What a flush writes for a
//! held session address or sender-key chain (what it held before the receive,
//! if that isn't stored yet), what journaling and an abandon make of it, the
//! one-time prekey a held session consumed, the operations that wait for the
//! receive while its own decrypts go on, what a lossy clear and a receive that
//! settles with its slot out release, and the warning a long wait gives. Over
//! the `InMemoryBackend`; every wait is polled once to show it pending and then
//! released by the settlement it waits for, never by a clock (a long wait's
//! warning runs on a timer double that is over at once). WF33's tests, at the
//! end: a decrypt's checkout and sender-key store under a recovery epoch that
//! a lossy clear has passed keep nothing.

use super::*;
use crate::libsignal::protocol::{ChainKey, IdentityKey, KeyPair, RootKey, SessionState};
use crate::runtime::{AbortHandle, BoxFuture, Runtime};
use crate::store::in_memory::InMemoryBackend;
use futures::FutureExt as _;
use std::time::Duration;

const PREKEY: u32 = 31_031;

/// A live receive's hold on tokio's timers: every wait on it here ends with
/// its settlement long before a warning would.
fn live_receive(cache: &SignalStoreCache) -> LiveReceiveHold {
    cache.begin_live_receive(Arc::new(IdentityTestRuntime))
}

/// A runtime whose every sleep is over at once, each one's length kept: a
/// wait on a claim reaches its warning on its first poll.
#[derive(Default)]
struct ElapsedTimers(std::sync::Mutex<Vec<Duration>>);

impl ElapsedTimers {
    fn started(&self) -> Vec<Duration> {
        self.0.lock().unwrap().clone()
    }
}

impl Runtime for ElapsedTimers {
    fn spawn(&self, future: BoxFuture<'static, ()>) -> AbortHandle {
        IdentityTestRuntime.spawn(future)
    }
    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        self.0.lock().unwrap().push(duration);
        Box::pin(std::future::ready(()))
    }
    fn spawn_blocking(&self, task: Box<dyn FnOnce() + Send + 'static>) -> BoxFuture<'static, ()> {
        IdentityTestRuntime.spawn_blocking(task)
    }
    fn yield_now(&self) -> Option<BoxFuture<'static, ()>> {
        IdentityTestRuntime.yield_now()
    }
}

fn alice() -> ProtocolAddress {
    ProtocolAddress::new("15550003101@s.whatsapp.net", 0.into())
}

fn chain() -> SenderKeyName {
    SenderKeyName::from_parts("120363000000003101@g.us", "15550003101@s.whatsapp.net.0")
}

/// A session whose sending chain is at `index`, which tells records apart.
fn session_at(index: u32) -> SessionRecord {
    let mut rng = rand::make_rng::<rand::rngs::StdRng>();
    let local = IdentityKey::new(KeyPair::generate(&mut rng).public_key);
    let remote = IdentityKey::new(KeyPair::generate(&mut rng).public_key);
    let base_key = KeyPair::generate(&mut rng).public_key;
    let mut state = SessionState::new(3, &local, &remote, &RootKey::new([4; 32]), &base_key);
    state.set_sender_chain(&KeyPair::generate(&mut rng), &ChainKey::new([7; 32], index));
    SessionRecord::new(state)
}

fn index_of(record: &SessionRecord) -> u32 {
    record
        .session_state()
        .expect("a session state")
        .get_sender_chain_key()
        .expect("a sending chain")
        .index()
}

/// A sender-key record whose one state is chain `chain_id`.
fn sender_key(chain_id: u32) -> SenderKeyRecord {
    let mut rng = rand::make_rng::<rand::rngs::StdRng>();
    let pair = KeyPair::generate(&mut rng);
    let mut record = SenderKeyRecord::new_empty();
    record
        .add_sender_key_state(
            3,
            chain_id,
            0,
            &[7; 32],
            pair.public_key,
            Some(pair.private_key),
        )
        .expect("a sender-key state");
    record
}

fn chain_id_of(record: &SenderKeyRecord) -> u32 {
    record.sender_key_state().expect("a state").chain_id()
}

/// The sending-chain index of the session the store holds for `address`.
async fn stored_session(
    cache: &SignalStoreCache,
    backend: &InMemoryBackend,
    address: &ProtocolAddress,
) -> Option<u32> {
    let bytes = backend.get_session(address.as_str()).await.unwrap()?;
    let incarnation = cache.lock_sessions().await.incarnation;
    let record = SessionRecord::deserialize_for_store(&bytes, &incarnation).unwrap();
    Some(index_of(&record))
}

/// The chain id of the sender key the store holds for `name`.
async fn stored_sender_key(
    cache: &SignalStoreCache,
    backend: &InMemoryBackend,
    name: &SenderKeyName,
) -> Option<u32> {
    let bytes = backend.get_sender_key(name.cache_key()).await.unwrap()?;
    let incarnation = cache.lock_sender_keys().await.incarnation;
    let record = SenderKeyRecord::deserialize_for_store(&bytes, &incarnation).unwrap();
    Some(chain_id_of(&record))
}

/// The session `address` holds in memory, as an unscoped checkout hands it over
/// (returned right away).
async fn current_session(
    cache: &SignalStoreCache,
    backend: &InMemoryBackend,
    address: &ProtocolAddress,
) -> Option<u32> {
    let (record, checkout) = cache.checkout_session(address, backend).await.unwrap();
    let index = record.as_ref().map(index_of);
    match record {
        Some(record) => {
            let restored = cache.restore_session_from_checkout(address, record, checkout, true);
            assert!(matches!(restored, SessionCheckoutStoreResult::Stored));
        }
        None => cache.cancel_session_checkout(address, checkout),
    }
    index
}

/// A live receive's decrypt of `address` under `scope`: the checkout's record
/// replaced by `advanced`, returned held, consuming `prekey` if given.
async fn held_decrypt(
    cache: &SignalStoreCache,
    backend: &InMemoryBackend,
    address: &ProtocolAddress,
    scope: &ReceiveScope,
    advanced: SessionRecord,
    prekey: Option<u32>,
) {
    let (record, checkout) = cache
        .checkout_session_in(address, backend, Some(scope), None)
        .now_or_never()
        .expect("the receive's own checkout never waits")
        .unwrap();
    let had_session = record.is_some();
    let replaced = record.unwrap_or_else(SessionRecord::new_fresh);
    let restored = cache.restore_session_held(
        address,
        advanced,
        replaced,
        checkout,
        had_session,
        prekey,
        scope,
    );
    assert!(matches!(restored, SessionCheckoutStoreResult::Stored));
}

/// The address's session at index 1, stored: where each receive starts.
async fn settled(cache: &SignalStoreCache, backend: &InMemoryBackend, address: &ProtocolAddress) {
    cache.put_session(address, session_at(1)).await;
    cache.flush(backend).await.unwrap();
    assert_eq!(stored_session(cache, backend, address).await, Some(1));
}

/// No flush writes a held advance; once the receive is journaled, the next
/// flush does.
#[tokio::test]
async fn a_held_session_advance_is_written_only_once_journaled() {
    let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
    settled(&cache, &backend, &address).await;
    let hold = live_receive(&cache);
    held_decrypt(
        &cache,
        &backend,
        &address,
        &hold.scope(),
        session_at(2),
        None,
    )
    .await;
    cache.flush(&backend).await.unwrap();
    assert_eq!(
        stored_session(&cache, &backend, &address).await,
        Some(1),
        "a flush beside the receive writes what the address held before it"
    );
    hold.journaled();
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, Some(2));
    assert_eq!(current_session(&cache, &backend, &address).await, Some(2));
}

/// An abandoned receive leaves the address as it was before it, in memory and
/// in the store, so the message's redelivery decrypts again.
#[tokio::test]
async fn an_abandoned_receive_puts_the_session_back() {
    let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
    settled(&cache, &backend, &address).await;
    let hold = live_receive(&cache);
    held_decrypt(
        &cache,
        &backend,
        &address,
        &hold.scope(),
        session_at(2),
        None,
    )
    .await;
    drop(hold);
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, Some(1));
    assert_eq!(current_session(&cache, &backend, &address).await, Some(1));
}

/// A prior the store doesn't hold yet (an earlier advance still in the
/// write-behind) is what a flush writes for the held address; an abandon keeps
/// it, and its next flush writes it too.
#[tokio::test]
async fn an_unstored_prior_is_written_in_the_held_advances_place() {
    for journaled in [true, false] {
        let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
        settled(&cache, &backend, &address).await;
        cache.put_session(&address, session_at(5)).await;
        let hold = live_receive(&cache);
        held_decrypt(
            &cache,
            &backend,
            &address,
            &hold.scope(),
            session_at(6),
            None,
        )
        .await;
        cache.flush(&backend).await.unwrap();
        assert_eq!(stored_session(&cache, &backend, &address).await, Some(5));
        if journaled {
            hold.journaled();
        } else {
            hold.abandon();
        }
        cache.flush(&backend).await.unwrap();
        let expected = if journaled { 6 } else { 5 };
        assert_eq!(
            stored_session(&cache, &backend, &address).await,
            Some(expected)
        );
        assert_eq!(
            current_session(&cache, &backend, &address).await,
            Some(expected)
        );
    }
}

/// The receive's own next decrypt of the address goes on at once and stays
/// held with the first; every other operation on the address waits for the
/// receive to settle, then sees its outcome.
#[tokio::test]
async fn other_operations_on_a_held_session_wait_for_the_receive() {
    let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
    settled(&cache, &backend, &address).await;
    let hold = live_receive(&cache);
    let scope = hold.scope();
    held_decrypt(&cache, &backend, &address, &scope, session_at(2), None).await;
    held_decrypt(&cache, &backend, &address, &scope, session_at(3), None).await;
    assert!(cache.try_checkout_session(&address).is_none());
    assert!(cache.try_has_session(&address).is_none());
    assert!(cache.try_put_session(&address, session_at(9)).is_err());
    let mut checkout = Box::pin(cache.checkout_session(&address, &backend));
    let mut peek = Box::pin(cache.peek_session(&address, &backend));
    let mut exists = Box::pin(cache.has_session(&address, &backend));
    assert!(futures::poll!(checkout.as_mut()).is_pending());
    assert!(futures::poll!(peek.as_mut()).is_pending());
    assert!(futures::poll!(exists.as_mut()).is_pending());
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, Some(1));
    hold.journaled();
    let peeked = peek.await.unwrap().expect("a session");
    assert_eq!(index_of(&peeked), 3);
    assert!(exists.await.unwrap());
    let (record, key) = checkout.await.unwrap();
    assert_eq!(record.as_ref().map(index_of), Some(3));
    let restored = cache.restore_session_from_checkout(&address, record.unwrap(), key, true);
    assert!(matches!(restored, SessionCheckoutStoreResult::Stored));
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, Some(3));
}

/// A deletion of a held address waits for the receive too, and applies to its
/// outcome.
#[tokio::test]
async fn a_deletion_of_a_held_session_waits_for_the_receive() {
    let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
    settled(&cache, &backend, &address).await;
    let hold = live_receive(&cache);
    held_decrypt(
        &cache,
        &backend,
        &address,
        &hold.scope(),
        session_at(2),
        None,
    )
    .await;
    let mut deletion = Box::pin(cache.delete_session(&address));
    assert!(futures::poll!(deletion.as_mut()).is_pending());
    hold.abandon();
    deletion.await;
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, None);
}

/// The one-time prekey a held session consumed stays in the store until the
/// receive is journaled and the session it produced is durable, and for good
/// if the receive is abandoned: the redelivered `pkmsg` decrypts with it.
#[tokio::test]
async fn a_held_sessions_consumed_prekey_waits_for_its_journal() {
    for journaled in [true, false] {
        let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
        backend
            .store_prekey(PREKEY, b"one-time", false)
            .await
            .unwrap();
        let hold = live_receive(&cache);
        held_decrypt(
            &cache,
            &backend,
            &address,
            &hold.scope(),
            session_at(1),
            Some(PREKEY),
        )
        .await;
        cache.flush(&backend).await.unwrap();
        assert!(backend.load_prekey(PREKEY).await.unwrap().is_some());
        assert_eq!(stored_session(&cache, &backend, &address).await, None);
        if journaled {
            hold.journaled();
        } else {
            hold.abandon();
        }
        cache.flush(&backend).await.unwrap();
        assert_eq!(
            backend.load_prekey(PREKEY).await.unwrap().is_some(),
            !journaled,
            "journaled: deleted with its durable session; abandoned: kept"
        );
        let expected = journaled.then_some(1);
        assert_eq!(stored_session(&cache, &backend, &address).await, expected);
        assert_eq!(current_session(&cache, &backend, &address).await, expected);
    }
}

/// A queued restore (the sessions lock contended) of a held decrypt comes back
/// held as well.
#[tokio::test]
async fn a_queued_held_restore_is_held() {
    let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
    settled(&cache, &backend, &address).await;
    let hold = live_receive(&cache);
    let scope = hold.scope();
    let (record, checkout) = cache
        .checkout_session_in(&address, &backend, Some(&scope), None)
        .await
        .unwrap();
    let guard = cache.sessions.lock().await;
    let restored = cache.restore_session_held(
        &address,
        session_at(2),
        record.unwrap(),
        checkout,
        true,
        None,
        &scope,
    );
    assert!(matches!(restored, SessionCheckoutStoreResult::Pending(_)));
    drop(guard);
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, Some(1));
    hold.journaled();
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, Some(2));
}

/// A lossy clear drops a hold's claims with everything else: the next checkout
/// reads the store's session without waiting, and the receive's settlement
/// later changes nothing.
#[tokio::test]
async fn a_lossy_clear_drops_what_a_receive_holds() {
    let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
    settled(&cache, &backend, &address).await;
    let hold = live_receive(&cache);
    held_decrypt(
        &cache,
        &backend,
        &address,
        &hold.scope(),
        session_at(2),
        None,
    )
    .await;
    cache.clear().await;
    let read = current_session(&cache, &backend, &address)
        .now_or_never()
        .expect("nothing holds the address any more");
    assert_eq!(read, Some(1));
    hold.journaled();
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, Some(1));
}

/// A lossy clear abandons the receive whose claims it drops, so what already
/// waits on them wakes without the receive's settlement: a session read and a
/// chain read each get the store's state from before the receive. What the
/// abandoned receive stores afterwards under its scope keeps nothing, and its
/// journaling changes nothing.
#[tokio::test]
async fn a_lossy_clear_wakes_what_waits_on_a_receive() {
    let (backend, cache) = (InMemoryBackend::new(), SignalStoreCache::new());
    let (address, name) = (alice(), chain());
    settled(&cache, &backend, &address).await;
    cache.put_sender_key(&name, sender_key(1)).await;
    cache.flush(&backend).await.unwrap();
    let hold = live_receive(&cache);
    let scope = hold.scope();
    held_decrypt(&cache, &backend, &address, &scope, session_at(2), None).await;
    assert!(
        cache
            .put_sender_key_in(&name, sender_key(2), Some(&scope), None)
            .await
    );
    let mut session = Box::pin(current_session(&cache, &backend, &address));
    let mut sender_key_read = Box::pin(cache.get_sender_key(&name, &backend));
    assert!(futures::poll!(session.as_mut()).is_pending());
    assert!(futures::poll!(sender_key_read.as_mut()).is_pending());
    cache.clear().await;
    let session = session
        .now_or_never()
        .expect("the clear wakes the session's waiter");
    assert_eq!(session, Some(1));
    let read = sender_key_read
        .now_or_never()
        .expect("the clear wakes the chain's waiter")
        .unwrap();
    assert_eq!(read.as_deref().map(chain_id_of), Some(1));
    assert!(
        !hold.is_open(),
        "the clear abandoned the receive whose claims it dropped"
    );
    held_decrypt(&cache, &backend, &address, &scope, session_at(3), None).await;
    assert!(
        cache
            .put_sender_key_in(&name, sender_key(3), Some(&scope), None)
            .await
    );
    hold.journaled();
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_session(&cache, &backend, &address).await, Some(1));
    assert_eq!(stored_sender_key(&cache, &backend, &name).await, Some(1));
    assert_eq!(current_session(&cache, &backend, &address).await, Some(1));
    let read = cache.get_sender_key(&name, &backend).await.unwrap();
    assert_eq!(read.as_deref().map(chain_id_of), Some(1));
}

/// A receive that settles while its decrypt has the held slot checked out (a
/// restore queued, or one a lossy clear's generation bump refused) holds
/// nothing up: the checked-out slot's ordinary answers come at once, and a put
/// over the slot is the address's own record, which neither the receive's late
/// restore nor its settlement undoes.
#[tokio::test]
async fn a_receive_settled_with_its_slot_out_holds_nothing_up() {
    for journaled in [true, false] {
        let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
        settled(&cache, &backend, &address).await;
        let hold = live_receive(&cache);
        let scope = hold.scope();
        held_decrypt(&cache, &backend, &address, &scope, session_at(2), None).await;
        let (record, checkout) = cache
            .checkout_session_in(&address, &backend, Some(&scope), None)
            .now_or_never()
            .expect("the receive's own checkout never waits")
            .unwrap();
        if journaled {
            hold.journaled();
        } else {
            hold.abandon();
        }
        assert_eq!(
            cache.try_has_session(&address),
            Some(true),
            "a checked-out session exists"
        );
        assert!(
            matches!(cache.try_checkout_session(&address), Some(Err(_))),
            "a checked-out slot is busy"
        );
        assert!(cache.try_put_session(&address, session_at(9)).is_ok());
        let late = cache.restore_session_held(
            &address,
            session_at(3),
            record.expect("the advance"),
            checkout,
            true,
            None,
            &scope,
        );
        assert!(
            matches!(late, SessionCheckoutStoreResult::Rejected),
            "the put replaced the slot the restore was for"
        );
        assert_eq!(
            current_session(&cache, &backend, &address).await,
            Some(9),
            "journaled: {journaled}"
        );
        cache.flush(&backend).await.unwrap();
        assert_eq!(stored_session(&cache, &backend, &address).await, Some(9));
    }
}

/// A wait on another receive's claim that outlasts the warning's timer is
/// reported and goes on: the warning ends no wait, and the receive's
/// settlement still releases it, with no second warning.
#[tokio::test]
async fn a_long_wait_on_a_receive_is_reported_and_goes_on() {
    let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
    settled(&cache, &backend, &address).await;
    let timers = Arc::new(ElapsedTimers::default());
    let hold = cache.begin_live_receive(timers.clone());
    held_decrypt(
        &cache,
        &backend,
        &address,
        &hold.scope(),
        session_at(2),
        None,
    )
    .await;
    let mut read = Box::pin(current_session(&cache, &backend, &address));
    assert!(
        futures::poll!(read.as_mut()).is_pending(),
        "the warning ends no wait"
    );
    assert_eq!(
        timers.started(),
        [CLAIM_WAIT_WARN],
        "the warning's timer ran out"
    );
    assert!(futures::poll!(read.as_mut()).is_pending());
    hold.journaled();
    assert_eq!(read.await, Some(2));
    assert_eq!(timers.started(), [CLAIM_WAIT_WARN], "one warning per wait");
}

/// A sender key a receive stores under its scope stays out of every flush
/// until the receive is journaled; the receive reads it at once, any other
/// read waits for it.
#[tokio::test]
async fn a_held_sender_key_is_written_only_once_journaled() {
    let (backend, cache, name) = (InMemoryBackend::new(), SignalStoreCache::new(), chain());
    cache.put_sender_key(&name, sender_key(1)).await;
    cache.flush(&backend).await.unwrap();
    let hold = live_receive(&cache);
    let scope = hold.scope();
    assert!(
        cache
            .put_sender_key_in(&name, sender_key(2), Some(&scope), None)
            .await
    );
    assert!(cache.sender_key_held_by(&name, &scope).await);
    let own = cache
        .get_sender_key_in(&name, &backend, Some(&scope))
        .now_or_never()
        .expect("the receive's own read never waits")
        .unwrap();
    assert_eq!(own.as_deref().map(chain_id_of), Some(2));
    let mut other = Box::pin(cache.get_sender_key(&name, &backend));
    assert!(futures::poll!(other.as_mut()).is_pending());
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_sender_key(&cache, &backend, &name).await, Some(1));
    hold.journaled();
    assert_eq!(other.await.unwrap().as_deref().map(chain_id_of), Some(2));
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_sender_key(&cache, &backend, &name).await, Some(2));
}

/// An abandoned receive's chain comes back as it was: the cached record, or,
/// when the chain wasn't cached, the store's on the next read.
#[tokio::test]
async fn an_abandoned_receive_puts_the_sender_key_back() {
    for cached in [true, false] {
        let (backend, cache, name) = (InMemoryBackend::new(), SignalStoreCache::new(), chain());
        cache.put_sender_key(&name, sender_key(1)).await;
        cache.flush(&backend).await.unwrap();
        if !cached {
            cache.clear_after_flush().await;
        }
        let hold = live_receive(&cache);
        assert!(
            cache
                .put_sender_key_in(&name, sender_key(2), Some(&hold.scope()), None)
                .await
        );
        cache.flush(&backend).await.unwrap();
        drop(hold);
        cache.flush(&backend).await.unwrap();
        assert_eq!(stored_sender_key(&cache, &backend, &name).await, Some(1));
        let read = cache.get_sender_key(&name, &backend).await.unwrap();
        assert_eq!(
            read.as_deref().map(chain_id_of),
            Some(1),
            "cached: {cached}"
        );
    }
}

/// A deletion of a held chain waits for its receive.
#[tokio::test]
async fn a_deletion_of_a_held_sender_key_waits_for_the_receive() {
    let (backend, cache, name) = (InMemoryBackend::new(), SignalStoreCache::new(), chain());
    cache.put_sender_key(&name, sender_key(1)).await;
    cache.flush(&backend).await.unwrap();
    let hold = live_receive(&cache);
    assert!(
        cache
            .put_sender_key_in(&name, sender_key(2), Some(&hold.scope()), None)
            .await
    );
    let mut deletion = Box::pin(cache.delete_sender_key_durable(&name, &backend));
    assert!(futures::poll!(deletion.as_mut()).is_pending());
    hold.journaled();
    deletion.await.unwrap();
    assert_eq!(stored_sender_key(&cache, &backend, &name).await, None);
}

// WF33: a decrypt's stores under the recovery epoch its decision sampled.

/// A checkout under an epoch that a lossy clear has since passed is refused,
/// on the warm path and the cold one, and pins nothing: an unscoped checkout
/// of the address goes on as before, and one under the current epoch too.
#[tokio::test]
async fn a_checkout_under_a_passed_epoch_is_refused_and_pins_nothing() {
    let (backend, cache, address) = (InMemoryBackend::new(), SignalStoreCache::new(), alice());
    settled(&cache, &backend, &address).await;
    let epoch = cache.recovery_epoch();
    cache.clear().await;
    assert!(
        cache
            .checkout_session_in(&address, &backend, None, Some(epoch))
            .await
            .is_err(),
        "the cold checkout is refused"
    );
    assert_eq!(current_session(&cache, &backend, &address).await, Some(1));
    assert!(
        matches!(
            cache.try_checkout_session_in(&address, None, Some(epoch)),
            Some(Err(_))
        ),
        "the warm checkout is refused"
    );
    let hold = live_receive(&cache);
    assert!(
        cache
            .checkout_session_in(&address, &backend, Some(&hold.scope()), Some(epoch))
            .await
            .is_err(),
        "under a receive's scope too"
    );
    assert_eq!(
        current_session(&cache, &backend, &address).await,
        Some(1),
        "nothing was left checked out"
    );
    let (record, checkout) = cache
        .checkout_session_in(&address, &backend, None, Some(cache.recovery_epoch()))
        .await
        .expect("the current epoch's checkout");
    let record = record.expect("the session");
    assert_eq!(index_of(&record), 1);
    let restored = cache.restore_session_from_checkout(&address, record, checkout, true);
    assert!(matches!(restored, SessionCheckoutStoreResult::Stored));
}

/// A sender-key store under an epoch that a lossy clear has since passed
/// keeps nothing, under a receive's scope or none, and says so; one under the
/// current epoch is stored.
#[tokio::test]
async fn a_sender_key_store_under_a_passed_epoch_keeps_nothing() {
    let (backend, cache, name) = (InMemoryBackend::new(), SignalStoreCache::new(), chain());
    cache.put_sender_key(&name, sender_key(1)).await;
    cache.flush(&backend).await.unwrap();
    let epoch = cache.recovery_epoch();
    cache.clear().await;
    assert!(
        !cache
            .put_sender_key_in(&name, sender_key(2), None, Some(epoch))
            .await,
        "the store is refused"
    );
    let hold = live_receive(&cache);
    assert!(
        !cache
            .put_sender_key_in(&name, sender_key(2), Some(&hold.scope()), Some(epoch))
            .await,
        "under a receive's scope too"
    );
    hold.journaled();
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_sender_key(&cache, &backend, &name).await, Some(1));
    let read = cache.get_sender_key(&name, &backend).await.unwrap();
    assert_eq!(read.as_deref().map(chain_id_of), Some(1), "nothing cached");
    assert!(
        cache
            .put_sender_key_in(&name, sender_key(3), None, Some(cache.recovery_epoch()))
            .await
    );
    cache.flush(&backend).await.unwrap();
    assert_eq!(stored_sender_key(&cache, &backend, &name).await, Some(3));
}
