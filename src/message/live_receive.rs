//! A live receive's Signal state is flushable only once the plaintexts it
//! produced are journaled.
//!
//! During the offline drain the commit batcher writes a batch's journal rows
//! before it flushes the Signal cache, under the drain quiescence, so a
//! decrypt's ratchet advance never reaches the store ahead of its plaintext.
//! Live stanzas commit one by one while any flush can run beside them (the
//! coalesced write-behind, a send's pre-wire gate, a session's establishment,
//! [`Client::flush_pending_signal_state`](crate::Client::flush_pending_signal_state),
//! a teardown's settle), so each live decrypt phase holds what it advances
//! instead ([`LiveReceiveHold`]): a flush writes the addresses' previous
//! session or sender-key state until the phase's plaintexts are journaled,
//! and a phase that ends without that puts that state back (an identity a
//! `pkmsg` saved stays saved). Without the hold, a flush and then a
//! kill, or a refused journal row and then a flush, leave the advance durable
//! with no row, and the redelivery decrypts as a duplicate that is
//! acknowledged with nothing committed.
//!
//! A phase is one batch of a stanza's session `<enc>`s (decrypted under the
//! sender's session lock, then handled), or one group `<enc>`. Each plaintext
//! it produces is one [`JournalObligation`], discharged once its journal row
//! is durable (`persist_pending_group`, before the inbound hook runs), once the
//! report it owes is (`owe_undecryptable_report`, or the hook committing the
//! report), or once it is known to need none (protocol-only content). The
//! phase is journaled when its last obligation is discharged; dropping the
//! phase first abandons it. A plaintext a commit leaves elsewhere (a drain
//! batch the connection's reset began, a refused write held by the live
//! retention) is therefore abandoned with its phase, unless a commit makes its
//! row durable first: the retention keeps the obligation, so a later plaintext
//! of the same message whose commit writes the retained rows discharges it.
//! Abandoned, its redelivery decrypts it again, and the journal or the
//! retention deduplicates what it carries.
//!
//! A decrypt is held unless the drain's batch rule covers it
//! (`Client::drain_covers`): only under a permit of the current drain pool,
//! while the batcher batches and on the stanza's own connection, is every
//! flush that could write its advance ordered after its rows. That is decided
//! at each decrypt from the permit the stanza holds then, not from the
//! batcher's mode alone, so a stanza that the drain's end or a reconnect
//! overtakes holds what it decrypts afterwards: one whose permit the identity
//! recovery suspended while the drain ended, or a live worker that outlived a
//! teardown. Its plaintexts may then ride a drain batch, whose commit
//! discharges them as a live commit does.

use std::sync::Arc;

use portable_atomic::{AtomicBool, AtomicUsize, Ordering};
use wacore::runtime::Runtime;
use wacore::store::signal_cache::{LiveReceiveHold, ReceiveScope, SignalStoreCache};

/// One live decrypt phase's hold and the plaintexts it waits for.
pub(super) struct LiveReceive {
    hold: LiveReceiveHold,
    /// Plaintexts decrypted under the hold whose journaling isn't done.
    outstanding: AtomicUsize,
    /// No decrypt adds an obligation any more.
    sealed: AtomicBool,
}

impl LiveReceive {
    fn journal_if_done(&self) {
        if self.sealed.load(Ordering::SeqCst) && self.outstanding.load(Ordering::SeqCst) == 0 {
            self.hold.journaled();
        }
    }
}

/// The phase's handle on its [`LiveReceive`]: the decrypts' scope, their
/// obligations, and the abandon when the phase ends with any outstanding.
pub(super) struct LiveReceivePhase(Arc<LiveReceive>);

impl LiveReceivePhase {
    /// `runtime` is the client's, for the warning of an operation that waits
    /// on the phase's claims.
    pub(super) fn begin(cache: &SignalStoreCache, runtime: &Arc<dyn Runtime>) -> Self {
        Self(Arc::new(LiveReceive {
            hold: cache.begin_live_receive(Arc::clone(runtime)),
            outstanding: AtomicUsize::new(0),
            sealed: AtomicBool::new(false),
        }))
    }

    /// The tag of the stores the phase's decrypts use.
    pub(super) fn scope(&self) -> ReceiveScope {
        self.0.hold.scope()
    }

    /// A decrypt produced a plaintext: the phase is journaled only once it is.
    pub(super) fn expect_journal(&self) -> Arc<JournalObligation> {
        self.0.outstanding.fetch_add(1, Ordering::SeqCst);
        Arc::new(JournalObligation {
            receive: Arc::clone(&self.0),
            discharged: AtomicBool::new(false),
        })
    }

    /// The phase's decrypts are done; with nothing outstanding it is journaled
    /// at once.
    pub(super) fn seal(&self) {
        self.0.sealed.store(true, Ordering::SeqCst);
        self.0.journal_if_done();
    }
}

impl Drop for LiveReceivePhase {
    /// A no-op once journaled.
    fn drop(&mut self) {
        self.0.hold.abandon();
    }
}

/// One plaintext of a [`LiveReceive`], shared by the deliveries that carry it
/// to its commit; its first discharge counts.
pub(super) struct JournalObligation {
    receive: Arc<LiveReceive>,
    discharged: AtomicBool,
}

impl JournalObligation {
    /// The plaintext is journaled, or needs no journal.
    pub(super) fn discharge(&self) {
        if !self.discharged.swap(true, Ordering::SeqCst) {
            self.receive.outstanding.fetch_sub(1, Ordering::SeqCst);
            self.receive.journal_if_done();
        }
    }

    /// The receive's scope, for the stores its plaintext's own handling uses
    /// (a sender-key distribution it carries).
    pub(super) fn scope(&self) -> ReceiveScope {
        self.receive.hold.scope()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod mc_tests;
