//! Signal/sender-key store adapters, per-session locks and noise socket access.

use super::*;
use anyhow::Context as _;

/// Own the receive quiescence before acquiring session/mapping/registry locks.
/// Pending rows are committed before this scope is exposed, so its flushes
/// cannot persist a drain ratchet whose message is still only in memory.
/// Holding every drain permit is what excludes other stanzas mid-decrypt —
/// one permit proves nothing once the drain pool is wider than one.
pub(crate) struct SignalMaintenance<'a> {
    client: &'a Client,
    quiescence: MessageQuiescence,
    connection_generation: u64,
}

impl SignalMaintenance<'_> {
    /// Retain admission's identity when a publisher releases its permit for
    /// host code, then enters maintenance again.
    pub(crate) fn generation(&self) -> (u64, u64) {
        (self.connection_generation, self.quiescence.pool())
    }

    pub(crate) fn ensure_current(&self) -> Result<()> {
        anyhow::ensure!(
            self.client.connection_generation.load(Ordering::Acquire) == self.connection_generation
                && self
                    .client
                    .message_semaphore_generation
                    .load(Ordering::SeqCst)
                    == self.quiescence.pool(),
            "connection or processing permit changed during Signal maintenance"
        );
        Ok(())
    }

    // Keep the cache-flush polling body shared by recovery and notifications.
    // The maintenance's quiescence orders the flush while its pool is the
    // current one, which the flush gate decides (`Client::signal_flush_order`).
    #[inline(never)]
    pub(crate) fn flush(&self) -> wacore::runtime::BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.ensure_current()?;
            let order = self
                .client
                .signal_flush_order(Some(&self.quiescence))
                .await
                .context("processing permit changed during Signal maintenance")?;
            self.ensure_current()?;
            self.client.write_signal_cache(&order).await?;
            drop(order);
            self.ensure_current()
        })
    }

    #[inline(never)]
    pub(crate) fn clear_device_record<'a>(
        &'a self,
        user: &'a str,
        record: &'a wacore::store::traits::DeviceListRecord,
    ) -> wacore::runtime::BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.ensure_current()?;
            let _change = self
                .client
                .signal_cache
                .identity_continuity
                .changing([user]);
            self.client
                .clear_device_record_unflushed(user, record)
                .await;
            self.flush().await
        })
    }
}

/// The right to write the whole Signal cache ([`Client::write_signal_cache`]):
/// the flush gate (`Client::signal_flush_lifecycle`) is held, and under it no
/// decrypt the offline drain's batch rule covers can be in flight beside the
/// write: the batcher is live, or the current pool's quiescence takes a single
/// permit (it covers none), or the holder has the whole quiescence of the
/// current drain pool, under which it committed the drain batch first.
///
/// Every decrypt the offline drain's batch rule doesn't cover holds its own
/// advances out of every flush until its plaintexts are journaled
/// (`Client::drain_covers`, `message::live_receive`), so live, a whole-cache
/// write needs no permit. A covered decrypt's advance relies on the rule
/// itself, so it may be written only under its pool's quiescence after the
/// batch commit. The teardown installs the next connection's drain pool and
/// re-arms the batcher under the gate, so a flush that found the batcher live,
/// or its quiescence's pool current, writes wholly before that drain begins,
/// and one that comes after finds the drain and goes through its batch. A
/// quiescence whose pool a teardown retired (its settle timed out on the
/// holder) orders nothing.
///
/// Lock order: message permits (a stanza's permit, a quiescence), a client
/// session lock and the account fence come before the gate; then
/// `offline_terminal_lock`, then the cache's flush lock and its store locks.
/// No holder of the gate waits for a permit, a session lock or a live
/// receive's claim (a flush writes what a claimed address held before it), so
/// a stanza may flush under its own permit, and the teardown takes the gate
/// only after its settle's quiescence.
pub(crate) struct SignalFlushOrder<'a> {
    _gate: async_lock::MutexGuard<'a, ()>,
}

impl Client {
    /// Pairwise identity writes must take the account anchor before the device.
    pub(crate) async fn lock_companion_account(
        &self,
        jid: &Jid,
    ) -> Option<async_lock::MutexGuardArc<()>> {
        use wacore::types::jid::JidExt as _;
        if jid.device == 0 {
            return None;
        }
        let primary = wacore::types::jid::adv_account_jid(jid).to_protocol_address();
        Some(
            self.session_lock_for(primary.as_str())
                .await
                .lock_arc()
                .await,
        )
    }

    /// Drain buffered rows before taking any Signal or topology locks. Never
    /// call batch-safe flushing inside the returned scope: it would reacquire
    /// the same non-reentrant quiescence during offline delivery.
    #[inline(never)]
    pub(crate) fn begin_signal_maintenance(
        self: &Arc<Self>,
    ) -> wacore::runtime::BoxFuture<'_, Result<SignalMaintenance<'_>>> {
        // Share this state machine across recovery, refresh and notification
        // callers instead of duplicating the commit/permit polling branches.
        Box::pin(async move {
            self.ensure_signal_maintenance_context()?;
            let connection_generation = self.connection_generation.load(Ordering::Acquire);
            loop {
                let quiescence = self.acquire_message_quiescence().await;
                anyhow::ensure!(
                    self.connection_generation.load(Ordering::Acquire) == connection_generation,
                    "connection changed while entering Signal maintenance"
                );
                if self.message_semaphore_generation.load(Ordering::SeqCst) != quiescence.pool() {
                    drop(quiescence);
                    continue;
                }
                anyhow::ensure!(
                    self.commit_inbound_batch_quiesced(Some(connection_generation), &quiescence)
                        .await,
                    "pending inbound rows could not commit before Signal maintenance"
                );
                anyhow::ensure!(
                    self.connection_generation.load(Ordering::Acquire) == connection_generation,
                    "connection changed while committing Signal maintenance rows"
                );
                // Completing a deferred drain can widen the semaphore. Re-enter
                // on the new instance before exposing a permit ownership proof.
                if self.message_semaphore_generation.load(Ordering::SeqCst) != quiescence.pool() {
                    drop(quiescence);
                    continue;
                }
                return Ok(SignalMaintenance {
                    client: self.as_ref(),
                    quiescence,
                    connection_generation,
                });
            }
        })
    }

    /// Build a [`SignalProtocolStoreAdapter`] from the current device state and signal cache.
    pub(crate) fn signal_adapter(
        &self,
    ) -> crate::store::signal_adapter::SignalProtocolStoreAdapter {
        self.signal_adapter_from(self.persistence_manager.clone())
    }

    /// Build a standalone [`SenderKeyAdapter`] from the current device state and
    /// signal cache, avoiding the full five-store adapter on the SKDM path.
    pub(crate) fn sender_key_adapter(&self) -> crate::store::signal_adapter::SenderKeyAdapter {
        crate::store::signal_adapter::SenderKeyAdapter::new(
            self.persistence_manager.clone(),
            self.signal_cache.clone(),
        )
    }

    /// Build a [`SignalProtocolStoreAdapter`] from a pre-fetched persistence handle.
    pub(crate) fn signal_adapter_from(
        &self,
        device_store: Arc<PersistenceManager>,
    ) -> crate::store::signal_adapter::SignalProtocolStoreAdapter {
        crate::store::signal_adapter::SignalProtocolStoreAdapter::new(
            device_store,
            self.signal_cache.clone(),
        )
    }

    /// Get the per-address session mutex from the lock cache.
    pub(crate) async fn session_lock_for(&self, signal_addr_str: &str) -> Arc<Mutex<()>> {
        self.session_locks
            .get_with_by_ref(signal_addr_str, async { Arc::new(Mutex::new(())) })
            .await
    }

    /// Acquire the per-group cold-distribution single-flight guard.
    pub(crate) async fn group_distribution_lock(
        &self,
        group: &Jid,
    ) -> async_lock::MutexGuardArc<()> {
        self.group_distribution_locks
            .get_with_by_ref(group, async { Arc::new(Mutex::new(())) })
            .await
            .lock_arc()
            .await
    }

    /// Get the active noise socket, or error if not connected.
    pub(crate) fn get_noise_socket(&self) -> Result<Arc<NoiseSocket>, ClientError> {
        self.noise_socket
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .ok_or(ClientError::NotConnected)
    }

    /// Force any pending write-behind Signal cache state to the backend,
    /// returning once the flush completes (or fails). A live receive whose
    /// plaintexts aren't journaled yet stays out of it, as its message is
    /// (`message::live_receive`): the flush writes what its addresses held
    /// before it, and the redelivery decrypts it again if it never is.
    ///
    /// The live receive path schedules a coalesced flush (see `signal_flush.rs`)
    /// instead of writing through, and lease-covered sends do the same. Only a
    /// send that raises a session or sender-key counter lease flushes
    /// synchronously. On success, the
    /// backend normally trails the cache by about the coalescing window, but
    /// that is not a hard wall-clock bound — the timer can slip under runtime
    /// starvation and the flush can wait on locks or slow/failing storage (a
    /// backend outage extends it until the retry loop succeeds). Use this to
    /// settle durability deterministically before reading persisted state or
    /// ahead of a non-graceful shutdown — and check the returned `Result`, as a
    /// failure leaves state pending.
    ///
    /// Call from a control task, never from inside an event handler or an
    /// [`InboundDurabilityHook`]: during an offline-sync drain those run while
    /// the processing permit is held, and settling routes through that same
    /// permit — re-entering it would deadlock.
    ///
    /// [`InboundDurabilityHook`]: crate::types::durability_hook::InboundDurabilityHook
    pub async fn flush_pending_signal_state(&self) -> Result<(), SignalMaintenanceError> {
        self.flush_signal_cache_batch_safe().await
    }

    /// Take the flush gate and say whether, under it, the whole Signal cache
    /// may be written by the holder of `quiescence` (or of none): the order
    /// every whole-cache flush takes ([`SignalFlushOrder`]).
    pub(crate) async fn signal_flush_order(
        &self,
        quiescence: Option<&MessageQuiescence>,
    ) -> Option<SignalFlushOrder<'_>> {
        self.signal_flush_order_gated(self.signal_flush_lifecycle.lock().await, quiescence)
            .ok()
    }

    /// [`Self::signal_flush_order`] under a gate the caller already holds,
    /// which it gets back when the flush isn't ordered.
    pub(crate) fn signal_flush_order_gated<'a>(
        &self,
        gate: async_lock::MutexGuard<'a, ()>,
        quiescence: Option<&MessageQuiescence>,
    ) -> Result<SignalFlushOrder<'a>, async_lock::MutexGuard<'a, ()>> {
        if self.no_covered_decrypt_beside(quiescence) {
            Ok(SignalFlushOrder { _gate: gate })
        } else {
            Err(gate)
        }
    }

    /// Whether no decrypt the offline drain's batch rule covers can be in
    /// flight beside a holder of `quiescence`. The rule covers a decrypt only
    /// while the batcher batches, under a permit of the current pool whose
    /// quiescence takes every permit (`Client::drain_covers`), so there is
    /// none when the batcher is live or the current pool's quiescence takes
    /// one permit, and the whole quiescence of that pool excludes them all.
    /// Read under the flush gate, which orders it against the teardown's
    /// install of the next drain; the drain's end (`deactivate`, then the live
    /// pool) only ever turns it true.
    fn no_covered_decrypt_beside(&self, quiescence: Option<&MessageQuiescence>) -> bool {
        if !self.inbound_commit_batch.is_active() {
            return true;
        }
        let (generation, pool) = self.read_message_semaphore();
        !pool.quiesces_every_permit
            || quiescence.is_some_and(|quiescence| quiescence.pool() == generation)
    }

    /// Write the in-memory Signal cache to the database backend, every store
    /// of it, under the order that makes that safe ([`SignalFlushOrder`]).
    /// Invoked by the send path (synchronously, pre-wire), the receive-path
    /// coalescer, and the drain/retry/teardown recovery paths — not
    /// unconditionally per message.
    pub(crate) async fn write_signal_cache(
        &self,
        _order: &SignalFlushOrder<'_>,
    ) -> Result<(), anyhow::Error> {
        // Clone the backend before awaiting so a slow write cannot retain the
        // device guard and stall every concurrent Device write.
        let backend = self
            .persistence_manager
            .get_device_snapshot()
            .backend
            .clone();
        self.signal_cache
            .flush(&*backend)
            .await
            .context("Failed to flush signal cache")
    }

    /// A fixture's whole-cache flush, ordered by the gate alone: the test or
    /// benchmark decides that nothing it doesn't model is in flight.
    #[cfg(any(test, feature = "bench-harness"))]
    pub(crate) async fn flush_signal_cache(&self) -> Result<(), anyhow::Error> {
        let order = SignalFlushOrder {
            _gate: self.signal_flush_lifecycle.lock().await,
        };
        self.write_signal_cache(&order).await
    }

    /// Signal-cache flush that is safe while the offline drain is active.
    ///
    /// A whole-cache write persists ratchet advances of drain entries that may
    /// not have a durable buffered row yet, so it is safe only under the order
    /// [`signal_flush_order`](Self::signal_flush_order) checks: no decrypt the
    /// drain covers in flight (the batcher live, say), or the current drain
    /// pool's quiescence held after a batch commit. Everything that holds
    /// neither goes through this `_batch_safe` variant.
    ///
    /// During the drain, decrypted messages accumulate in the commit batcher
    /// with no durable buffered copy; flushing the cache from an unrelated
    /// path (a retry receipt, a send, an identity change) would persist their
    /// ratchet advances, and a crash/teardown that then drops the entries
    /// turns each redelivery into an ackable duplicate — silent loss for hook
    /// consumers. So in drain mode this routes through the batcher: commit
    /// the pending entries (rows first) and flush under the processing
    /// permit. Outside the drain it writes the cache under the flush gate,
    /// re-checking under it that the batcher is still live
    /// ([`Self::signal_flush_order`]): every decrypt that isn't under a permit
    /// of the current drain pool holds its own advances out of every flush
    /// until its plaintexts are journaled (`Client::drain_covers`,
    /// `message::live_receive`), so a live flush orders nothing against the
    /// stanzas in flight, and the gate orders it against the teardown that
    /// re-arms the batcher for the next connection's drain.
    ///
    /// Must NOT be called while holding the processing permit (during the
    /// drain it acquires it); permit-holding paths commit via the batcher
    /// directly.
    pub(crate) async fn flush_signal_cache_batch_safe(&self) -> Result<(), SignalMaintenanceError> {
        if !self.inbound_commit_batch.is_active() {
            #[cfg(test)]
            self.inbound_commit_batch.live_flush_pause().point().await;
            let gate = self.signal_flush_lifecycle.lock().await;
            return self.flush_signal_cache_batch_safe_gated(gate).await;
        }
        self.flush_signal_cache_through_the_drain().await
    }

    /// [`Self::flush_signal_cache_batch_safe`] for a caller holding the flush
    /// gate: live, the write runs under it; draining, the gate is let go
    /// before the drain's quiescence, which comes first in the lock order.
    pub(crate) async fn flush_signal_cache_batch_safe_gated(
        &self,
        gate: async_lock::MutexGuard<'_, ()>,
    ) -> Result<(), SignalMaintenanceError> {
        match self.signal_flush_order_gated(gate, None) {
            Ok(order) => self
                .write_signal_cache(&order)
                .await
                .map_err(SignalMaintenanceError::Storage),
            Err(gate) => {
                drop(gate);
                self.flush_signal_cache_through_the_drain().await
            }
        }
    }

    /// The drain's batch-safe flush: commit the pending entries (rows first)
    /// and flush under the processing permit.
    async fn flush_signal_cache_through_the_drain(&self) -> Result<(), SignalMaintenanceError> {
        // Under the permit the commit ALWAYS flushes the Signal cache (an empty
        // batch still flushes — see flush_inbound_commits_under_permit), so a
        // successful call is proof the out-of-band advance is persisted; no
        // stale is_active() re-check needed even if the drain finisher
        // deactivated while we waited for the permit.
        let Some(client) = self.self_weak.get().and_then(|w| w.upgrade()) else {
            // Drain active but no live client to route the permit-held flush
            // through (practically unreachable — the run loop holds a strong
            // Arc). Fail closed regardless of has_entries(): an empty drain can
            // still carry dirty SKDM-only advances with no rows, and a raw
            // flush here would persist them rowless — the exact loss this
            // batch-safe path exists to prevent. Leaving the cache unflushed
            // makes the server redeliver.
            return Err(SignalMaintenanceError::DrainShuttingDown);
        };
        client
            .flush_inbound_commits_under_permit_result(false, None, None)
            .await
            .map_err(SignalMaintenanceError::DrainCommitFailed)
    }

    /// Pre-wire durability gate for the send path. Flushes synchronously only
    /// when an outbound crypto advance actually demands it — a raised session
    /// counter lease or a raised sender-key lease not yet persisted (see
    /// `SignalStoreCache::needs_pre_wire_flush`). Otherwise the dirty state is
    /// covered by an existing durable lease, so it only needs to land
    /// eventually: it rides the same coalesced write-behind as the receive
    /// path instead of paying a serialize + storage transaction per message.
    /// A failure must abort the send — transmitting a ciphertext whose lease
    /// could not be persisted reintroduces the counter-reuse window.
    ///
    /// The gate is deliberately a GLOBAL predicate, not one scoped to the
    /// addresses this stanza encrypted for: the send path does not carry them
    /// back up, and erring toward an extra flush is the safe direction (it can
    /// over-flush, never under-flush). The cost is a sharp edge under a failing
    /// backend: another session's pending lease makes this send flush, and that
    /// flush's failure aborts this send too — the same collateral every send
    /// took before leases existed, now limited to the window where some lease
    /// is actually unpersisted. So "a lease-covered send needs no flush" is a
    /// statement about what this send REQUIRES, not a promise it never flushes.
    pub(crate) async fn confirm_signal_state_pre_wire(
        &self,
    ) -> Result<wacore::session_engine::publication::SignalCommitOutcome, anyhow::Error> {
        use wacore::session_engine::publication::SignalCommitOutcome;
        if self.signal_cache.needs_pre_wire_flush().await {
            self.flush_signal_cache_batch_safe().await?;
            return Ok(SignalCommitOutcome::CommittedWrite);
        }
        self.schedule_signal_flush(self.connection_generation.load(Ordering::Acquire));
        Ok(SignalCommitOutcome::DurableLease)
    }

    /// [`flush_signal_cache_batch_safe`](Self::flush_signal_cache_batch_safe)
    /// with error logging instead of propagation.
    pub(crate) async fn flush_signal_cache_batch_safe_logged(
        &self,
        context: &str,
        id: Option<&str>,
    ) {
        if let Err(e) = self.flush_signal_cache_batch_safe().await {
            log_signal_flush_error(context, id, &e);
        }
    }
}

fn log_signal_flush_error(context: &str, id: Option<&str>, e: &SignalMaintenanceError) {
    if let Some(id) = id {
        log::error!("Failed to flush signal cache ({context} {id}): {e:?}");
    } else {
        log::error!("Failed to flush signal cache ({context}): {e:?}");
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use wacore::store::in_memory::InMemoryBackend;
    use wacore_binary::{Jid, Server};

    #[tokio::test]
    async fn signal_flush_context_preserves_the_backend_error_chain() {
        let backend = Arc::new(InMemoryBackend::new());
        let client = crate::test_utils::create_test_client_with_backend(backend.clone()).await;
        let peer = Jid::new("12025550111", Server::Pn).with_device(1);
        crate::test_utils::seed_peer_session(&client, &peer).await;
        backend.set_fail_session_writes(true);

        let error = client
            .flush_signal_cache()
            .await
            .expect_err("injected backend failure must propagate");
        let chain: Vec<String> = error.chain().map(ToString::to_string).collect();

        assert_eq!(
            chain.first().map(String::as_str),
            Some("Failed to flush signal cache")
        );
        assert!(
            chain
                .iter()
                .any(|cause| cause.contains("put_sessions_batch failing (test hook)")),
            "typed backend cause missing from {chain:?}"
        );
    }

    #[tokio::test]
    async fn flush_pending_signal_state_settles_a_healthy_backend() {
        let backend = Arc::new(InMemoryBackend::new());
        let client = crate::test_utils::create_test_client_with_backend(backend.clone()).await;
        let peer = Jid::new("12025550112", Server::Pn).with_device(1);
        crate::test_utils::seed_peer_session(&client, &peer).await;

        client
            .flush_pending_signal_state()
            .await
            .expect("a healthy backend must settle");
    }

    #[tokio::test]
    async fn flush_pending_signal_state_reports_a_backend_failure_as_storage() {
        let backend = Arc::new(InMemoryBackend::new());
        let client = crate::test_utils::create_test_client_with_backend(backend.clone()).await;
        let peer = Jid::new("12025550113", Server::Pn).with_device(1);
        crate::test_utils::seed_peer_session(&client, &peer).await;
        backend.set_fail_session_writes(true);

        let error = client
            .flush_pending_signal_state()
            .await
            .expect_err("injected backend failure must propagate");
        assert!(matches!(error, SignalMaintenanceError::Storage(_)));
        assert!(std::error::Error::source(&error).is_some());
    }
}
