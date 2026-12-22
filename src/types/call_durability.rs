use anyhow::Result;
use wacore::types::call::IncomingCall;

/// A durable gate for `<call>` stanzas, before the transport acknowledges them.
///
/// Awaited once for each `<call>` stanza the client parses into an
/// [`IncomingCall`], accepts and leaves to the generic `<ack>`: an offer and a
/// group call's offer notice, live or replayed from the offline queue
/// (`offline` set: such a call is long over), a terminate, and every other
/// call action the client accepts. It runs after the client has handled the
/// stanza (the offer receipt a live offer is answered with, what the client
/// learns of the caller, and its events,
/// [`Event::IncomingCall`](wacore::types::events::Event::IncomingCall) and
/// [`Event::MissedCall`](wacore::types::events::Event::MissedCall) among them)
/// and before the `<ack>`, so a host that records calls commits the record
/// first. The call carries what those events leave out: an offline offer reaches
/// the event bus only as a `MissedCall`, without its media (`is_video`) or its
/// group (`group_jid`, `is_group`).
///
/// Only `Ok` lets the `<ack>` go. `Err` withholds it, which leaves the stanza
/// for the server to deliver again (and the hook to be asked again), but
/// doesn't guarantee the redelivery. What the client did with the stanza
/// before the hook stands, the offer receipt included, since that answers the
/// caller's ring rather than acknowledging the stanza.
///
/// A stanza the client answers with an acknowledgement of its own instead of
/// the generic one (an in-call control's typed `<ack>`), or leaves
/// unacknowledged by itself, isn't put to the hook, and neither is one the
/// client can't parse. Nor is one the client discards as forged or stale,
/// which gets its generic `<ack>` as it would without a hook: with
/// `voip-control`, a stanza whose sender or creator isn't the call's, an
/// accept the call doesn't await, one for a superseded call generation, or a
/// group call's terminate from a participant other than its creator. So the
/// hook sees the stanzas the client accepted, as the client sees them: with
/// `voip-control`, the sender canonicalised to the call's session identity.
///
/// Implementations must commit before returning `Ok` and be idempotent: a
/// crash, or a connection lost between the host's commit and the `<ack>`,
/// delivers the stanza again, from the offline queue (`offline` set, though
/// the first delivery may have rung live). Each stanza is handled in a task of
/// its own, so the hook's commits come in no order and overlap: a
/// terminate's can run before or during its offer's (a terminate that
/// overtakes its offer keeps that offer off the bus, not off the hook). A
/// commit isn't cancelled when its connection ends: it runs on, the stanza's
/// `<ack>` is dropped, and the redelivery can reach the hook while it still
/// runs. So merge each record in one atomic commit that any order of a call's
/// stanzas, and two commits of the same stanza at once, leave the same. The
/// call's id (`call.action.call_id()`) and action name a transition;
/// `call.stanza_id` names the stanza, for the actions a call repeats
/// (`transport`, `relaylatency`, `video`, a group's updates). Each stanza's
/// `<ack>` waits for its commit, so return `Ok` at once for one the host
/// doesn't record. A commit dropped unfinished (the runtime shutting down) is
/// indeterminate.
///
/// Configure through `ClientBuilder::with_call_durability_hook` or
/// `BotBuilder::with_call_durability_hook`. Without one installed, the `<ack>`
/// goes as soon as the stanza is handled, at no cost per stanza.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait CallDurabilityHook: wacore::sync_marker::MaybeSendSync {
    /// Commit what the host records of `call` before returning `Ok(())`.
    ///
    /// Return an error when the host cannot establish a durable commit; the
    /// stanza is then left unacknowledged.
    async fn on_call(&self, call: &IncomingCall) -> Result<()>;
}
