//! WF8 with the call registry (`voip-control`): the durability hook is asked
//! only about the stanzas the client accepted.
//!
//! Declared from `call.rs`, whose gate builds this module only with the
//! registry. It runs on `mc_tests`' fixture: stanzas enter at
//! `Client::process_node`, the hook reports each call it is given, and every
//! wait is on an event.

use wacore::voip_control::CallSession;
use wacore_binary::builder::NodeBuilder;
use wacore_binary::{Jid, Server};

use super::mc_tests::{caller, fixture, generic_ack};

#[tokio::test]
async fn forged_terminate_is_acked_without_the_hook() {
    // No hook call is scripted: one would fail and hold the ack back.
    let fixture = fixture([]).await;
    let registry = fixture.client.call_registry();
    let generation = registry.insert(CallSession::new_incoming("CALL-5", caller(), caller()));

    // A terminate for the caller's running call, from someone outside it.
    let outsider = Jid::new("333333333333333", Server::Lid);
    let forged = NodeBuilder::new("call")
        .attr("from", outsider.clone())
        .attr("id", "STANZA-5")
        .attr("t", "1766847153")
        .children([NodeBuilder::new("terminate")
            .attr("call-creator", caller())
            .attr("call-id", "CALL-5")
            .build()])
        .build();
    fixture.deliver(&forged).await;

    // The hook is awaited inside the delivery, so its absence is settled here.
    assert!(
        fixture.calls.is_empty(),
        "a stanza the client discards isn't put to the hook"
    );
    assert!(
        fixture.call_events.is_empty(),
        "nor published: the hook and the bus agree"
    );
    assert!(
        registry.is_current("CALL-5", generation),
        "the call runs on"
    );
    let frames = fixture.frames_until_ack().await;
    assert_eq!(
        frames,
        [generic_ack("STANZA-5", &outsider)],
        "the generic ack, as without a hook"
    );
}
