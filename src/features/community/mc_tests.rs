//! WF7: `Community::leave` and its IQ, `LeaveCommunityIq`.
//!
//! WhatsApp Web's leave of a community isn't confirmed yet (MultiChat's
//! WA-RE6), so the reference is the node Baileys builds in `communityLeave`
//! (`src/Socket/communities.ts`):
//!
//! ```text
//! communityQuery('@g.us', 'set', [
//!     { tag: 'leave', attrs: {}, content: [{ tag: 'community', attrs: { id } }] }
//! ])
//! ```
//!
//! where `communityQuery` wraps the content in `<iq type xmlns="w:g2" to>`,
//! and Baileys' `'@g.us'` is the group server, a JID with no user, which
//! reads back as `g.us`. The test reads the IQ off the wire, compares it with
//! that node tag for tag and attribute for attribute, answers it, and checks
//! what the leave leaves behind in the community's cached metadata.

use std::sync::Arc;

use super::*;
use wacore::client::context::GroupRoutingInfo;
use wacore::types::message::AddressingMode;
use wacore_binary::builder::NodeBuilder;
use wacore_binary::{Node, NodeRef};

/// The node Baileys' `communityLeave(id)` sends, without the IQ id the client
/// assigns.
fn baileys_community_leave(community: &Jid) -> Node {
    NodeBuilder::new("iq")
        .attr("type", "set")
        .attr("xmlns", "w:g2")
        .attr("to", "g.us")
        .children([NodeBuilder::new("leave")
            .children([NodeBuilder::new("community")
                .attr("id", community.to_string())
                .build()])
            .build()])
        .build()
}

/// A node's attributes as strings, sorted, with `skip` left out.
fn attributes(node: &NodeRef<'_>, skip: &str) -> Vec<(String, String)> {
    let mut attrs: Vec<(String, String)> = node
        .attrs
        .iter()
        .filter(|(key, _)| key.as_ref() != skip)
        .map(|(key, value)| (key.as_ref().to_owned(), value.to_string()))
        .collect();
    attrs.sort();
    attrs
}

/// Tag, attributes (but `skip`) and children of `sent` against `expected`, recursively.
fn assert_same_node(sent: &NodeRef<'_>, expected: &NodeRef<'_>, skip: &str) {
    let tag: &str = expected.tag.as_ref();
    assert_eq!(AsRef::<str>::as_ref(&sent.tag), tag);
    assert_eq!(
        attributes(sent, skip),
        attributes(expected, skip),
        "attributes of <{tag}>"
    );
    let sent_children = sent.children().unwrap_or_default();
    let expected_children = expected.children().unwrap_or_default();
    assert_eq!(
        sent_children.len(),
        expected_children.len(),
        "children of <{tag}>"
    );
    for (sent, expected) in sent_children.iter().zip(expected_children) {
        assert_same_node(sent, expected, skip);
    }
}

#[tokio::test]
async fn leave_community_iq_shape() {
    let (client, transport) = crate::test_utils::create_iq_test_client().await;
    let community: Jid = "120363000000000042@g.us".parse().expect("a group JID");
    client
        .lock_group_metadata(&community)
        .await
        .publish(Arc::new(GroupRoutingInfo::new(
            Vec::new(),
            AddressingMode::Pn,
        )))
        .await;
    assert!(client.get_group_cache().get(&community).await.is_some());

    let leaving = {
        let client = Arc::clone(&client);
        let community = community.clone();
        tokio::spawn(async move { client.community().leave(community).await })
    };
    let sent = crate::test_utils::decode_sent_iq(&transport, 0).await;
    let sent = sent.get();
    let id = sent
        .attrs()
        .optional_string("id")
        .expect("the client names its IQ")
        .to_string();
    let expected = baileys_community_leave(&community);
    assert_same_node(sent, &expected.as_node_ref(), "id");

    let answer = NodeBuilder::new("iq")
        .attr("type", "result")
        .attr("id", id.as_str())
        .attr("from", "g.us")
        .build();
    crate::test_utils::answer_iq(&client, &id, &answer).await;
    leaving
        .await
        .expect("the leave task completes")
        .expect("an answered leave succeeds");

    assert!(
        client.get_group_cache().get(&community).await.is_none(),
        "the community's cached metadata goes with the leave"
    );
    assert!(
        client
            .persistence_manager
            .backend()
            .get_group_metadata(&community.to_string())
            .await
            .expect("the store reads")
            .is_none(),
        "and so does its persisted copy"
    );
}
