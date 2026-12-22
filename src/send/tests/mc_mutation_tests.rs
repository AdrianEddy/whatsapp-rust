//! WF11: a revoke, a pin or unpin, a reaction and an edit sent under a
//! caller's `MutationOptions`.
//!
//! Each operation is sent twice with the same options, as a host sends it
//! again after a crash: the two sends must be the same message, the same id on
//! the wire and the same protobuf under it (an encrypted reaction's once
//! decrypted). What the client draws per send on the wire, a revoke's or a
//! plain edit's `messageSecret` and `<reporting>` token and an encrypted
//! envelope's IV, differs by design and is not compared. The id is the
//! stanza's own, so the retry cache holds the mutation under it, as it does
//! under a fresh id (an id borrowed through `EditOptions::stanza_id` binds
//! nothing). Without options each send is a new message, stamped by the
//! client's clock.

use super::*;
use crate::{MessageId, MessageRef, MutationOptions};

/// The wire's stanzas, decoded, in wire order.
fn wire(
    transport: &Arc<crate::transport::mock::CapturingMockTransport>,
) -> Vec<Arc<wacore_binary::OwnedNodeRef>> {
    crate::test_utils::decrypt_wire_frames(&transport.sent(), &[0; 32])
        .into_iter()
        .map(|payload| {
            let bytes = wacore_binary::util::unpack(&payload).unwrap().into_owned();
            Arc::new(wacore_binary::OwnedNodeRef::new(bytes).unwrap())
        })
        .collect()
}

/// How many `<message>` stanzas on the wire carry `id`.
fn messages_with_id(
    transport: &Arc<crate::transport::mock::CapturingMockTransport>,
    id: &str,
) -> usize {
    wire(transport)
        .iter()
        .filter(|node| {
            node.get().tag == "message"
                && node.get().attrs().optional_string("id").as_deref() == Some(id)
        })
        .count()
}

const AT: i64 = 1_766_000_000_123;

fn options(id: &str) -> MutationOptions {
    MutationOptions::default()
        .with_message_id(MessageId::new(id).unwrap())
        .with_sender_timestamp_ms(AT)
}

/// A DM client and our own message in that chat, the target of every mutation.
async fn dm() -> (
    Arc<Client>,
    Arc<crate::transport::mock::CapturingMockTransport>,
    Jid,
) {
    let (client, transport) = crate::test_utils::create_iq_test_client().await;
    let (peer, _) = seed_dm_wire_namespace_state(&client).await;
    (client, transport, peer)
}

fn own_target(peer: &Jid) -> MessageRef<'_> {
    MessageRef::new(peer, MessageId::new("OWN_ORIGINAL").unwrap(), None, true).unwrap()
}

/// Both sends are one message: the options' id, the same content, both on the
/// wire under that id, and the retry cache holding it.
async fn assert_one_message(
    client: &Arc<Client>,
    transport: &Arc<crate::transport::mock::CapturingMockTransport>,
    first: &SendResult,
    second: &SendResult,
    id: &str,
) {
    assert_eq!(first.message_id, id);
    assert_eq!(second.message_id, id);
    assert_eq!(first.message, second.message, "the same content under {id}");
    assert_eq!(
        messages_with_id(transport, id),
        2,
        "both sends went out as {id}"
    );
    assert!(
        client.recent_message_bytes(&first.to, id).await.is_some(),
        "the mutation's own id binds the retry cache"
    );
}

#[tokio::test]
async fn revoke_with_supplied_id_is_identical_on_retry() {
    let (client, transport, peer) = dm().await;
    let target = own_target(&peer);
    let first = client
        .revoke_message_with_options(&target, options("3EB0REVOKE0001"))
        .await
        .unwrap();
    let second = client
        .revoke_message_with_options(&target, options("3EB0REVOKE0001"))
        .await
        .unwrap();
    assert_one_message(&client, &transport, &first, &second, "3EB0REVOKE0001").await;
    let revoke = first.message.protocol_message.as_option().unwrap();
    assert_eq!(
        revoke.key.as_option().unwrap().id.as_deref(),
        Some("OWN_ORIGINAL"),
        "the revoke names its target, not itself"
    );

    // The raw call with the same options is the same message too.
    let raw = client
        .revoke_message_raw_with_options(
            &peer,
            "OWN_ORIGINAL",
            RevokeType::Sender,
            options("3EB0REVOKE0001"),
        )
        .await
        .unwrap();
    assert_eq!(raw.message_id, "3EB0REVOKE0001");
    assert_eq!(raw.message, first.message);
}

#[tokio::test]
async fn pin_with_supplied_id_and_time_is_identical_on_retry() {
    let (client, transport, peer) = dm().await;
    let target = own_target(&peer);
    let first = client
        .pin_message_with_options(&target, PinDuration::Days7, options("3EB0PIN0001"))
        .await
        .unwrap();
    let second = client
        .pin_message_with_options(&target, PinDuration::Days7, options("3EB0PIN0001"))
        .await
        .unwrap();
    assert_one_message(&client, &transport, &first, &second, "3EB0PIN0001").await;
    let pin = first.message.pin_in_chat_message.as_option().unwrap();
    assert_eq!(pin.sender_timestamp_ms, Some(AT), "the caller's time");
    assert_eq!(
        pin.r#type,
        Some(wa::message::pin_in_chat_message::Type::PinForAll)
    );

    let first = client
        .unpin_message_with_options(&target, options("3EB0UNPIN0001"))
        .await
        .unwrap();
    let second = client
        .unpin_message_with_options(&target, options("3EB0UNPIN0001"))
        .await
        .unwrap();
    assert_one_message(&client, &transport, &first, &second, "3EB0UNPIN0001").await;
    let unpin = first.message.pin_in_chat_message.as_option().unwrap();
    assert_eq!(unpin.sender_timestamp_ms, Some(AT));
    assert_eq!(
        unpin.r#type,
        Some(wa::message::pin_in_chat_message::Type::UnpinForAll)
    );
}

#[tokio::test]
async fn reaction_with_supplied_id_is_identical_on_retry() {
    let (client, transport, peer) = dm().await;
    let target = own_target(&peer);
    let first = client
        .send_reaction_with_options(&target, "👍", options("3EB0REACT0001"))
        .await
        .unwrap();
    let second = client
        .send_reaction_with_options(&target, "👍", options("3EB0REACT0001"))
        .await
        .unwrap();
    assert_one_message(&client, &transport, &first, &second, "3EB0REACT0001").await;
    let reaction = first.message.reaction_message.as_option().unwrap();
    assert_eq!(reaction.sender_timestamp_ms, Some(AT));
    assert_eq!(reaction.text.as_deref(), Some("👍"));
}

/// A Community Announcement Group's reaction is encrypted with the target's
/// secret under a fresh IV each time; what it decrypts to is the same, and so
/// is its id.
#[tokio::test]
async fn encrypted_reaction_with_supplied_id_and_time_is_the_same_reaction() {
    let fixture = GroupSendFixture::new().await;
    let mut routing = (*fixture
        .client
        .get_group_cache()
        .get(&fixture.group)
        .await
        .unwrap())
    .clone();
    routing.is_community_announce = Some(true);
    fixture
        .client
        .get_group_cache()
        .insert(fixture.group.clone(), Arc::new(routing))
        .await;
    let secret = [177; 32];
    fixture
        .client
        .persistence_manager
        .backend()
        .put_msg_secrets(vec![wacore::store::traits::MsgSecretEntry::new(
            &fixture.group,
            &fixture.member,
            "RECEIVED_POST",
            secret,
            0,
            1_700_000_000,
        )])
        .await
        .unwrap();
    let target = MessageRef::new(
        &fixture.group,
        MessageId::new("RECEIVED_POST").unwrap(),
        Some(&fixture.member),
        false,
    )
    .unwrap();
    let modifier = fixture.client.lid().unwrap().to_non_ad_string();
    let author = fixture.member.to_non_ad_string();

    let mut ids = Vec::new();
    for _ in 0..2 {
        let sent = fixture
            .client
            .send_reaction_with_options(&target, "👍", options("3EB0CAGREACT01"))
            .await
            .unwrap();
        let envelope = sent.message.enc_reaction_message.as_option().unwrap();
        let inner = wacore::reaction::decrypt_reaction_with_secret(
            envelope.enc_payload.as_deref().unwrap(),
            envelope.enc_iv.as_deref().unwrap(),
            &secret,
            "RECEIVED_POST",
            &author,
            &modifier,
        )
        .unwrap();
        assert_eq!(inner.text.as_deref(), Some("👍"));
        assert_eq!(inner.sender_timestamp_ms, Some(AT), "the caller's time");
        ids.push(sent.message_id);
    }
    assert_eq!(ids, ["3EB0CAGREACT01", "3EB0CAGREACT01"]);
}

#[tokio::test]
async fn edit_with_supplied_id_and_time_is_identical_on_retry() {
    let (client, transport, peer) = dm().await;
    let target = own_target(&peer);
    let edit = |id: &str| {
        EditRequest::new(target.clone(), wa::Message::text("changed"))
            .with_options(EditOptions::default().with_mutation(options(id)))
    };
    let first = client.edit_message(edit("3EB0EDIT0001")).await.unwrap();
    let second = client.edit_message(edit("3EB0EDIT0001")).await.unwrap();
    assert_one_message(&client, &transport, &first, &second, "3EB0EDIT0001").await;
    let protocol = first.message.protocol_message.as_option().unwrap();
    assert_eq!(protocol.timestamp_ms, Some(AT), "the caller's time");

    // The raw call takes the same options.
    let raw = client
        .edit_message_raw(
            &peer,
            "OWN_ORIGINAL",
            wa::Message::text("changed"),
            EditOptions::default().with_mutation(options("3EB0EDIT0001")),
        )
        .await
        .unwrap();
    assert_eq!(raw.message_id, "3EB0EDIT0001");
    assert_eq!(raw.message, first.message);

    // A borrowed stanza id binds no retry-cache entry, unlike the edit's own.
    let borrowed = client
        .edit_message(
            EditRequest::new(target.clone(), wa::Message::text("borrowed")).with_options(
                EditOptions::default()
                    .with_stanza_id(crate::StanzaId::new("3EB0BORROW01").unwrap()),
            ),
        )
        .await
        .unwrap();
    assert_eq!(borrowed.message_id, "3EB0BORROW01");
    assert!(
        client
            .recent_message_bytes(&borrowed.to, "3EB0BORROW01")
            .await
            .is_none()
    );

    // And an edit takes one or the other.
    let both = client
        .edit_message(
            EditRequest::new(target.clone(), wa::Message::text("both")).with_options(
                EditOptions::default()
                    .with_stanza_id(crate::StanzaId::new("3EB0BORROW02").unwrap())
                    .with_mutation(options("3EB0EDIT0002")),
            ),
        )
        .await;
    assert!(
        matches!(both, Err(SendError::InvalidRequest(_))),
        "{both:?}"
    );
    assert_eq!(messages_with_id(&transport, "3EB0EDIT0002"), 0);
    assert_eq!(messages_with_id(&transport, "3EB0BORROW02"), 0);
}

#[tokio::test]
async fn none_keeps_fresh_ids() {
    let (client, _transport, peer) = dm().await;
    let target = own_target(&peer);

    let before = client.runtime.wall_time_millis();
    let pins = [
        client
            .pin_message(&target, PinDuration::Days7)
            .await
            .unwrap(),
        client
            .pin_message_with_options(&target, PinDuration::Days7, MutationOptions::default())
            .await
            .unwrap(),
    ];
    let reactions = [
        client.send_reaction(&target, "👍").await.unwrap(),
        client
            .send_reaction_with_options(&target, "👍", MutationOptions::default())
            .await
            .unwrap(),
    ];
    let edits = [
        client
            .edit_message(EditRequest::new(target.clone(), wa::Message::text("a")))
            .await
            .unwrap(),
        client
            .edit_message(EditRequest::new(target.clone(), wa::Message::text("a")))
            .await
            .unwrap(),
    ];
    let revokes = [
        client.revoke_message(&target).await.unwrap(),
        client
            .revoke_message_with_options(&target, MutationOptions::default())
            .await
            .unwrap(),
    ];
    let after = client.runtime.wall_time_millis();

    for pair in [&pins, &reactions, &edits, &revokes] {
        assert_ne!(
            pair[0].message_id, pair[1].message_id,
            "a fresh id each time"
        );
    }
    let stamped = pins
        .iter()
        .map(|sent| {
            sent.message
                .pin_in_chat_message
                .as_option()
                .unwrap()
                .sender_timestamp_ms
        })
        .chain(reactions.iter().map(|sent| {
            sent.message
                .reaction_message
                .as_option()
                .unwrap()
                .sender_timestamp_ms
        }))
        .chain(edits.iter().map(|sent| {
            sent.message
                .protocol_message
                .as_option()
                .unwrap()
                .timestamp_ms
        }));
    for at in stamped {
        let at = at.expect("every mutation states its time");
        assert!(
            (before..=after).contains(&at),
            "the client's clock: {at} outside {before}..={after}"
        );
    }
}
