//! WF6: `AppStateSettings::set_keep_chats_archived`, the typed setter of the
//! `setting_unarchiveChats` mutation (upstream 57fef18b, backported).
//!
//! The wire flag is the inverse of the setter's: `unarchiveChats` is true when
//! a new message brings an archived chat back, which is "Keep chats archived"
//! turned off. The test takes the mutation the setter puts on the wire and
//! hands it back through the inbound dispatch, as a linked device receives it.

use std::sync::{Arc, Mutex};

use super::*;
use crate::features::chat_actions::capture_app_state_mutation as capture;
use wacore::types::events::{CoreEventBus, EventHandler, EventInterest};

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<Arc<Event>>>,
}

impl EventHandler for Recorder {
    fn handle_event(&self, event: Arc<Event>) {
        self.events.lock().expect("recorder lock").push(event);
    }

    fn interest(&self) -> EventInterest {
        EventInterest::ALL
    }
}

/// What a linked device dispatches for `mutation`, and the events it publishes.
fn received(mutation: &Mutation) -> (AppStateDispatchOutcome, Vec<Arc<Event>>) {
    let bus = CoreEventBus::new();
    let recorder = Arc::new(Recorder::default());
    bus.subscribe_handler(recorder.clone()).detach();
    let outcome = dispatch_app_state_setting_mutation_outcome(&bus, &mut mutation.clone(), false);
    let events = recorder.events.lock().expect("recorder lock").clone();
    (outcome, events)
}

#[tokio::test]
async fn unarchive_setting_roundtrip() {
    let schema = &schemas::UNARCHIVE_CHATS_SETTING;
    assert_eq!(schema.collection, schemas::Collection::RegularLow);
    assert_eq!(schema.version, 4);
    assert_eq!(schema.value_field, Some("unarchiveChatsSetting"));
    assert_eq!(schema.module, "WAWebArchiveSettingSync");

    for (keep, unarchive) in [(true, false), (false, true)] {
        let mutation = capture(schema.collection.as_str(), move |client| async move {
            client
                .app_state_settings()
                .set_keep_chats_archived(keep)
                .await
        })
        .await;
        assert_eq!(mutation.index, ["setting_unarchiveChats"]);
        assert_eq!(mutation.operation, wa::syncd_mutation::SyncdOperation::Set);
        let value = mutation
            .action_value
            .as_ref()
            .expect("the setter writes an action value");
        assert_eq!(
            value
                .unarchive_chats_setting
                .as_option()
                .and_then(|setting| setting.unarchive_chats),
            Some(unarchive),
            "keep={keep} rides on the wire as its inverse"
        );
        let timestamp = value.timestamp.expect("the setter stamps the action");

        let (outcome, events) = received(&mutation);
        assert_eq!(
            outcome,
            AppStateDispatchOutcome::Event("UnarchiveChatsSettingUpdate")
        );
        assert_eq!(events.len(), 1);
        let Event::UnarchiveChatsSettingUpdate(update) = &*events[0] else {
            panic!("expected UnarchiveChatsSettingUpdate, got {:?}", events[0]);
        };
        assert_eq!(update.unarchive_chats, unarchive);
        assert_eq!(update.action.unarchive_chats, Some(unarchive));
        assert_eq!(update.timestamp.timestamp_millis(), timestamp);
    }
}
