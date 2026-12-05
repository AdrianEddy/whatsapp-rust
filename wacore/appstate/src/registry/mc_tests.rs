//! WF34: one lookup by wire name over the generated and the unlisted
//! registries.

use super::*;
use crate::schemas_unlisted::{DEVICE_CAPABILITIES, DEVICE_CAPABILITIES_V2, LABEL_MESSAGE};

#[test]
fn a_generated_action_is_found_by_its_wire_name() {
    // The wire name, never the registry key: `deviceAgent` is `Agent`'s.
    let agent = by_wire_name("deviceAgent").expect("a generated action");
    assert_eq!(agent.key, schemas::AGENT.key);
    assert!(by_wire_name("Agent").is_none(), "a key is no wire name");
}

#[test]
fn an_unlisted_action_is_found_by_its_wire_name() {
    for schema in [DEVICE_CAPABILITIES, DEVICE_CAPABILITIES_V2, LABEL_MESSAGE] {
        assert_eq!(
            by_wire_name(schema.name).map(|found| found.key),
            Some(schema.key)
        );
    }
}

#[test]
fn a_name_no_registry_declares_is_none() {
    // A legacy alias the client reads as its current action is no schema's
    // name, and neither is an action no source of ours declares.
    for name in ["pin", "mark_chat_as_read", "music_user_id", ""] {
        assert!(by_wire_name(name).is_none(), "{name}");
    }
}

#[test]
fn all_is_both_registries_each_action_once() {
    let names: Vec<&str> = all().map(|schema| schema.name).collect();
    assert_eq!(
        names.len(),
        schemas::ALL.len() + schemas_unlisted::ALL.len()
    );
    let mut distinct = names.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), names.len(), "no action in both registries");
    // And the lookup finds each of them as listed.
    for schema in all() {
        assert_eq!(
            by_wire_name(schema.name).map(|found| found.key),
            Some(schema.key)
        );
    }
}
