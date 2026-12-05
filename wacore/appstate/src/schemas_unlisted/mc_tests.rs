//! WF34: the device-capabilities actions' schemas, which the generated registry
//! can't declare, and the module's list of what it declares.

use super::*;
use crate::encode::build_action_index;
use crate::schemas;

#[test]
fn the_device_capabilities_actions_are_absent_from_the_generated_registry() {
    // As `label_message`'s guard: once a regeneration declares one of them, its
    // schema here goes, rather than drifting from the generated one.
    for schema in [DEVICE_CAPABILITIES, DEVICE_CAPABILITIES_V2] {
        assert!(
            schemas::ALL.iter().all(|s| s.name != schema.name),
            "{} is in the generated registry now; drop its schema from schemas_unlisted",
            schema.name
        );
    }
}

#[test]
fn both_device_capabilities_actions_share_one_shape() {
    // One base class builds both: the collection, the version, the scope, the
    // value's type and an index of the action and the device's JID. They differ
    // in the action, the module, the value field and which JID of the device.
    for schema in [DEVICE_CAPABILITIES, DEVICE_CAPABILITIES_V2] {
        assert_eq!(schema.collection, Collection::RegularLow);
        assert_eq!(schema.version, 7);
        assert_eq!(schema.scope, Scope::Account);
        assert_eq!(schema.value_proto_type, Some("DeviceCapabilities"));
        assert_eq!(schema.chat_jid_index, None);
        assert_eq!(
            schema.index_parts,
            [
                IndexPart::Literal { value: schema.name },
                IndexPart::Jid { name: "deviceJid" },
            ]
        );
    }
    assert_eq!(DEVICE_CAPABILITIES.value_field, Some("deviceCapabilities"));
    assert_eq!(
        DEVICE_CAPABILITIES_V2.value_field,
        Some("deviceCapabilitiesV2")
    );
}

#[test]
fn a_device_capabilities_index_is_the_action_and_the_devices_jid() {
    // As WA Web's base builds it: `indexArgs: [this.getJidIndex()]`, the device
    // by its number in the first action and by its LID in the second.
    let index = build_action_index(&DEVICE_CAPABILITIES, &["15550000001:4@s.whatsapp.net"])
        .expect("one JID after the action");
    assert_eq!(
        index,
        br#"["device_capabilities","15550000001:4@s.whatsapp.net"]"#
    );
    let index = build_action_index(&DEVICE_CAPABILITIES_V2, &["100000000000001:4@lid"])
        .expect("one JID after the action");
    assert_eq!(
        index,
        br#"["device_capabilities_v2","100000000000001:4@lid"]"#
    );
    assert!(build_action_index(&DEVICE_CAPABILITIES, &[]).is_err());
}

#[test]
fn all_lists_every_schema_of_the_module_once_by_key() {
    assert_eq!(
        ALL.iter().map(|schema| schema.name).collect::<Vec<_>>(),
        [
            "device_capabilities",
            "device_capabilities_v2",
            "label_message"
        ]
    );
    assert!(
        ALL.windows(2).all(|pair| pair[0].key < pair[1].key),
        "keyed-sorted, as the generated registry"
    );
}

#[test]
fn by_wire_name_finds_the_modules_schemas_alone() {
    for schema in ALL {
        assert_eq!(
            by_wire_name(schema.name).map(|found| found.key),
            Some(schema.key)
        );
    }
    // A generated action, a key rather than a name, a legacy alias: none is this
    // module's.
    for other in ["archive", "DeviceCapabilities", "pin", ""] {
        assert!(by_wire_name(other).is_none(), "{other}");
    }
}
