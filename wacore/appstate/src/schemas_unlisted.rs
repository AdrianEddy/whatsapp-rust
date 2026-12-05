//! Syncd action schemas the protocol carries but the generated registry does
//! not declare.
//!
//! [`schemas`](crate::schemas) is generated wholesale from the WA Web bundle, so
//! it can only declare actions that have a `*SyncdActionBase` module behind
//! them. An action name that survives in the protocol while the web client
//! stops offering the feature therefore disappears from that registry, and
//! hand-editing the generated file would lose it on the next regeneration. So
//! does an action whose module the generator can't read: it takes a handler
//! class that extends one of `WAWebSyncdAction`'s `*SyncdActionBase` classes
//! directly, so an action WA Web builds through a shared intermediate base (the
//! two device-capabilities actions) has no entry either. Such schemas live here
//! instead, each with the evidence that fixes its collection, version and index
//! shape.
//!
//! [`ALL`] lists them; [`registry`](crate::registry) looks an action up in both
//! registries.

use crate::schemas::{Collection, IndexPart, Schema, Scope};

/// Every schema of this module, keyed-sorted as
/// [`schemas::ALL`](crate::schemas::ALL) is.
pub const ALL: &[Schema] = &[DEVICE_CAPABILITIES, DEVICE_CAPABILITIES_V2, LABEL_MESSAGE];

/// The schema of this module whose on-wire action name ([`Schema::name`], a
/// mutation index's first part) is `name`. Log gating asks it too: a name of
/// this module is a declared verb.
pub fn by_wire_name(name: &str) -> Option<&'static Schema> {
    ALL.iter().find(|schema| schema.name == name)
}

/// The enum-typed fields of `DeviceCapabilities`, the value both
/// device-capabilities actions carry (waproto's `whatsapp.proto`, as WA Web's
/// `WAWebProtobufsDeviceCapabilities.pb` declares the message), by the dotted
/// paths the generated registry gives such fields.
const DEVICE_CAPABILITIES_ENUMS: &[(&str, &str)] = &[
    (
        "aiThread.supportLevel",
        "DeviceCapabilities.AiThread.SupportLevel",
    ),
    (
        "chatLockSupportLevel",
        "DeviceCapabilities.ChatLockSupportLevel",
    ),
    (
        "memberNameTagPrimarySupport",
        "DeviceCapabilities.MemberNameTagPrimarySupport",
    ),
    (
        "reverseHistorySync.enabledProducts",
        "DeviceCapabilities.ReverseHistorySync.Product",
    ),
];

/// `device_capabilities` — what the account's devices support, each device's
/// record keyed by its phone-number JID.
///
/// Not in [`schemas::ALL`](crate::schemas::ALL), though WA Web builds it: its
/// module `WAWebDeviceCapabilitiesSync` extends `WAWebDeviceCapabilitiesSyncBase`,
/// which holds the collection, the version and the mutation, and only that base
/// extends `WAWebSyncdAction.AccountSyncdActionBase`, so the generator, which
/// reads a handler class extending a `*SyncdActionBase` directly, has no entry
/// for it. The action table names it (`WAWebSyncdConst.Actions`:
/// `DeviceCapabilities: "device_capabilities"`), and so does the protobuf's
/// (`SyncActionValue.deviceCapabilities = 54`, `DEVICE_CAPABILITIES = 54`).
///
/// WA Web 2.3000.1057002372's bundle (client revision 1057002372; the web page
/// and WhatsApp for Windows 2.2647.101.0 serve the same modules):
/// - the base sets `collectionName = CollectionName.RegularLow` and
///   `getVersion() { return 7 }`, and builds its mutation with
///   `indexArgs: [this.getJidIndex()]`, `version: this.getVersion()` and the
///   value under `deviceCapabilities`;
/// - this action's `getJidIndex()` is
///   `getMeDevicePnOrThrow_DO_NOT_USE().toString({legacy: true})`, the device by
///   its phone number, `<number>:<device>@s.whatsapp.net`;
/// - the base's `applyMutations` reads that part's device (`indexParts[1]`,
///   between `:` and `@`) and takes `0`'s, the primary's, as the phone's
///   capabilities.
///
/// The protobuf action registry's map of an action to its collection agrees:
/// `DEVICE_CAPABILITIES` is `REGULAR_LOW`.
pub const DEVICE_CAPABILITIES: Schema = Schema {
    key: "DeviceCapabilities",
    name: "device_capabilities",
    module: "WAWebDeviceCapabilitiesSync",
    collection: Collection::RegularLow,
    version: 7,
    scope: Scope::Account,
    value_field: Some("deviceCapabilities"),
    value_proto_type: Some("DeviceCapabilities"),
    value_enum_fields: DEVICE_CAPABILITIES_ENUMS,
    chat_jid_index: None,
    index_parts: &[
        IndexPart::Literal {
            value: "device_capabilities",
        },
        IndexPart::Jid { name: "deviceJid" },
    ],
};

/// `device_capabilities_v2` — [`DEVICE_CAPABILITIES`] keyed by the device's LID.
///
/// Not in [`schemas::ALL`](crate::schemas::ALL) for the same reason: its module
/// `WAWebDeviceCapabilitiesV2Sync` extends the same base, which gives it the
/// collection (`RegularLow`, `DEVICE_CAPABILITIES_V2` in the collection map
/// too), the version (7) and the mutation's shape. It overrides the action
/// (`DeviceCapabilitiesV2: "device_capabilities_v2"`;
/// `SyncActionValue.deviceCapabilitiesV2 = 92`), the value field
/// (`getValueField() { return "deviceCapabilitiesV2" }`) and the index:
/// `getJidIndex()` is `getMeDeviceLidOrThrow().toString()`, the device by its
/// LID, `<lid>:<device>@lid`. WA Web writes it beside the first while the
/// `device_capabilities_v2_sync_enabled` AB prop is on, alone for a device with
/// no phone number, and applies it only while that prop is on.
pub const DEVICE_CAPABILITIES_V2: Schema = Schema {
    key: "DeviceCapabilitiesV2",
    name: "device_capabilities_v2",
    module: "WAWebDeviceCapabilitiesV2Sync",
    collection: Collection::RegularLow,
    version: 7,
    scope: Scope::Account,
    value_field: Some("deviceCapabilitiesV2"),
    value_proto_type: Some("DeviceCapabilities"),
    value_enum_fields: DEVICE_CAPABILITIES_ENUMS,
    chat_jid_index: None,
    index_parts: &[
        IndexPart::Literal {
            value: "device_capabilities_v2",
        },
        IndexPart::Jid { name: "deviceJid" },
    ],
};

/// `label_message` — associate a label with a single message.
///
/// Not in [`schemas::ALL`](crate::schemas::ALL): WA Web's live action table
/// (`WAWebSyncdConst.Actions`) lists only `label_edit`, `label_jid` and
/// `label_sublist`, so no module builds this mutation and the extractor has
/// nothing to emit. The name is still a first-class protocol action — WA Web's
/// protobuf action registry (`WAWebProtobufSyncAction.pb`) declares
/// `LABEL_MESSAGE_ACTION: "label_message"` alongside the chat association — and
/// the WhatsApp Business mobile clients emit it, which is why whatsmeow
/// (`appstate.BuildLabelMessage`) and Baileys (`addMessageLabel`) both send this
/// exact index.
///
/// Version 3 is `WAWebSyncdConst.LABEL_ASSOCIATION_SYNC_VERSION`, which covers
/// label associations as a family; both second opinions stamp the same value.
///
/// The trailing `fromMe`/`participant` slots are the message-key tail that every
/// message-scoped action carries (compare
/// [`STAR`](crate::schemas::STAR) and
/// [`DELETE_MESSAGE_FOR_ME`](crate::schemas::DELETE_MESSAGE_FOR_ME), both built
/// from WA Web's `constructMsgKeySegmentsFromMsgKey`). No source shows them
/// carrying anything but their defaults here, so callers should leave them at
/// `"0"`/`"0"`.
pub const LABEL_MESSAGE: Schema = Schema {
    key: "LabelMessage",
    name: "label_message",
    module: "WAWebProtobufSyncAction.pb",
    collection: Collection::Regular,
    version: 3,
    scope: Scope::Message,
    value_field: Some("labelAssociationAction"),
    value_proto_type: Some("SyncActionValue.LabelAssociationAction"),
    value_enum_fields: &[],
    chat_jid_index: Some(2),
    index_parts: &[
        IndexPart::Literal {
            value: "label_message",
        },
        IndexPart::StringPart { name: "labelId" },
        IndexPart::Jid { name: "chatJid" },
        IndexPart::StringPart { name: "id" },
        IndexPart::BoolString { name: "fromMe" },
        IndexPart::JidOrZero {
            name: "participant",
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemas;

    #[test]
    fn label_message_is_absent_from_the_generated_registry() {
        // The reason this module exists. If a WA Web release brings the action
        // back, the regenerated registry will declare it and this schema should
        // be deleted rather than left to drift.
        assert!(
            schemas::ALL.iter().all(|s| s.name != LABEL_MESSAGE.name),
            "label_message is in the generated registry now; drop schemas_unlisted::LABEL_MESSAGE"
        );
    }

    #[test]
    fn label_message_matches_the_chat_association_family() {
        // Same collection, version and value field as `label_jid`; only the
        // index differs, by the message-key tail.
        assert_eq!(LABEL_MESSAGE.collection, schemas::LABEL_JID.collection);
        assert_eq!(LABEL_MESSAGE.version, schemas::LABEL_JID.version);
        assert_eq!(LABEL_MESSAGE.value_field, schemas::LABEL_JID.value_field);
        assert_eq!(
            LABEL_MESSAGE.value_proto_type,
            schemas::LABEL_JID.value_proto_type
        );
        assert_eq!(LABEL_MESSAGE.chat_jid_index, Some(2));
        assert_eq!(LABEL_MESSAGE.index_parts.len(), 6);
    }
}

#[cfg(test)]
mod mc_tests;
