//! Every syncd action schema this crate declares, as one registry.
//!
//! [`schemas::ALL`] is generated from the WA Web bundle and
//! [`schemas_unlisted::ALL`] holds the protocol's actions that registry can't
//! declare. A host that types a mutation by its action needs both: an index
//! whose action only the unlisted module declares would otherwise read as an
//! action nobody knows. No action is in both: each unlisted schema's guard test
//! fails once a regeneration brings its action into the generated registry.

use crate::schemas::{self, Schema};
use crate::schemas_unlisted;

/// Every declared schema: the generated registry's, then the unlisted ones.
pub fn all() -> impl Iterator<Item = &'static Schema> {
    schemas::ALL.iter().chain(schemas_unlisted::ALL)
}

/// The schema of the action whose on-wire name ([`Schema::name`], a mutation
/// index's first part) is `name`, in either registry. The name is compared as
/// sent: a legacy alias the client also reads (`pin` for `pin_v1`,
/// `mark_chat_as_read` for `markChatAsRead`) names no schema.
pub fn by_wire_name(name: &str) -> Option<&'static Schema> {
    schemas::ALL
        .iter()
        .find(|schema| schema.name == name)
        .or_else(|| schemas_unlisted::by_wire_name(name))
}

#[cfg(test)]
mod mc_tests;
