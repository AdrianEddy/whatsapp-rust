//! WF34: the mutation summary's declared verbs take every unlisted schema's
//! name, not `label_message`'s alone.

use super::*;

#[test]
fn every_unlisted_action_is_a_declared_verb() {
    for schema in crate::schemas_unlisted::ALL {
        assert_eq!(
            CommandSummary::of(schema.name),
            CommandSummary::Known(schema.name),
            "{}",
            schema.name
        );
    }
    // The generated registry's and the legacy aliases stay declared, and a verb
    // no source declares stays unknown.
    assert_eq!(
        CommandSummary::of("archive"),
        CommandSummary::Known("archive")
    );
    assert_eq!(CommandSummary::of("pin"), CommandSummary::Known("pin"));
    assert_eq!(CommandSummary::of("music_user_id"), CommandSummary::Unknown);
}
