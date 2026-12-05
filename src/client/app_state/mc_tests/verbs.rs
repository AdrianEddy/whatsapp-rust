//! WF34: a verb no dispatcher claimed renders in a log line by its name when an
//! unlisted schema declares it, as one the generated registry declares does;
//! only a verb no source declares is fingerprinted.

use super::*;

#[test]
fn an_unlisted_actions_verb_renders_by_its_name() {
    use AppStateDispatchOutcome::Unclaimed;

    for schema in wacore::appstate::schemas_unlisted::ALL {
        assert_eq!(render_command(schema.name, Unclaimed), schema.name);
    }
    assert_eq!(render_command("settings_sync", Unclaimed), "settings_sync");
    assert!(render_command("music_user_id", Unclaimed).starts_with("unknown=id#"));
}
