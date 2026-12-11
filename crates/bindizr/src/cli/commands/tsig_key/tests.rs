use super::*;
use crate::cli::Command;

/// Verify that Debug masks a secret supplied on the command line.
#[test]
fn tsig_create_command_debug_masks_secret() {
    let subcommand = TsigKeyCommand::Create {
        name: "test".to_string(),
        role: "admin".to_string(),
        algorithm: None,
        secret: Some("fixture-tsig-key".to_string()),
        output: OutputFormat::Table,
    };
    let direct = format!("{subcommand:?}");
    let nested = format!("{:#?}", Command::TsigKey { subcommand });

    for debug in [direct, nested] {
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("fixture-tsig-key"));
    }
}
