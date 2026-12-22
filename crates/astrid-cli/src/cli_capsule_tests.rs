use clap::{Parser, Subcommand};

use super::{CapsuleCommands, Cli, Commands};

/// Every built-in `astrid capsule` subcommand name must appear in
/// [`astrid_core::kernel_api::RESERVED_CAPSULE_VERBS`]. The reserved
/// list is what manifest parsing uses to reject a `kind = "cli"`
/// command that would shadow a built-in verb; if the two drift, a
/// capsule could declare a verb that clap silently shadows (or, worse,
/// the reserved list could block a name that is not actually a
/// built-in). This test pins them together.
///
/// The catch-all `External` external-subcommand variant has no fixed
/// clap name (it matches arbitrary verbs), so it is excluded.
#[test]
fn reserved_verbs_match_clap_subcommands() {
    let cmd = CapsuleCommands::augment_subcommands(clap::Command::new("capsule"));
    let clap_names: Vec<String> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();

    for name in &clap_names {
        assert!(
            astrid_core::kernel_api::RESERVED_CAPSULE_VERBS.contains(&name.as_str()),
            "built-in `astrid capsule {name}` is missing from RESERVED_CAPSULE_VERBS \
             (add it so a capsule cannot shadow it)"
        );
    }

    // `help` is injected by clap, not a declared variant, but is a real
    // reserved word — assert it is covered too.
    assert!(astrid_core::kernel_api::RESERVED_CAPSULE_VERBS.contains(&"help"));
}

#[test]
fn capsule_update_parses_one_shot_untrusted_approval() {
    let cli = Cli::try_parse_from([
        "astrid",
        "capsule",
        "update",
        "example",
        "--approve-untrusted",
    ])
    .expect("update should accept an explicit one-shot authority grant");

    assert!(matches!(
        cli.command,
        Some(Commands::Capsule {
            command: CapsuleCommands::Update {
                target: Some(ref target),
                workspace: false,
                approve_untrusted: true,
                check: false,
                json: false,
            },
        }) if target == "example"
    ));
}

#[test]
fn capsule_run_argument_stdin_is_opt_in_and_recorded_in_help() {
    let opted_in = Cli::try_parse_from([
        "astrid",
        "capsule",
        "run",
        "--argument-stdin",
        "codewall-protocol",
        "inventory-report",
    ])
    .expect("flag before the provider");
    assert!(matches!(
        opted_in.command,
        Some(Commands::Capsule {
            command: CapsuleCommands::Run {
                ref provider,
                ref verb,
                argument_stdin: true,
                ref args,
            },
        }) if provider == "codewall-protocol"
            && verb == "inventory-report"
            && args.is_empty()
    ));

    let argv = Cli::try_parse_from([
        "astrid",
        "capsule",
        "run",
        "codewall-protocol",
        "inventory-report",
        r#"{"a":1}"#,
    ])
    .expect("argv path");
    assert!(matches!(
        argv.command,
        Some(Commands::Capsule {
            command: CapsuleCommands::Run {
                argument_stdin: false,
                ref args,
                ..
            },
        }) if args == &[r#"{"a":1}"#.to_string()]
    ));

    // A hyphenated trailing argument that is not this flag still forwards.
    let trailing = Cli::try_parse_from([
        "astrid",
        "capsule",
        "run",
        "codewall-protocol",
        "inventory-report",
        "--not-a-flag",
    ])
    .expect("hyphenated argv");
    assert!(matches!(
        trailing.command,
        Some(Commands::Capsule {
            command: CapsuleCommands::Run {
                argument_stdin: false,
                ref args,
                ..
            },
        }) if args == &["--not-a-flag".to_string()]
    ));

    // The opt-in is recognized after the verb as well as before the provider.
    // Any other trailing token, including one that merely looks like a flag,
    // stays on argv. This token is the flag itself, so it must not be forwarded.
    let flagged = Cli::try_parse_from([
        "astrid",
        "capsule",
        "run",
        "codewall-protocol",
        "inventory-report",
        "--argument-stdin",
    ])
    .expect("flag after the verb");
    assert!(matches!(
        flagged.command,
        Some(Commands::Capsule {
            command: CapsuleCommands::Run {
                argument_stdin: true,
                ref args,
                ..
            },
        }) if args.is_empty()
    ));

    let mut command = CapsuleCommands::augment_subcommands(clap::Command::new("capsule"));
    let run = command.find_subcommand_mut("run").expect("run subcommand");
    let help = run.render_help().to_string();
    assert!(
        help.contains("--argument-stdin"),
        "help should name the opt-in: {help}"
    );
    assert!(
        help.contains("stdin"),
        "help should say where the argument comes from: {help}"
    );
}
