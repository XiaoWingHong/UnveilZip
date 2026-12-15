use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Which GUI tab a launch or a forwarded batch should show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuiTab {
    #[default]
    Unveil,
    Pack,
}

/// What Explorer or the CLI asked the shell to do.
/// One process is started per selected file. The batch lock coalesces those
/// processes. It is not the GUI instance lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellAction {
    ExtractHere,
    ExtractToFolder,
    ExtractFiles,
    PackDialog,
    PackDefault,
    PackRecipe(String),
}

impl ShellAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "extract-here" => Some(Self::ExtractHere),
            "extract-to-folder" => Some(Self::ExtractToFolder),
            "extract-files" => Some(Self::ExtractFiles),
            "pack-dialog" => Some(Self::PackDialog),
            "pack-default" => Some(Self::PackDefault),
            _ => None,
        }
    }

    pub fn is_pack(&self) -> bool {
        matches!(
            self,
            Self::PackDialog | Self::PackDefault | Self::PackRecipe(_)
        )
    }

    pub fn gui_tab(&self) -> GuiTab {
        if self.is_pack() {
            GuiTab::Pack
        } else {
            GuiTab::Unveil
        }
    }

    /// Batch lock file name. Pack locks never use `instance.json`.
    pub fn batch_lock_name(&self) -> String {
        match self {
            Self::ExtractHere => "shell-batch-extract-here.json".to_string(),
            Self::ExtractToFolder => "shell-batch-extract-to-folder.json".to_string(),
            Self::ExtractFiles => "shell-batch-extract-files.json".to_string(),
            Self::PackDialog => "shell-batch-pack-dialog.json".to_string(),
            Self::PackDefault => "shell-batch-pack-default.json".to_string(),
            Self::PackRecipe(id) => format!("shell-batch-pack-recipe-{id}.json"),
        }
    }
}

/// `^[a-z0-9-]{1,40}$`. Checked at the CLI boundary before a recipe id is stored.
pub fn recipe_slug_ok(id: &str) -> bool {
    let n = id.len();
    (1..=40).contains(&n)
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellIntegration {
    Register,
    Unregister,
    Sync,
}

/// Parsed process entry. Unknown flags are errors, never file paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchCommand {
    Version,
    Help,
    HeadlessInspect {
        paths: Vec<PathBuf>,
        passwords: Vec<String>,
        save_password: bool,
    },
    HeadlessExtract {
        paths: Vec<PathBuf>,
        passwords: Vec<String>,
        save_password: bool,
        output: Option<PathBuf>,
        delete_source: bool,
    },
    HeadlessPack {
        paths: Vec<PathBuf>,
        recipe_id: Option<String>,
        output: Option<PathBuf>,
        password: Option<String>,
        save_password: bool,
        re_mask: bool,
        verify: bool,
        emit_share_card: bool,
    },
    OpenGui {
        paths: Vec<PathBuf>,
        initial_tab: GuiTab,
    },
    ShellAction {
        action: ShellAction,
        paths: Vec<PathBuf>,
    },
    ShellIntegration(ShellIntegration),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliParseError {
    UnknownFlag(String),
    MissingValue(String),
    UnknownAction(String),
    InvalidRecipeId(String),
    ConflictingMode,
    ShellFlagsNotAllowed(String),
    DeleteSourceRequiresExtract,
}

impl std::fmt::Display for CliParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownFlag(flag) => write!(f, "unknown flag {flag}"),
            Self::MissingValue(flag) => write!(f, "{flag} needs a value"),
            Self::UnknownAction(raw) => write!(
                f,
                "unknown --action {raw} (expected extract-here, extract-to-folder, extract-files, pack-dialog, pack-default, or pack-recipe)"
            ),
            Self::InvalidRecipeId(raw) => write!(
                f,
                "invalid recipe id {raw} (expected a-z, 0-9, and hyphen, 1 to 40 characters)"
            ),
            Self::ConflictingMode => write!(
                f,
                "--inspect-only, --extract, --pack, --action, --open-pack, and context-menu flags cannot be combined"
            ),
            Self::ShellFlagsNotAllowed(flag) => {
                write!(f, "{flag} cannot be used with this command")
            }
            Self::DeleteSourceRequiresExtract => {
                write!(f, "--delete-source can only be used with --extract")
            }
        }
    }
}

/// Arguments for opening the GUI on the Unveil tab.
pub fn gui_launch_args(paths: &[PathBuf]) -> Vec<String> {
    gui_launch_args_for(paths, GuiTab::Unveil)
}

/// Arguments for opening the GUI. `--open-pack` selects the pack tab.
/// `--` keeps a path that starts with a dash from being parsed as a flag.
pub fn gui_launch_args_for(paths: &[PathBuf], tab: GuiTab) -> Vec<String> {
    let mut args = Vec::with_capacity(paths.len() + 2);
    if tab == GuiTab::Pack {
        args.push("--open-pack".to_string());
    }
    args.push("--".to_string());
    args.extend(paths.iter().map(|p| p.to_string_lossy().into_owned()));
    args
}

pub fn help_text(version: &str) -> String {
    format!(
        "UnveilZip {version} — Native disguised archive unpacker\n\
         Usage: UnveilZip.exe [options] [files...]\n\
           --inspect-only       Inspect paths and print JSON queue state\n\
           --extract            Extract ready archives headlessly\n\
           --pack               Pack paths headlessly (no window)\n\
           --delete-source      Permanently delete source file(s) after --extract succeeds\n\
           -o, --output <dir>   Override output folder\n\
           -p, --password <pw>  Password for --extract or --pack\n\
           --save-password      Persist the password to Vault\n\
           --re-mask            Re-mask the first source instead of packing from scratch\n\
           --verify             Verify the archive before keeping it\n\
           --share-card         Print the share card onto the clipboard\n\
           --recipe <id>        Recipe id for --pack or --action pack-recipe\n\
           --open-pack          Open the GUI on the Pack tab\n\
           --action <name>      extract-here | extract-to-folder | extract-files | pack-dialog | pack-default | pack-recipe\n\
           --register-context-menu    Add the Explorer submenu\n\
           --unregister-context-menu  Remove the Explorer submenu\n\
           --sync-context-menu        Refresh the submenu when it is already installed\n\
           --version, -V        Print version and exit\n\
           --help, -h           Show this help\n\
           --                   Treat later arguments as file paths"
    )
}

enum ParsedAction {
    Ready(ShellAction),
    PackRecipe,
}

pub fn parse_launch(args: &[String]) -> Result<LaunchCommand, CliParseError> {
    let mut inspect = false;
    let mut extract = false;
    let mut pack = false;
    let mut open_pack = false;
    let mut action: Option<ParsedAction> = None;
    let mut integration: Option<ShellIntegration> = None;
    let mut integration_hits = 0usize;
    let mut output: Option<PathBuf> = None;
    let mut passwords = Vec::new();
    let mut recipe_id: Option<String> = None;
    let mut save_password = false;
    let mut delete_source = false;
    let mut re_mask = false;
    let mut verify = false;
    let mut share_card = false;
    let mut paths = Vec::new();
    let mut end_opts = false;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if !end_opts {
            match arg.as_str() {
                "--" => {
                    end_opts = true;
                    i += 1;
                    continue;
                }
                "--version" | "-V" => return Ok(LaunchCommand::Version),
                "--help" | "-h" => return Ok(LaunchCommand::Help),
                "--inspect-only" => {
                    inspect = true;
                    i += 1;
                    continue;
                }
                "--extract" => {
                    extract = true;
                    i += 1;
                    continue;
                }
                "--pack" => {
                    pack = true;
                    i += 1;
                    continue;
                }
                "--open-pack" => {
                    open_pack = true;
                    i += 1;
                    continue;
                }
                "--delete-source" => {
                    delete_source = true;
                    i += 1;
                    continue;
                }
                "--save-password" => {
                    save_password = true;
                    i += 1;
                    continue;
                }
                "--re-mask" => {
                    re_mask = true;
                    i += 1;
                    continue;
                }
                "--verify" => {
                    verify = true;
                    i += 1;
                    continue;
                }
                "--share-card" => {
                    share_card = true;
                    i += 1;
                    continue;
                }
                "--register-context-menu" => {
                    integration = Some(ShellIntegration::Register);
                    integration_hits += 1;
                    i += 1;
                    continue;
                }
                "--unregister-context-menu" => {
                    integration = Some(ShellIntegration::Unregister);
                    integration_hits += 1;
                    i += 1;
                    continue;
                }
                "--sync-context-menu" => {
                    integration = Some(ShellIntegration::Sync);
                    integration_hits += 1;
                    i += 1;
                    continue;
                }
                "--action" => {
                    let value = args
                        .get(i + 1)
                        .ok_or_else(|| CliParseError::MissingValue("--action".to_string()))?;
                    action = Some(if value == "pack-recipe" {
                        ParsedAction::PackRecipe
                    } else {
                        ParsedAction::Ready(
                            ShellAction::parse(value)
                                .ok_or_else(|| CliParseError::UnknownAction(value.clone()))?,
                        )
                    });
                    i += 2;
                    continue;
                }
                "--recipe" => {
                    let value = args
                        .get(i + 1)
                        .ok_or_else(|| CliParseError::MissingValue("--recipe".to_string()))?;
                    if !recipe_slug_ok(value) {
                        return Err(CliParseError::InvalidRecipeId(value.clone()));
                    }
                    recipe_id = Some(value.clone());
                    i += 2;
                    continue;
                }
                "-o" | "--output" => {
                    let value = args
                        .get(i + 1)
                        .ok_or_else(|| CliParseError::MissingValue(arg.clone()))?;
                    output = Some(PathBuf::from(value));
                    i += 2;
                    continue;
                }
                "-p" | "--password" => {
                    let value = args
                        .get(i + 1)
                        .ok_or_else(|| CliParseError::MissingValue(arg.clone()))?;
                    passwords.push(value.clone());
                    i += 2;
                    continue;
                }
                raw if raw.starts_with('-') => {
                    return Err(CliParseError::UnknownFlag(raw.to_string()));
                }
                _ => {}
            }
        }
        paths.push(PathBuf::from(arg));
        i += 1;
    }

    let modes = usize::from(inspect)
        + usize::from(extract)
        + usize::from(pack)
        + usize::from(open_pack)
        + usize::from(action.is_some())
        + usize::from(integration.is_some());
    if modes > 1 || integration_hits > 1 {
        return Err(CliParseError::ConflictingMode);
    }
    if let Some(kind) = integration {
        if !paths.is_empty()
            || output.is_some()
            || !passwords.is_empty()
            || recipe_id.is_some()
            || save_password
            || delete_source
            || re_mask
            || verify
            || share_card
        {
            return Err(CliParseError::ConflictingMode);
        }
        return Ok(LaunchCommand::ShellIntegration(kind));
    }
    if inspect {
        if delete_source {
            return Err(CliParseError::DeleteSourceRequiresExtract);
        }
        reject_pack_only(false, recipe_id.is_some(), re_mask, verify, share_card)?;
        return Ok(LaunchCommand::HeadlessInspect {
            paths,
            passwords,
            save_password,
        });
    }
    if extract {
        reject_pack_only(false, recipe_id.is_some(), re_mask, verify, share_card)?;
        return Ok(LaunchCommand::HeadlessExtract {
            paths,
            passwords,
            save_password,
            output,
            delete_source,
        });
    }
    if pack {
        if delete_source {
            return Err(CliParseError::DeleteSourceRequiresExtract);
        }
        return Ok(LaunchCommand::HeadlessPack {
            paths,
            recipe_id,
            output,
            password: passwords.pop(),
            save_password,
            re_mask,
            verify,
            emit_share_card: share_card,
        });
    }
    if let Some(parsed) = action {
        if output.is_some() {
            return Err(CliParseError::ShellFlagsNotAllowed("--output".to_string()));
        }
        if !passwords.is_empty() {
            return Err(CliParseError::ShellFlagsNotAllowed(
                "--password".to_string(),
            ));
        }
        if save_password {
            return Err(CliParseError::ShellFlagsNotAllowed(
                "--save-password".to_string(),
            ));
        }
        if delete_source {
            return Err(CliParseError::ShellFlagsNotAllowed(
                "--delete-source".to_string(),
            ));
        }
        if re_mask {
            return Err(CliParseError::ShellFlagsNotAllowed("--re-mask".to_string()));
        }
        if verify {
            return Err(CliParseError::ShellFlagsNotAllowed("--verify".to_string()));
        }
        if share_card {
            return Err(CliParseError::ShellFlagsNotAllowed(
                "--share-card".to_string(),
            ));
        }
        let action = match parsed {
            ParsedAction::PackRecipe => {
                let id =
                    recipe_id.ok_or_else(|| CliParseError::MissingValue("--recipe".to_string()))?;
                ShellAction::PackRecipe(id)
            }
            ParsedAction::Ready(action) => {
                if recipe_id.is_some() {
                    return Err(CliParseError::ShellFlagsNotAllowed("--recipe".to_string()));
                }
                action
            }
        };
        return Ok(LaunchCommand::ShellAction { action, paths });
    }
    if delete_source {
        return Err(CliParseError::DeleteSourceRequiresExtract);
    }
    reject_pack_only(false, recipe_id.is_some(), re_mask, verify, share_card)?;
    Ok(LaunchCommand::OpenGui {
        paths,
        initial_tab: if open_pack {
            GuiTab::Pack
        } else {
            GuiTab::Unveil
        },
    })
}

fn reject_pack_only(
    output: bool,
    recipe: bool,
    re_mask: bool,
    verify: bool,
    share_card: bool,
) -> Result<(), CliParseError> {
    if output {
        return Err(CliParseError::ShellFlagsNotAllowed("--output".to_string()));
    }
    if recipe {
        return Err(CliParseError::ShellFlagsNotAllowed("--recipe".to_string()));
    }
    if re_mask {
        return Err(CliParseError::ShellFlagsNotAllowed("--re-mask".to_string()));
    }
    if verify {
        return Err(CliParseError::ShellFlagsNotAllowed("--verify".to_string()));
    }
    if share_card {
        return Err(CliParseError::ShellFlagsNotAllowed(
            "--share-card".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn every_launch_command_parses() {
        assert_eq!(
            parse_launch(&args(&["--version"])).unwrap(),
            LaunchCommand::Version
        );
        assert_eq!(
            parse_launch(&args(&["-V"])).unwrap(),
            LaunchCommand::Version
        );
        assert_eq!(
            parse_launch(&args(&["--help"])).unwrap(),
            LaunchCommand::Help
        );
        assert_eq!(parse_launch(&args(&["-h"])).unwrap(), LaunchCommand::Help);

        match parse_launch(&args(&["--inspect-only", "a.zip", "-p", "secret"])).unwrap() {
            LaunchCommand::HeadlessInspect {
                paths,
                passwords,
                save_password,
            } => {
                assert_eq!(paths, vec![PathBuf::from("a.zip")]);
                assert_eq!(passwords, vec!["secret".to_string()]);
                assert!(!save_password);
            }
            other => panic!("inspect parsed as {other:?}"),
        }

        match parse_launch(&args(&[
            "--extract",
            "-o",
            "out",
            "-p",
            "one",
            "--password",
            "two",
            "--save-password",
            "b.zip",
        ]))
        .unwrap()
        {
            LaunchCommand::HeadlessExtract {
                paths,
                passwords,
                save_password,
                output,
                delete_source,
            } => {
                assert_eq!(paths, vec![PathBuf::from("b.zip")]);
                assert_eq!(passwords, vec!["one".to_string(), "two".to_string()]);
                assert!(save_password);
                assert_eq!(output, Some(PathBuf::from("out")));
                assert!(!delete_source);
            }
            other => panic!("extract parsed as {other:?}"),
        }

        assert_eq!(
            parse_launch(&args(&[])).unwrap(),
            LaunchCommand::OpenGui {
                paths: vec![],
                initial_tab: GuiTab::Unveil
            }
        );
        assert_eq!(
            parse_launch(&args(&["plain.zip"])).unwrap(),
            LaunchCommand::OpenGui {
                paths: vec![PathBuf::from("plain.zip")],
                initial_tab: GuiTab::Unveil
            }
        );
        assert_eq!(
            parse_launch(&args(&["--open-pack", "notes"])).unwrap(),
            LaunchCommand::OpenGui {
                paths: vec![PathBuf::from("notes")],
                initial_tab: GuiTab::Pack
            }
        );

        for (flag, action) in [
            ("extract-here", ShellAction::ExtractHere),
            ("extract-to-folder", ShellAction::ExtractToFolder),
            ("extract-files", ShellAction::ExtractFiles),
            ("pack-dialog", ShellAction::PackDialog),
            ("pack-default", ShellAction::PackDefault),
        ] {
            match parse_launch(&args(&["--action", flag, "c.zip", "d.zip"])).unwrap() {
                LaunchCommand::ShellAction { action: got, paths } => {
                    assert_eq!(got, action);
                    assert_eq!(paths, vec![PathBuf::from("c.zip"), PathBuf::from("d.zip")]);
                }
                other => panic!("{flag} parsed as {other:?}"),
            }
        }

        match parse_launch(&args(&[
            "--action",
            "pack-recipe",
            "--recipe",
            "standard-zip",
            "c.zip",
        ]))
        .unwrap()
        {
            LaunchCommand::ShellAction {
                action: ShellAction::PackRecipe(id),
                paths,
            } => {
                assert_eq!(id, "standard-zip");
                assert_eq!(paths, vec![PathBuf::from("c.zip")]);
            }
            other => panic!("pack-recipe parsed as {other:?}"),
        }

        match parse_launch(&args(&[
            "--pack",
            "--recipe",
            "standard-zip",
            "-o",
            "out",
            "-p",
            "secret",
            "--save-password",
            "--re-mask",
            "--verify",
            "--share-card",
            "notes",
        ]))
        .unwrap()
        {
            LaunchCommand::HeadlessPack {
                paths,
                recipe_id,
                output,
                password,
                save_password,
                re_mask,
                verify,
                emit_share_card,
            } => {
                assert_eq!(paths, vec![PathBuf::from("notes")]);
                assert_eq!(recipe_id.as_deref(), Some("standard-zip"));
                assert_eq!(output, Some(PathBuf::from("out")));
                assert_eq!(password.as_deref(), Some("secret"));
                assert!(save_password && re_mask && verify && emit_share_card);
            }
            other => panic!("pack parsed as {other:?}"),
        }

        assert_eq!(
            parse_launch(&args(&["--register-context-menu"])).unwrap(),
            LaunchCommand::ShellIntegration(ShellIntegration::Register)
        );
        assert_eq!(
            parse_launch(&args(&["--unregister-context-menu"])).unwrap(),
            LaunchCommand::ShellIntegration(ShellIntegration::Unregister)
        );
        assert_eq!(
            parse_launch(&args(&["--sync-context-menu"])).unwrap(),
            LaunchCommand::ShellIntegration(ShellIntegration::Sync)
        );
    }

    #[test]
    fn unknown_flags_are_not_paths() {
        assert!(matches!(
            parse_launch(&args(&["--not-a-real-flag"])),
            Err(CliParseError::UnknownFlag(_))
        ));
        assert!(matches!(
            parse_launch(&args(&["--extract", "--bogus", "a.zip"])),
            Err(CliParseError::UnknownFlag(_))
        ));
        assert!(matches!(
            parse_launch(&args(&["-o"])),
            Err(CliParseError::MissingValue(_))
        ));
        assert!(matches!(
            parse_launch(&args(&["--action", "compress"])),
            Err(CliParseError::UnknownAction(_))
        ));
        match parse_launch(&args(&["--", "--extract"])).unwrap() {
            LaunchCommand::OpenGui { paths, initial_tab } => {
                assert_eq!(paths, vec![PathBuf::from("--extract")]);
                assert_eq!(initial_tab, GuiTab::Unveil);
            }
            other => panic!("end of flags parsed as {other:?}"),
        }
    }

    #[test]
    fn shell_action_rejects_output_password_and_save() {
        for extra in [
            vec!["-o", "out"],
            vec!["--output", "out"],
            vec!["-p", "secret"],
            vec!["--password", "secret"],
            vec!["--save-password"],
        ] {
            let mut argv = vec!["--action", "extract-here"];
            argv.extend(extra);
            argv.push("a.zip");
            assert!(
                matches!(
                    parse_launch(&args(&argv)),
                    Err(CliParseError::ShellFlagsNotAllowed(_))
                ),
                "{argv:?}"
            );
        }
        match parse_launch(&args(&["--action", "extract-here", "--", "-notes.zip"])).unwrap() {
            LaunchCommand::ShellAction { paths, .. } => {
                assert_eq!(paths, vec![PathBuf::from("-notes.zip")]);
            }
            other => panic!("dash path parsed as {other:?}"),
        }
    }

    #[test]
    fn gui_args_keep_a_dash_path_from_becoming_a_flag() {
        let paths = vec![PathBuf::from("-notes.zip"), PathBuf::from("plain.zip")];
        let argv = gui_launch_args(&paths);
        match parse_launch(&argv).unwrap() {
            LaunchCommand::OpenGui {
                paths: got,
                initial_tab,
            } => {
                assert_eq!(got, paths);
                assert_eq!(initial_tab, GuiTab::Unveil);
            }
            other => panic!("gui args parsed as {other:?}"),
        }
        match parse_launch(&gui_launch_args_for(&paths, GuiTab::Pack)).unwrap() {
            LaunchCommand::OpenGui {
                paths: got,
                initial_tab,
            } => {
                assert_eq!(got, paths);
                assert_eq!(initial_tab, GuiTab::Pack);
            }
            other => panic!("pack gui args parsed as {other:?}"),
        }
    }

    #[test]
    fn delete_source_parses_with_extract_and_defaults_off() {
        let help = help_text("0");
        assert!(help.contains("--delete-source"));
        assert!(help.contains("Permanently delete source file(s) after --extract succeeds"));
        match parse_launch(&args(&["--extract", "a.zip"])).unwrap() {
            LaunchCommand::HeadlessExtract {
                delete_source,
                paths,
                ..
            } => {
                assert!(!delete_source);
                assert_eq!(paths, vec![PathBuf::from("a.zip")]);
            }
            other => panic!("extract parsed as {other:?}"),
        }
        match parse_launch(&args(&[
            "--delete-source",
            "--extract",
            "-o",
            "out",
            "a.zip",
        ]))
        .unwrap()
        {
            LaunchCommand::HeadlessExtract {
                delete_source,
                paths,
                output,
                save_password,
                passwords,
            } => {
                assert!(delete_source);
                assert_eq!(paths, vec![PathBuf::from("a.zip")]);
                assert_eq!(output, Some(PathBuf::from("out")));
                assert!(!save_password);
                assert!(passwords.is_empty());
            }
            other => panic!("extract parsed as {other:?}"),
        }
        assert!(matches!(
            parse_launch(&args(&["--extract", "-d"])),
            Err(CliParseError::UnknownFlag(_))
        ));
    }

    #[test]
    fn delete_source_rejected_outside_extract() {
        assert_eq!(
            CliParseError::DeleteSourceRequiresExtract.to_string(),
            "--delete-source can only be used with --extract"
        );
        assert!(matches!(
            parse_launch(&args(&["--inspect-only", "--delete-source", "a.zip"])),
            Err(CliParseError::DeleteSourceRequiresExtract)
        ));
        assert!(matches!(
            parse_launch(&args(&[
                "--action",
                "extract-here",
                "--delete-source",
                "a.zip"
            ])),
            Err(CliParseError::ShellFlagsNotAllowed(_))
        ));
        assert!(matches!(
            parse_launch(&args(&["--delete-source", "plain.zip"])),
            Err(CliParseError::DeleteSourceRequiresExtract)
        ));
        assert!(matches!(
            parse_launch(&args(&["--delete-source"])),
            Err(CliParseError::DeleteSourceRequiresExtract)
        ));
        assert!(matches!(
            parse_launch(&args(&["--pack", "--delete-source", "a.txt"])),
            Err(CliParseError::DeleteSourceRequiresExtract)
        ));
    }

    #[test]
    fn recipe_slug_is_rejected_outside_the_pattern() {
        assert!(recipe_slug_ok("standard-zip"));
        assert!(recipe_slug_ok(&"a".repeat(40)));
        assert!(!recipe_slug_ok(""));
        assert!(!recipe_slug_ok(&"a".repeat(41)));
        assert!(!recipe_slug_ok("Standard"));
        assert!(!recipe_slug_ok("has_underscore"));
        assert!(!recipe_slug_ok("../etc"));
        assert!(!recipe_slug_ok("a b"));
        for bad in ["Bad", "A", "has_space", "nope.dot", &"x".repeat(41)[..]] {
            let err = parse_launch(&args(&["--action", "pack-recipe", "--recipe", bad]));
            assert!(
                matches!(err, Err(CliParseError::InvalidRecipeId(_))),
                "{bad} parsed as {err:?}"
            );
            let err = parse_launch(&args(&["--pack", "--recipe", bad]));
            assert!(
                matches!(err, Err(CliParseError::InvalidRecipeId(_))),
                "{bad} pack parsed as {err:?}"
            );
        }
        assert!(matches!(
            parse_launch(&args(&["--action", "pack-recipe", "a.zip"])),
            Err(CliParseError::MissingValue(_))
        ));
        assert!(matches!(
            parse_launch(&args(&[
                "--action",
                "extract-here",
                "--recipe",
                "standard-zip",
                "a.zip"
            ])),
            Err(CliParseError::ShellFlagsNotAllowed(_))
        ));
    }

    #[test]
    fn extract_and_pack_cannot_be_combined() {
        assert!(matches!(
            parse_launch(&args(&["--extract", "--pack", "a.zip"])),
            Err(CliParseError::ConflictingMode)
        ));
        assert!(matches!(
            parse_launch(&args(&["--pack", "--extract"])),
            Err(CliParseError::ConflictingMode)
        ));
        assert!(matches!(
            parse_launch(&args(&["--pack", "--inspect-only"])),
            Err(CliParseError::ConflictingMode)
        ));
        assert!(matches!(
            parse_launch(&args(&["--pack", "--action", "pack-default"])),
            Err(CliParseError::ConflictingMode)
        ));
        assert!(matches!(
            parse_launch(&args(&["--open-pack", "--pack"])),
            Err(CliParseError::ConflictingMode)
        ));
        assert!(matches!(
            parse_launch(&args(&["--register-context-menu", "--extract"])),
            Err(CliParseError::ConflictingMode)
        ));
    }

    #[test]
    fn pack_batch_locks_are_not_the_gui_instance() {
        assert_eq!(
            ShellAction::PackDialog.batch_lock_name(),
            "shell-batch-pack-dialog.json"
        );
        assert_eq!(
            ShellAction::PackDefault.batch_lock_name(),
            "shell-batch-pack-default.json"
        );
        assert_eq!(
            ShellAction::PackRecipe("standard-zip".into()).batch_lock_name(),
            "shell-batch-pack-recipe-standard-zip.json"
        );
        assert!(!ShellAction::PackDefault
            .batch_lock_name()
            .contains("instance.json"));
    }
}
