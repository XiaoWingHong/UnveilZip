use std::path::PathBuf;

/// What Explorer asked for. One process is started per selected file.
/// The batch lock coalesces those processes. It is not the GUI instance lock.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellExtractAction {
    ExtractHere,
    ExtractToFolder,
    ExtractFiles,
}

impl ShellExtractAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExtractHere => "extract-here",
            Self::ExtractToFolder => "extract-to-folder",
            Self::ExtractFiles => "extract-files",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "extract-here" => Some(Self::ExtractHere),
            "extract-to-folder" => Some(Self::ExtractToFolder),
            "extract-files" => Some(Self::ExtractFiles),
            _ => None,
        }
    }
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
    OpenGui {
        paths: Vec<PathBuf>,
    },
    ShellAction {
        action: ShellExtractAction,
        paths: Vec<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliParseError {
    UnknownFlag(String),
    MissingValue(String),
    UnknownAction(String),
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
                "unknown --action {raw} (expected extract-here, extract-to-folder, or extract-files)"
            ),
            Self::ConflictingMode => write!(
                f,
                "--inspect-only, --extract, and --action cannot be combined"
            ),
            Self::ShellFlagsNotAllowed(flag) => {
                write!(f, "{flag} cannot be used with --action")
            }
            Self::DeleteSourceRequiresExtract => {
                write!(f, "--delete-source can only be used with --extract")
            }
        }
    }
}

/// Arguments for opening the GUI on these paths. `--` keeps a path that
/// starts with a dash from being parsed as a flag.
pub fn gui_launch_args(paths: &[PathBuf]) -> Vec<String> {
    let mut args = Vec::with_capacity(paths.len() + 1);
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
           --delete-source      Permanently delete source file(s) after --extract succeeds\n\
           -o, --output <dir>   Override output root folder\n\
           -p, --password <pw>  Try extra password (repeatable)\n\
           --save-password      Persist valid -p password(s) to Vault\n\
           --action <name>      Explorer extract: extract-here | extract-to-folder | extract-files\n\
           --version, -V        Print version and exit\n\
           --help, -h           Show this help\n\
           --                   Treat later arguments as file paths"
    )
}

pub fn parse_launch(args: &[String]) -> Result<LaunchCommand, CliParseError> {
    let mut inspect = false;
    let mut extract = false;
    let mut action: Option<ShellExtractAction> = None;
    let mut output: Option<PathBuf> = None;
    let mut passwords = Vec::new();
    let mut save_password = false;
    let mut delete_source = false;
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
                "--action" => {
                    let value = args
                        .get(i + 1)
                        .ok_or_else(|| CliParseError::MissingValue("--action".to_string()))?;
                    action = Some(
                        ShellExtractAction::parse(value)
                            .ok_or_else(|| CliParseError::UnknownAction(value.clone()))?,
                    );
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

    let modes = usize::from(inspect) + usize::from(extract) + usize::from(action.is_some());
    if modes > 1 {
        return Err(CliParseError::ConflictingMode);
    }
    if inspect {
        if delete_source {
            return Err(CliParseError::DeleteSourceRequiresExtract);
        }
        return Ok(LaunchCommand::HeadlessInspect {
            paths,
            passwords,
            save_password,
        });
    }
    if extract {
        return Ok(LaunchCommand::HeadlessExtract {
            paths,
            passwords,
            save_password,
            output,
            delete_source,
        });
    }
    if let Some(action) = action {
        if output.is_some() {
            return Err(CliParseError::ShellFlagsNotAllowed("-o".to_string()));
        }
        if !passwords.is_empty() {
            return Err(CliParseError::ShellFlagsNotAllowed("-p".to_string()));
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
        return Ok(LaunchCommand::ShellAction { action, paths });
    }
    if delete_source {
        return Err(CliParseError::DeleteSourceRequiresExtract);
    }
    Ok(LaunchCommand::OpenGui { paths })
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
            LaunchCommand::OpenGui { paths: vec![] }
        );
        assert_eq!(
            parse_launch(&args(&["plain.zip"])).unwrap(),
            LaunchCommand::OpenGui {
                paths: vec![PathBuf::from("plain.zip")]
            }
        );

        for (flag, action) in [
            ("extract-here", ShellExtractAction::ExtractHere),
            ("extract-to-folder", ShellExtractAction::ExtractToFolder),
            ("extract-files", ShellExtractAction::ExtractFiles),
        ] {
            match parse_launch(&args(&["--action", flag, "c.zip", "d.zip"])).unwrap() {
                LaunchCommand::ShellAction { action: got, paths } => {
                    assert_eq!(got, action);
                    assert_eq!(paths, vec![PathBuf::from("c.zip"), PathBuf::from("d.zip")]);
                }
                other => panic!("{flag} parsed as {other:?}"),
            }
        }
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
            LaunchCommand::OpenGui { paths } => {
                assert_eq!(paths, vec![PathBuf::from("--extract")]);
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
            LaunchCommand::OpenGui { paths: got } => assert_eq!(got, paths),
            other => panic!("gui args parsed as {other:?}"),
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
    }
}
