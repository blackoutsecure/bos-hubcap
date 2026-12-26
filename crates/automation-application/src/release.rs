//! Source-anchored release readiness: reporter, not this engine, enforces policy.
use crate::{
    Command, CommandRunner, Files, Result,
    value::{fallback, text},
};
use automation_domain::{Finding, Severity};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
pub struct Validation {
    pub findings: Vec<Finding>,
    pub commands: Vec<String>,
    pub passed: bool,
}
fn finding(
    id: &str,
    severity: Severity,
    control: &str,
    evidence: impl Into<String>,
    remediation: &str,
    group: &str,
) -> Finding {
    Finding {
        id: id.into(),
        severity,
        control: control.into(),
        evidence: evidence.into(),
        remediation: remediation.into(),
        group: group.into(),
    }
}
fn enabled(config: &Value, key: &str) -> bool {
    config[key].as_bool().unwrap_or(true)
}
fn argv(args: &[&str]) -> Command {
    Command::Argv(args.iter().map(|s| (*s).into()).collect())
}
fn display(command: &Command) -> String {
    match command {
        Command::Argv(args) => args.join(" "),
        Command::TrustedHook(s) => s.clone(),
    }
}
fn check_commands(
    runner: &impl CommandRunner,
    list: Vec<Command>,
    label: &str,
    commands: &mut Vec<String>,
) -> Result<(usize, String)> {
    let count = list.len();
    for command in list {
        let shown = display(&command);
        commands.push(shown.clone());
        let result = runner.run(&command, label)?;
        if !result.success {
            let combined = result.stdout + &result.stderr;
            let tail: String = combined
                .chars()
                .rev()
                .take(3000)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            return Ok((count, format!("{shown} failed\n{}", tail.trim())));
        }
    }
    Ok((count, String::new()))
}
fn package_version(files: &impl Files, path: &str) -> String {
    let Ok(data) = files.read(path) else {
        return String::new();
    };
    if path == "package.json" {
        return serde_json::from_str::<Value>(&data)
            .ok()
            .and_then(|v| v["version"].as_str().map(str::to_owned))
            .unwrap_or_default();
    }
    if path == "Cargo.toml" {
        // Workspace version inheritance is explicit; do not compare a random
        // dependency's version to the release tag.
        return toml::from_str::<toml::Value>(&data)
            .ok()
            .and_then(|v| {
                v.get("package")
                    .and_then(|p| p.get("version"))
                    .and_then(toml::Value::as_str)
                    .or_else(|| {
                        v.get("workspace")
                            .and_then(|w| w.get("package"))
                            .and_then(|p| p.get("version"))
                            .and_then(toml::Value::as_str)
                    })
                    .map(str::to_owned)
            })
            .unwrap_or_default();
    }
    Regex::new(r#"(?m)^version\s*=\s*["']([^"']+)["']"#)
        .unwrap()
        .captures(&data)
        .map(|c| c[1].into())
        .unwrap_or_default()
}

pub fn validate(
    files: &impl Files,
    runner: &impl CommandRunner,
    config: &Value,
    tag: &str,
    kind: &str,
    python: &str,
) -> Result<Validation> {
    let mut report = Validation {
        findings: vec![],
        commands: vec![],
        passed: false,
    };
    if config["enabled"] == false {
        report.findings.push(finding(
            "RV000",
            Severity::Skip,
            "Release validation enabled",
            "release_validation.enabled is false",
            "Enable the release gate before publishing.",
            "policy",
        ));
    } else {
        let valid_tag = tag.is_empty()
            || Regex::new(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.+-]+)?$")
                .unwrap()
                .is_match(tag);
        report.findings.push(finding(
            "RV001",
            if valid_tag {
                Severity::Pass
            } else {
                Severity::Fail
            },
            "Release tag is SemVer",
            if tag.is_empty() {
                "Resolved by the publishing workflow"
            } else {
                tag
            },
            if valid_tag {
                "No action needed."
            } else {
                "Use vX.Y.Z or vX.Y.Z-suffix."
            },
            "metadata",
        ));
        let required = config
            .get("required_paths")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]));
        if let Some(paths) = required
            .as_array()
            .filter(|v| v.iter().all(Value::is_string))
        {
            let mut paths: Vec<_> = paths.iter().filter_map(Value::as_str).collect();
            if kind == "marketplace" && !paths.contains(&"action.yml") {
                paths.push("action.yml");
            }
            let missing: Vec<_> = paths.iter().filter(|p| !files.exists(p)).copied().collect();
            report.findings.push(finding(
                "RV002",
                if missing.is_empty() {
                    Severity::Pass
                } else {
                    Severity::Fail
                },
                "Required release files exist",
                if missing.is_empty() {
                    format!("{} required paths present", paths.len())
                } else {
                    missing.join(", ")
                },
                if missing.is_empty() {
                    "No action needed."
                } else {
                    "Add the missing release files or explicitly adjust the repository policy."
                },
                "metadata",
            ));
        } else {
            report.findings.push(finding(
                "RV002",
                Severity::Fail,
                "Required path policy is valid",
                "required_paths must be an array of strings",
                "Correct release_validation.required_paths.",
                "policy",
            ));
        }
        if !tag.is_empty() {
            let expected = tag.strip_prefix('v').unwrap_or(tag);
            let mismatches: Vec<_> = ["package.json", "pyproject.toml", "Cargo.toml"]
                .into_iter()
                .filter(|p| files.exists(p))
                .filter_map(|path| {
                    let version = package_version(files, path);
                    if !version.is_empty() && version != expected {
                        Some(format!("{path}={version}"))
                    } else {
                        None
                    }
                })
                .collect();
            let mode = text(
                config
                    .get("version_match")
                    .unwrap_or(&Value::String("warn".into())),
            )
            .to_lowercase();
            let severity = if mismatches.is_empty() {
                Severity::Pass
            } else if mode == "fail" {
                Severity::Fail
            } else if mode == "skip" {
                Severity::NotApplicable
            } else {
                Severity::Warn
            };
            report.findings.push(finding("RV003",severity,"Declared version matches release tag",
                if mismatches.is_empty() {"No version mismatch detected".into()} else {mismatches.join(", ")},
                if mismatches.is_empty() {"No action needed."} else {"Update package metadata or set version_match to warn/skip when tags are intentionally independent."},"metadata"));
        }
        if files.exists("package.json") && enabled(config, "run_node") {
            match serde_json::from_str::<Value>(&files.read("package.json")?) {
                Err(_) => report.findings.push(finding(
                    "RV010",
                    Severity::Fail,
                    "Node release checks",
                    "Invalid package.json",
                    "Correct package.json before release.",
                    "tests",
                )),
                Ok(package) => {
                    if enabled(config, "require_lockfile") && !files.exists("package-lock.json") {
                        report.findings.push(finding("RV010",Severity::Fail,"Node release checks","package-lock.json is missing","Commit a lockfile or set require_lockfile to false for this repository.","tests"));
                    } else {
                        let scripts = &package["scripts"];
                        let mut commands = vec![if files.exists("package-lock.json") {
                            argv(&["npm", "ci"])
                        } else {
                            argv(&["npm", "install", "--ignore-scripts"])
                        }];
                        if scripts.get("verify").is_some() {
                            commands.push(argv(&["npm", "run", "verify"]));
                        } else if scripts.get("check").is_some() {
                            commands.push(argv(&["npm", "run", "check"]));
                        } else {
                            for name in ["lint:check", "lint", "format:check", "test"] {
                                let script = text(&scripts[name]);
                                if scripts.get(name).is_some()
                                    && !script.is_empty()
                                    && !script.contains("--fix")
                                    && !script.contains("--write")
                                {
                                    commands.push(argv(&["npm", "run", name]));
                                }
                            }
                        }
                        if scripts.get("build").is_some() {
                            commands.push(argv(&["npm", "run", "build"]));
                        }
                        let (count, failure) = check_commands(
                            runner,
                            commands,
                            "Node validation",
                            &mut report.commands,
                        )?;
                        report.findings.push(finding(
                            "RV010",
                            if failure.is_empty() {
                                Severity::Pass
                            } else {
                                Severity::Fail
                            },
                            "Node release checks",
                            if failure.is_empty() {
                                format!("{count} commands passed")
                            } else {
                                failure.clone()
                            },
                            if failure.is_empty() {
                                "No action needed."
                            } else {
                                "Run the failing command locally and commit its fixes."
                            },
                            "tests",
                        ));
                    }
                }
            }
        }
        if files.exists("pyproject.toml") && enabled(config, "run_python") {
            let data = files.read("pyproject.toml")?;
            let install = if Regex::new(r"(?m)^dev\s*=\s*\[").unwrap().is_match(&data) {
                ".[dev]"
            } else {
                "."
            };
            let mut commands = vec![argv(&[python, "-m", "pip", "install", "-e", install])];
            if data.to_lowercase().contains("ruff") {
                commands.push(argv(&[python, "-m", "ruff", "check", "."]));
            }
            if files.is_dir("test") || files.is_dir("tests") {
                commands.push(argv(&[python, "-m", "pytest", "-q"]));
            }
            let (count, failure) =
                check_commands(runner, commands, "Python validation", &mut report.commands)?;
            report.findings.push(finding(
                "RV011",
                if failure.is_empty() {
                    Severity::Pass
                } else {
                    Severity::Fail
                },
                "Python release checks",
                if failure.is_empty() {
                    format!("{count} commands passed")
                } else {
                    failure.clone()
                },
                if failure.is_empty() {
                    "No action needed."
                } else {
                    "Run the failing command locally and commit its fixes."
                },
                "tests",
            ));
        }
        if files.exists("Cargo.toml") && enabled(config, "run_rust") {
            let (count, failure) =
                if enabled(config, "require_lockfile") && !files.exists("Cargo.lock") {
                    (0, "Cargo.lock is missing".into())
                } else {
                    check_commands(
                        runner,
                        vec![
                            argv(&["cargo", "test", "--workspace", "--locked"]),
                            argv(&["cargo", "build", "--workspace", "--locked"]),
                        ],
                        "Rust validation",
                        &mut report.commands,
                    )?
                };
            report.findings.push(finding(
                "RV012",
                if failure.is_empty() {
                    Severity::Pass
                } else {
                    Severity::Fail
                },
                "Rust release checks",
                if failure.is_empty() {
                    format!("{count} commands passed")
                } else {
                    failure.clone()
                },
                if failure.is_empty() {
                    "No action needed."
                } else {
                    "Commit Cargo.lock and correct the failing workspace check."
                },
                "tests",
            ));
        }
        if enabled(config, "run_custom") {
            let mut commands = config["custom_commands"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(|s| Command::TrustedHook(s.into()))
                .collect::<Vec<_>>();
            let hook = fallback(
                config.get("custom_hook").unwrap_or(&Value::String(
                    ".github/scripts/release-validation.sh".into(),
                )),
                "",
            )
            .trim()
            .to_owned();
            if !hook.is_empty() && files.exists(&hook) && !files.is_dir(&hook) {
                commands.push(Command::TrustedHook(format!(
                    "bash {}",
                    serde_json::to_string(&hook).unwrap()
                )));
            }
            let (count, failure) = check_commands(
                runner,
                commands,
                "Repository-specific validation",
                &mut report.commands,
            )?;
            report.findings.push(finding(
                "RV020",
                if !failure.is_empty() {
                    Severity::Fail
                } else if count > 0 {
                    Severity::Pass
                } else {
                    Severity::NotApplicable
                },
                "Repository-specific release checks",
                if !failure.is_empty() {
                    failure.clone()
                } else if count > 0 {
                    format!("{count} commands passed")
                } else {
                    "No custom checks configured".into()
                },
                if failure.is_empty() {
                    "Add a hook only for checks unique to this repository."
                } else {
                    "Correct the custom validation failure."
                },
                "extensions",
            ));
        }
        if enabled(config, "verify_clean_tree") {
            let command = argv(&["git", "status", "--porcelain", "--untracked-files=no"]);
            report.commands.push(display(&command));
            let result = runner.run(&command, "Artifact integrity")?;
            let dirty = if result.success {
                result.stdout.trim().to_owned()
            } else {
                "Unable to inspect the worktree".into()
            };
            report.findings.push(finding(
                "RV030",
                if dirty.is_empty() {
                    Severity::Pass
                } else {
                    Severity::Fail
                },
                "Generated artifacts are committed",
                if dirty.is_empty() {
                    "Build and validation left tracked files unchanged"
                } else {
                    &dirty
                },
                if dirty.is_empty() {
                    "No action needed."
                } else {
                    "Run the build locally and commit regenerated artifacts."
                },
                "artifacts",
            ));
        }
    }
    report.passed = !report.findings.iter().any(|f| f.severity == Severity::Fail);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::HashMap};
    struct Fake {
        files: HashMap<String, String>,
        calls: RefCell<Vec<String>>,
        fail: &'static str,
    }
    impl Files for Fake {
        fn read(&self, p: &str) -> Result<String> {
            Ok(self.files.get(p).cloned().unwrap_or_default())
        }
        fn exists(&self, p: &str) -> bool {
            self.files.contains_key(p)
        }
        fn is_dir(&self, _: &str) -> bool {
            false
        }
    }
    impl CommandRunner for Fake {
        fn run(&self, c: &Command, _: &str) -> Result<crate::CommandOutput> {
            let shown = display(c);
            self.calls.borrow_mut().push(shown.clone());
            Ok(crate::CommandOutput {
                success: shown != self.fail,
                exit_code: Some(if shown == self.fail { 1 } else { 0 }),
                stderr: String::new(),
                stdout: if shown == self.fail {
                    "synthetic failure".into()
                } else {
                    String::new()
                },
            })
        }
    }
    #[test]
    fn node_precedence_rust_stop_and_reporter_enforcement() {
        let f = Fake {
            files: HashMap::from([
                (
                    "package.json".into(),
                    r#"{"scripts":{"verify":"yes","check":"no","build":"yes"}}"#.into(),
                ),
                ("package-lock.json".into(), "{}".into()),
                ("Cargo.toml".into(), "[package]\nversion='1.2.3'".into()),
                ("Cargo.lock".into(), "".into()),
            ]),
            calls: RefCell::default(),
            fail: "cargo test --workspace --locked",
        };
        let v = validate(
            &f,
            &f,
            &serde_json::json!({"verify_clean_tree":false}),
            "v1.2.3",
            "artifact",
            "python3",
        )
        .unwrap();
        assert_eq!(
            *f.calls.borrow(),
            [
                "npm ci",
                "npm run verify",
                "npm run build",
                "cargo test --workspace --locked"
            ]
        );
        assert!(!v.passed);
        assert!(
            v.findings
                .iter()
                .any(|v| v.id == "RV012" && v.severity == Severity::Fail)
        );
    }
    #[test]
    fn disabled_and_invalid_required_paths_are_not_success_claims() {
        let f = Fake {
            files: HashMap::default(),
            calls: RefCell::default(),
            fail: "",
        };
        let v = validate(
            &f,
            &f,
            &serde_json::json!({"enabled":false}),
            "bad",
            "artifact",
            "python3",
        )
        .unwrap();
        assert_eq!(v.findings[0].severity, Severity::Skip);
        assert!(f.calls.borrow().is_empty());
        let v = validate(
            &f,
            &f,
            &serde_json::json!({"required_paths":[false]}),
            "v1.2.3",
            "marketplace",
            "python3",
        )
        .unwrap();
        assert!(!v.passed);
    }
}
