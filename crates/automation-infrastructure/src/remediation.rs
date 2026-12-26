use crate::{Workspace, env, output};
use automation_application::{
    Command, CommandRunner, Result,
    remediation::{self, PatchPublisher},
};
use automation_domain::PolicyError;
use std::io::Write;
impl PatchPublisher for Workspace {
    fn publish_patch(&self, base: &str, branch: &str, title: &str, patch: &str) -> Result<()> {
        let git = |args: &[&str]| -> Result<()> {
            let result = self.run(
                &Command::Argv(
                    std::iter::once("git".into())
                        .chain(args.iter().map(|s| (*s).into()))
                        .collect(),
                ),
                "Validated remediation patch",
            )?;
            if result.success {
                Ok(())
            } else {
                Err(PolicyError(
                    "Validated remediation git operation failed".into(),
                ))
            }
        };
        git(&["fetch", "origin", base])?;
        git(&["switch", "-C", branch, &format!("origin/{base}")])?;
        let result = (|| -> Result<()> {
            let mut file = tempfile::Builder::new()
                .prefix("bos-remediation-")
                .suffix(".patch")
                .tempfile()
                .map_err(|_| PolicyError("Unable to create private patch scratch file".into()))?;
            file.write_all(patch.as_bytes())
                .map_err(|_| PolicyError("Unable to write private patch scratch file".into()))?;
            let path = file
                .path()
                .to_str()
                .ok_or_else(|| PolicyError("Invalid patch scratch path".into()))?;
            git(&["apply", "--check", path])?;
            git(&["apply", path])?;
            git(&["config", "user.name", "github-actions[bot]"])?;
            git(&[
                "config",
                "user.email",
                "41898282+github-actions[bot]@users.noreply.github.com",
            ])?;
            git(&["add", "--all"])?;
            git(&[
                "commit",
                "-m",
                &format!("fix: {}", title.chars().take(60).collect::<String>()),
            ])?;
            git(&["push", "--force-with-lease", "origin", branch])?;
            Ok(())
        })();
        let restore = git(&["switch", "--detach", &format!("origin/{base}")]);
        result.and(restore)
    }
}
pub fn run() -> crate::error::Result<u8> {
    let path = env("REMEDIATION_RECOMMENDATIONS", "");
    let items = remediation::normalize(serde_json::from_str(&std::fs::read_to_string(path)?)?)?;
    let mode = env("REMEDIATION_MODE", "notify").trim().to_lowercase();
    if !["notify", "draft_pr", "pr"].contains(&mode.as_str()) {
        crate::error::bail!("Invalid remediation mode");
    }
    let token = env("REMEDIATION_TOKEN", "");
    if !items.is_empty() && token.trim().is_empty() {
        crate::error::bail!("Token required for PR reconciliation");
    }
    let http = crate::http::Github::new(&token)?;
    let labels = env("REMEDIATION_LABELS", "")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let result = remediation::reconcile(
        &http,
        &Workspace(std::env::current_dir()?),
        items,
        &env("REMEDIATION_REPO", ""),
        &mode,
        env("REMEDIATION_BASE", "").trim(),
        &labels,
    )?;
    output(
        "report",
        &serde_json::to_string(&result)?,
        Some("__BOS_REMEDIATION__"),
    )?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(0)
}
