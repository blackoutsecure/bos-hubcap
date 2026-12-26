//! Deterministic maintenance proposals: tracked staging, refreshed lease, PR reuse.
use crate::{Command, CommandRunner, JsonHttp, Result};
use automation_domain::PolicyError;
use serde_json::json;

pub enum Kind {
    Pins,
    Catalogue,
}
pub fn propose(
    runner: &impl CommandRunner,
    http: &impl JsonHttp,
    kind: Kind,
    repo: &str,
    base: &str,
    spdx_ref: &str,
) -> Result<()> {
    if !crate::refs::repository(repo)
        || base.is_empty()
        || base.starts_with('-')
        || base.contains(['\n', '\r'])
    {
        return Err(PolicyError("Invalid maintenance repository/base".into()));
    }
    let (branch,title,paths,tracked_only,body)=match kind{
        Kind::Pins=>("automation/action-pins","chore(deps): bump first-party action pins to newest tags".to_owned(),vec![".github","sync-files"],true,
            "Automated by `.github/workflows/sync-action-pins.yml`.\n\nEach pin now tracks the newest tag for its repository, ranking stable releases and pre-releases together by SemVer precedence (`GET /releases/latest` is not used, because it skips pre-releases).\n\nReview the upstream release notes before merging: merging adopts these versions across every repository that consumes the hub.\n\nReproduce locally with `bos-automation sync-action-pins --check`.".to_owned()),
        Kind::Catalogue=>("automation/osi-license-catalogue",format!("chore(licensing): refresh OSI licence catalogue from SPDX {spdx_ref}"),
            vec!["sync-files/legal/osi-licenses.json",".github/tracked-osi-license-list.json"],false,
            format!("Automated by `.github/workflows/osi-license-catalogue-refresh.yml`.\n\nRebuilt from `spdx/license-list-data@{spdx_ref}`, merged with the curated `sync-files/legal/osi-overlay.json`.\n\n### Review checklist\n\n- Give newly OSI-approved identifiers a real category in the overlay.\n- Superseded/retired entries need a `prefer` target.\n- SPDX/OSI disagreements belong in `osi_approved_not_in_spdx`.\n\nMerging fans this out via the `license_catalogue_service` managed-file-sync service, changing licence verdicts across the org. Reproduce with `bos-automation build-osi-catalogue --spdx <path-to>/licenses.json --check`.")),
    };
    let run = |args: Vec<String>| -> Result<String> {
        let output = runner.run(&Command::Argv(args), "Maintenance proposal")?;
        if !output.success {
            return Err(PolicyError(
                "Maintenance git operation failed; proposal not complete".into(),
            ));
        }
        Ok(output.stdout)
    };
    let git = |args: &[&str]| {
        run(std::iter::once("git".into())
            .chain(args.iter().map(|s| (*s).into()))
            .collect())
    };
    git(&["config", "user.name", "blackout-secure-bot"])?;
    git(&["config", "user.email", "bot@users.noreply.github.com"])?;
    git(&["checkout", "-B", branch])?;
    let mut add = vec!["git".to_owned(), "add".into()];
    if tracked_only {
        add.push("-u".into());
    }
    add.push("--".into());
    add.extend(paths.iter().map(|p| (*p).to_owned()));
    run(add)?;
    git(&["commit", "-m", &title])?;
    // Fetch current branch identity immediately before the push.
    let remote = git(&[
        "ls-remote",
        "--heads",
        "origin",
        &format!("refs/heads/{branch}"),
    ])?;
    let mut rows = remote.lines().filter(|l| !l.trim().is_empty());
    let remote_sha = rows
        .next()
        .and_then(|r| r.split_whitespace().next())
        .unwrap_or("");
    if rows.next().is_some() || (!remote_sha.is_empty() && !crate::refs::immutable_sha(remote_sha))
    {
        return Err(PolicyError(
            "Remote maintenance branch identity is ambiguous".into(),
        ));
    }
    if remote_sha.is_empty() {
        git(&["push", "origin", branch])?;
    } else {
        git(&[
            "push",
            &format!("--force-with-lease=refs/heads/{branch}:{remote_sha}"),
            "origin",
            branch,
        ])?;
    }
    let response = http.request(
        "GET",
        &format!(
            "/repos/{repo}/pulls?head={}:{}&state=open&per_page=100",
            repo.split('/').next().unwrap(),
            branch
        ),
        None,
    )?;
    if response.status != 200 {
        return Err(PolicyError(
            "Cannot discover existing maintenance PR".into(),
        ));
    }
    let prs = response
        .body
        .as_array()
        .ok_or_else(|| PolicyError("Invalid maintenance PR discovery response".into()))?;
    if prs
        .iter()
        .any(|pr| pr["number"].as_u64().is_none() || !pr["html_url"].is_string())
    {
        return Err(PolicyError(
            "Maintenance PR discovery is not assessed; no creation attempted".into(),
        ));
    }
    if prs.is_empty() {
        let response = http.request(
            "POST",
            &format!("/repos/{repo}/pulls"),
            Some(&json!({"head":branch,"base":base,"title":title,"body":body})),
        )?;
        if response.status != 201
            || response.body["number"].as_u64().is_none()
            || !response.body["html_url"].is_string()
        {
            return Err(PolicyError(
                "Maintenance PR creation failed or outcome is unknown; inspect before retry".into(),
            ));
        }
    }
    Ok(())
}
