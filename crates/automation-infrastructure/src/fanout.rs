use crate::{append, env, flag, http::Github};
use automation_application::fanout::{self, Options};
use serde_json::{Value, json};

pub fn run() -> crate::error::Result<u8> {
    let config = match std::fs::read_to_string(".github/bos-universal-config.json") {
        Ok(v) => serde_json::from_str::<Value>(&v)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
        Err(_) => crate::error::bail!("Cannot read hub fanout config"),
    };
    let kicker = env("KICKER", "gatekeeper");
    fanout::allowed(&config, &kicker)?;
    let dispatch_token = env("GH_TOKEN", "");
    if dispatch_token.trim().is_empty() {
        crate::error::bail!("Cross-repository dispatch needs a purpose-scoped credential");
    }
    let dispatch = Github::new(&dispatch_token)?;
    let seed_token = env("SEED_TOKEN", "");
    let seed_http = if seed_token.is_empty() {
        None
    } else {
        Some(Github::new(&seed_token)?)
    };
    let seed_source = if env("SEED_MISSING", "pr") == "pr" && seed_http.is_some() {
        std::fs::read_to_string("sync-files/workflows/bos-universal-gatekeeper-kicker.yml").ok()
    } else {
        None
    };
    let raw = env("DISPATCH_INPUTS", "");
    let inputs = if raw.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&raw)?
    };
    let result = fanout::fanout(
        &dispatch,
        seed_http.as_ref(),
        &Options {
            organization: env("ORG", ""),
            kicker,
            filter: env("REPO_FILTER", ""),
            inputs,
            include_forks: flag("INCLUDE_FORKS", false),
            include_archived: flag("INCLUDE_ARCHIVED", false),
            dry_run: flag("DRY_RUN", true),
            audit: env("AUDIT_TARGETS", "warn"),
            seed_source,
        },
    )?;
    let mut summary="### Org kicker fan-out: `bos-universal-gatekeeper-kicker.yml`\n\n| Repository | Result | Audit (heuristic only) |\n| --- | --- | --- |\n".to_owned();
    for target in &result.targets {
        summary.push_str(&format!(
            "| {} | {} | {} |\n",
            automation_application::report::cell(&target.repository),
            automation_application::report::cell(&target.result),
            target.audit
        ));
    }
    summary.push_str(&format!(
        "\nDispatched: {} | seeded: {} | skipped: {} | failed: {}\n",
        result.dispatched, result.seeded, result.skipped, result.failed
    ));
    let path = env("GITHUB_STEP_SUMMARY", "");
    if !path.is_empty() {
        append(&path, &summary)?;
    } else {
        println!("{summary}");
    }
    Ok(u8::from(result.failed > 0))
}
