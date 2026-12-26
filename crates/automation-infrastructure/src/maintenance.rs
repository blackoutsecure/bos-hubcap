use crate::{Workspace, env, http::Github, output, write};
use automation_application::{Command, CommandRunner, Files, JsonHttp, catalog, refs, resolver};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

fn walk_pin_files(directory: &Path, files: &mut Vec<PathBuf>) -> crate::error::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            walk_pin_files(&entry.path(), files)?;
        } else if kind.is_file() || (kind.is_symlink() && entry.path().is_file()) {
            files.push(entry.path());
        }
    }
    Ok(())
}
/// Preserve configured-glob scanning, including new untracked author files.
/// Only the later PR staging is tracked-only. Never traverse symlink directories.
pub fn pin_files(root: &Path, patterns: &Value) -> crate::error::Result<Vec<String>> {
    let root = std::fs::canonicalize(root)?;
    let patterns = patterns
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            crate::error::message!("Pin scan scope is empty; coverage is Not Assessed")
        })?;
    let mut result = vec![];
    let mut seen = HashSet::new();
    for pattern in patterns {
        let pattern = pattern
            .as_str()
            .ok_or_else(|| crate::error::message!("Invalid pin scan glob"))?;
        if pattern.is_empty()
            || pattern.starts_with('/')
            || pattern.contains('\\')
            || pattern.split('/').any(|p| p == "..")
        {
            crate::error::bail!("Pin scan glob escapes its repository scope");
        }
        let literal = pattern
            .split('/')
            .take_while(|p| !p.contains(['*', '?', '[']))
            .collect::<PathBuf>();
        let prefix = root.join(literal);
        if !prefix.exists() {
            continue;
        }
        if !std::fs::canonicalize(&prefix)?.starts_with(&root) {
            crate::error::bail!("Pin scan prefix escapes its repository");
        }
        let escaped = pattern.replace('{', r"\{").replace('}', r"\}");
        let matcher = globset::GlobBuilder::new(&escaped)
            .literal_separator(true)
            .build()?
            .compile_matcher();
        let mut files = vec![];
        if prefix.is_file() {
            files.push(prefix);
        } else {
            walk_pin_files(&prefix, &mut files)?;
        }
        files.sort();
        for path in files {
            let relative = path.strip_prefix(&root)?;
            if !matcher.is_match(relative) {
                continue;
            }
            if !std::fs::canonicalize(&path)?.starts_with(&root) {
                crate::error::bail!("Pin file symlink escapes its repository");
            }
            let relative = relative
                .to_str()
                .ok_or_else(|| crate::error::message!("Non-UTF8 pin path"))?
                .to_owned();
            if seen.insert(relative.clone()) {
                result.push(relative);
            }
        }
    }
    Ok(result)
}

pub fn sync_pins(root: &Path, write_files: bool, json_output: bool) -> crate::error::Result<u8> {
    let files = Workspace(root.to_path_buf());
    let config: Value = serde_json::from_str(&files.read(".github/bos-universal-config.json")?)?;
    let manifest = refs::manifest(&config)?;
    let manifest = &manifest;
    let repositories = manifest["repositories"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| crate::error::message!("action_pins.repositories is missing or empty"))?;
    let paths = pin_files(root, &manifest["scan_globs"])?;
    if paths.is_empty() {
        crate::error::bail!("Pin scan scope matched no files; coverage is Not Assessed");
    }
    let http = Github::new(&env("GH_TOKEN", &env("GITHUB_TOKEN", "")))?;
    let mut summary = vec![];
    let mut changed = false;
    for entry in repositories {
        let repo = entry["repository"]
            .as_str()
            .ok_or_else(|| crate::error::message!("Pin repository missing"))?;
        let mode = entry["ref_mode"].as_str().unwrap_or("sha");
        if !["sha", "latest"].contains(&mode) {
            crate::error::bail!("Invalid pin ref_mode");
        }
        if mode == "latest" {
            summary.push(json!({"repository":repo,"tag":"latest","sha":"","is_prerelease":false,"source":"explicit","stale_files":[],"ref_mode":mode}));
            continue;
        }
        let resolved = resolver::resolve(
            &http,
            repo,
            entry["channel"]
                .as_str()
                .unwrap_or(manifest["channel"].as_str().unwrap_or("auto")),
            entry["source"].as_str().unwrap_or("auto"),
            entry["tag_pattern"].as_str().unwrap_or(""),
        )?;
        let sha = resolved["sha"].as_str().unwrap();
        let tag = resolved["tag"].as_str().unwrap();
        let mut stale = vec![];
        for path in &paths {
            let original = files.read(path)?;
            let (updated, old) = refs::rewrite(&original, repo, sha, tag)?;
            if old.is_empty() || original == updated {
                continue;
            }
            stale.push(path.as_str());
            if write_files {
                write(root.join(path), &updated)?;
                changed = true;
            }
        }
        stale.sort();
        summary.push(json!({"repository":repo,"tag":tag,"sha":sha,"is_prerelease":resolved["is_prerelease"]=="true","source":resolved["source"],"stale_files":stale,"ref_mode":mode}));
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        for item in &summary {
            println!(
                "{:>7}  {} -> {}{} @ {}",
                if item["stale_files"].as_array().unwrap().is_empty() {
                    "current"
                } else {
                    "STALE"
                },
                item["repository"].as_str().unwrap(),
                item["tag"].as_str().unwrap(),
                if item["is_prerelease"] == true {
                    " (pre-release)"
                } else {
                    ""
                },
                item["sha"]
                    .as_str()
                    .unwrap()
                    .chars()
                    .take(12)
                    .collect::<String>()
            );
            for path in item["stale_files"].as_array().unwrap() {
                println!("           {}", path.as_str().unwrap());
            }
        }
    }
    let summary_path = env("GITHUB_STEP_SUMMARY", "");
    if !summary_path.is_empty() {
        let mut md="## First-party action pins\n\n| Action | Newest tag | Channel | Pins updated |\n|---|---|---|---|\n".to_owned();
        for s in &summary {
            md.push_str(&format!(
                "| `{}` | `{}` | {} | {} |\n",
                s["repository"].as_str().unwrap(),
                s["tag"].as_str().unwrap(),
                if s["is_prerelease"] == true {
                    "pre-release"
                } else {
                    "stable"
                },
                s["stale_files"].as_array().unwrap().len()
            ));
        }
        crate::append(&summary_path, &md)?;
    }
    if write_files {
        output("changed", &changed.to_string(), None)?;
        Ok(0)
    } else {
        Ok(u8::from(
            summary
                .iter()
                .any(|v| !v["stale_files"].as_array().unwrap().is_empty()),
        ))
    }
}
pub fn catalog(
    root: &Path,
    spdx: Option<&Path>,
    check: bool,
    derive: bool,
) -> crate::error::Result<u8> {
    let catalogue = root.join("sync-files/legal/osi-licenses.json");
    let overlay = root.join("sync-files/legal/osi-overlay.json");
    let load = |path: &Path| -> crate::error::Result<Value> {
        Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
    };
    if derive {
        let derived = catalog::derive(&load(&catalogue)?)?;
        write(&overlay, &(serde_json::to_string_pretty(&derived)? + "\n"))?;
        println!(
            "wrote {} ({} curated entries)",
            overlay.display(),
            derived["licenses"].as_object().map_or(0, |v| v.len())
        );
        return Ok(0);
    }
    let spdx = load(
        spdx.ok_or_else(|| crate::error::message!("--spdx required unless --derive-overlay"))?,
    )?;
    let (built, notes) = catalog::build(
        &spdx,
        &load(&overlay)?,
        &chrono::Local::now().format("%Y-%m-%d").to_string(),
    )?;
    if check {
        let current = load(&catalogue).unwrap_or(Value::Null);
        let same = serde_json::to_string(&catalog::payload(current))?
            == serde_json::to_string(&catalog::payload(built))?;
        if same {
            println!("osi-licenses.json is up to date");
        } else {
            eprintln!("osi-licenses.json is out of date — run without --check");
        }
        return Ok(u8::from(!same));
    }
    write(&catalogue, &(serde_json::to_string_pretty(&built)? + "\n"))?;
    println!(
        "wrote {} ({} OSI-approved, {} not open source, SPDX {})",
        catalogue.display(),
        built["licenses"].as_object().map_or(0, |v| v.len()),
        built["not_open_source"].as_object().map_or(0, |v| v.len()),
        built["spdx_license_list_version"]
            .as_str()
            .unwrap_or("unknown")
    );
    for note in notes {
        println!(
            "::warning::osi-catalogue: {}",
            automation_application::report::annotation(&note)
        );
    }
    if !env("GITHUB_OUTPUT", "").is_empty() {
        let files = Workspace(root.to_path_buf());
        let diff = files.run(
            &Command::Argv(vec![
                "git".into(),
                "diff".into(),
                "--quiet".into(),
                "--".into(),
                "sync-files/legal/osi-licenses.json".into(),
            ]),
            "Catalogue drift",
        )?;
        if !matches!(diff.exit_code, Some(0 | 1)) {
            crate::error::bail!("Cannot assess catalogue worktree drift");
        }
        output("changed", &(diff.exit_code == Some(1)).to_string(), None)?;
    }
    Ok(0)
}
pub fn fetch_spdx() -> crate::error::Result<u8> {
    let reference = env("SPDX_REF", "main");
    let http = Github::new(&env("GH_TOKEN", ""))?;
    let response = http.request(
        "GET",
        &format!(
            "/repos/spdx/license-list-data/contents/json/licenses.json?ref={}",
            crate::http::segment(&reference)
        ),
        None,
    )?;
    let body = crate::http::success(response)?;
    use base64::Engine;
    let encoded = body["content"]
        .as_str()
        .ok_or_else(|| crate::error::message!("SPDX content missing"))?
        .split_whitespace()
        .collect::<String>();
    let bytes = base64::engine::general_purpose::STANDARD.decode(encoded)?;
    let data: Value = serde_json::from_slice(&bytes)?;
    if !data["licenses"].as_array().is_some_and(|v| !v.is_empty()) {
        crate::error::bail!("No licences in SPDX payload");
    }
    let path = Path::new(&env("RUNNER_TEMP", "/tmp")).join("spdx-licenses.json");
    write(&path, &serde_json::to_string(&data)?)?;
    output(
        "spdx_json",
        path.to_str()
            .ok_or_else(|| crate::error::message!("Invalid temp path"))?,
        None,
    )?;
    output("spdx_ref", &reference, None)?;
    Ok(0)
}
