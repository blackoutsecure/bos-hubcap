use crate::{Workspace, append, env, output, write};
use automation_application::{
    Command, CommandRunner, JsonHttp,
    release_metadata::{self as policy, s},
};
use automation_domain::PolicyError;
use chrono::Utc;
use regex::Regex;
use serde_json::{Value, json};
use std::path::Path;

fn inputs(keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).into(), json!(v))))
            .collect(),
    )
}
fn now() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}
fn publish(value: &Value) -> crate::error::Result<()> {
    for (key, value) in value.as_object().unwrap() {
        output(
            key,
            value.as_str().unwrap_or(""),
            if key == "extra_tags" {
                Some("__EOF__")
            } else {
                None
            },
        )?;
    }
    Ok(())
}
pub fn hub_ref() -> crate::error::Result<u8> {
    output(
        "ref",
        policy::hub_ref(
            &env("EVENT_NAME", ""),
            &env("BASE_REF", ""),
            &env("MERGE_GROUP_BASE_REF", ""),
            &env("REF_NAME", ""),
        ),
        None,
    )?;
    Ok(0)
}
pub fn context() -> crate::error::Result<u8> {
    publish(&policy::context(
        &inputs(&[
            "INPUT_PUBLISH",
            "AUTO_RESOLVE",
            "RESOLVED_VERSION",
            "RESOLVED_BUILD_DATE",
            "INPUT_VERSION",
            "INPUT_BUILD_DATE",
            "DEFAULT_BRANCH",
            "EVENT_NAME",
            "REF",
            "SHA",
        ]),
        &now(),
    )?)?;
    Ok(0)
}
pub fn tag() -> crate::error::Result<u8> {
    let files = Workspace(std::env::current_dir()?);
    let tags = files.run(
        &Command::Argv(vec!["git".into(), "tag".into(), "--list".into()]),
        "Release tag inventory",
    )?;
    if !tags.success {
        crate::error::bail!("Cannot inspect repository tags");
    }
    let result = policy::next_tag(
        &env("INPUT_TAG_NAME", ""),
        &env("INPUT_BUMP", "patch"),
        &env("INPUT_FIRST_TAG", "v0.0.1"),
        &tags
            .stdout
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    )?;
    publish(&result)?;
    let summary = env("GITHUB_STEP_SUMMARY", "");
    if !summary.is_empty() {
        let mut md = "## Tag resolution\n\n| Field | Value |\n| --- | --- |\n".to_owned();
        for key in ["tag_name", "previous_tag", "bump", "auto_resolved"] {
            let value = result[key].as_str().unwrap();
            md.push_str(&format!(
                "| {key} | `{}` |\n",
                if value.is_empty() { "(none)" } else { value }
            ));
        }
        append(&summary, &md)?;
    }
    Ok(0)
}
pub fn docker() -> crate::error::Result<u8> {
    let input = inputs(&[
        "VERSION_OVERRIDE",
        "VERSION_SOURCE",
        "DOCKERFILE_PATH",
        "DOCKERFILE_ARG",
        "VERSION_FILE",
        "STRIP_V_PREFIX",
        "DISTRO",
        "SHA_LENGTH",
        "SHA_TAG_PREFIX",
        "INCLUDE_BRANCH_TAG",
        "CALLER_EXTRA_TAGS",
        "COMMIT_SHA",
        "REF_NAME",
        "REF_TYPE",
    ]);
    let docker = std::fs::read_to_string(s(&input, "DOCKERFILE_PATH", "./Dockerfile")).ok();
    let version = std::fs::read_to_string(s(&input, "VERSION_FILE", "VERSION")).ok();
    publish(&policy::docker_tags(
        &input,
        docker.as_deref(),
        version.as_deref(),
        &now(),
    )?)?;
    Ok(0)
}
pub fn upstream() -> crate::error::Result<u8> {
    let input = inputs(&[
        "REPO_URL",
        "REF",
        "VERSION_FILE",
        "FALLBACK_DESCRIBE",
        "FALLBACK_SHA",
        "SHA_LENGTH",
        "STRIP_V_PREFIX",
    ]);
    let length = policy::upstream_inputs(&input)?;
    let scratch = tempfile::tempdir()?;
    let runner = Workspace(scratch.path().to_path_buf());
    let git = |args: &[&str], required: bool| -> crate::error::Result<String> {
        let result = runner.run(
            &Command::Argv(
                std::iter::once("git".into())
                    .chain(args.iter().map(|v| (*v).into()))
                    .collect(),
            ),
            "Upstream version read",
        )?;
        if required && !result.success {
            crate::error::bail!("Upstream git read failed");
        }
        Ok(if result.success {
            result.stdout.trim_end_matches('\n').into()
        } else {
            String::new()
        })
    };
    git(&["init", "-q"], true)?;
    let url = s(&input, "REPO_URL", "");
    let url = if url.ends_with(".git") {
        url.to_owned()
    } else {
        format!("{url}.git")
    };
    git(&["remote", "add", "origin", &url], true)?;
    git(
        &[
            "fetch",
            "--depth",
            "1",
            "--tags",
            "origin",
            s(&input, "REF", ""),
        ],
        true,
    )?;
    let sha = git(&["rev-parse", "FETCH_HEAD"], true)?;
    let date = git(&["log", "-1", "--format=%cI", "FETCH_HEAD"], true)?;
    let file = s(&input, "VERSION_FILE", "version");
    let mut version = if file.is_empty() {
        String::new()
    } else {
        policy::first_version_line(&git(&["show", &format!("FETCH_HEAD:{file}")], false)?)
    };
    let mut source = if version.is_empty() { "" } else { "file" };
    if version.is_empty() && s(&input, "FALLBACK_DESCRIBE", "true") == "true" {
        version = git(&["describe", "--tags", "--always", "FETCH_HEAD"], false)?;
        if !version.is_empty() {
            source = "describe";
        }
    }
    if version.is_empty() && s(&input, "FALLBACK_SHA", "true") == "true" {
        version = sha.chars().take(length).collect();
        source = "sha";
    }
    if version.is_empty() {
        crate::error::bail!(
            "Could not resolve upstream version (all sources unavailable or disabled)"
        );
    }
    if s(&input, "STRIP_V_PREFIX", "true") == "true" {
        version = version.strip_prefix('v').unwrap_or(&version).into();
    }
    if version.contains(['\n', '\r', '\t', ' ']) {
        crate::error::bail!("Resolved upstream version contains whitespace");
    }
    publish(&json!({"version":version,"vcs_ref":sha,"build_date":date,"source":source}))?;
    Ok(0)
}
pub fn changelog() -> crate::error::Result<u8> {
    let path = Path::new(&env("RUNNER_TEMP", "/tmp")).join("release-changelog.md");
    write(&path, "")?;
    output(
        "path",
        path.to_str()
            .ok_or_else(|| crate::error::message!("Invalid changelog path"))?,
        None,
    )?;
    let previous = env("PREVIOUS_TAG", "");
    let branch = env("SOURCE_BRANCH", "");
    if previous.is_empty() || branch.is_empty() {
        println!("::notice::changelog: skipped (missing previous tag or source branch)");
        return Ok(0);
    }
    let ai = env("AI_CHANGELOG", "false");
    if !["true", "false"].contains(&ai.as_str()) {
        crate::error::bail!("ai_changelog must be 'true' or 'false'");
    }
    let repo = env("REPOSITORY", "");
    if !automation_application::refs::repository(&repo) {
        crate::error::bail!("Invalid changelog repository");
    }
    let token = env("GH_TOKEN", "");
    let http = crate::http::Github::new(&token)?;
    let response = http.request(
        "GET",
        &format!(
            "/repos/{repo}/compare/{}...{}?per_page=250",
            crate::http::segment(&previous),
            crate::http::segment(&branch)
        ),
        None,
    );
    let compare = match response {
        Ok(response) if response.status == 200 => response.body,
        _ => {
            println!(
                "::warning::changelog: GitHub Compare API failed; skipping changelog section."
            );
            return Ok(0);
        }
    };
    let commits = policy::commits(&compare)?;
    if commits.is_empty() {
        return Ok(0);
    }
    let mut body = policy::group_commits(&commits);
    if ai == "true" {
        let model = env("AI_MODEL", "auto");
        let model = if model == "auto" {
            env(
                "GITHUB_MODELS_MODEL_RELEASE_NOTES",
                &env("GITHUB_MODELS_MODEL", "openai/gpt-4o-mini"),
            )
        } else {
            model
        };
        let prompt = format!(
            "You are a release-notes editor. Group git commit subjects into Features, Fixes, Security, Performance, Refactoring, Documentation, Tests, CI / Build, Internal, Other. Output only Markdown; omit empty sections, never invent details, preserve subjects, end each bullet with its SHA in inline code. Skip release/version-bump/dependabot noise.\n\nCommits (sha\\tsubject):\n{}",
            commits
                .iter()
                .map(|(sha, subject)| format!("{sha}\t{subject}\n"))
                .collect::<String>()
        );
        let models = crate::http::Github::with_base("https://models.github.ai/", &token)?;
        let response=models.request("POST","/inference/chat/completions",Some(&json!({"model":model,"temperature":0.1,"messages":[
            {"role":"system","content":"You are a precise, factual release-notes editor. Output Markdown only."},{"role":"user","content":prompt}]})));
        let summary = response.ok().filter(|r| r.status == 200).and_then(|r| {
            r.body["choices"][0]["message"]["content"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
        if let Some(summary) = summary {
            let model = model.replace("--", "-").replace(['\n', '\r'], "");
            body = format!("<!-- ai-summary model={model} -->\n\n{summary}\n");
        } else {
            println!(
                "::warning::changelog: AI unavailable or empty; keeping deterministic conventional-commit grouping."
            );
        }
    }
    write(path, &policy::changelog(&previous, &commits, &body))?;
    Ok(0)
}
/// Stable legacy template-stage executable boundary. Full action validation
/// and changelog orchestration remain in the two published action commands.
pub fn template_only() -> crate::error::Result<u8> {
    let mut builtins = json!({});
    for (key, variable, required) in [
        ("release_name", "RELEASE_NAME", true),
        ("version", "VERSION", true),
        ("tag_name", "TAG_NAME", true),
        ("short_sha", "SHORT_SHA", true),
        ("commit_url", "COMMIT_URL", true),
        ("build_date", "BUILD_DATE", true),
        ("image_section", "IMAGE_SECTION", false),
        ("platforms_section", "PLATFORMS_SECTION", false),
        ("changelog_section", "CHANGELOG_SECTION", false),
    ] {
        let value = std::env::var(variable).ok();
        if required && value.is_none() {
            crate::error::bail!("Missing required template-stage value");
        }
        builtins[key] = json!(value.unwrap_or_default());
    }
    let template = std::fs::read_to_string(env("TEMPLATE_PATH", ""))?;
    let rendered = policy::template(&template, builtins, &env("EXTRA_CONTEXT", ""))?;
    std::fs::write(env("OUTPUT_PATH", ""), &rendered)?;
    println!(
        "Wrote {} bytes to release notes output.",
        rendered.chars().count()
    );
    Ok(0)
}
pub fn notes() -> crate::error::Result<u8> {
    let tag = env("TAG_NAME", "");
    let image = env("IMAGE_REF", "");
    let platforms = env("PLATFORMS", "");
    let path = env("OUTPUT_PATH", "/tmp/release-notes.md");
    if tag.is_empty() || tag.contains(['\n', '\r', '\t', ' ']) {
        return Err(
            PolicyError("tag_name is required and must not contain whitespace".into()).into(),
        );
    }
    if !image.is_empty()
        && !Regex::new(r"^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$")
            .unwrap()
            .is_match(&image)
    {
        crate::error::bail!("image_ref is not a valid image reference");
    }
    if !platforms.is_empty()
        && !Regex::new(r"^[a-z0-9]+/[a-z0-9]+(,[a-z0-9]+/[a-z0-9]+)*$")
            .unwrap()
            .is_match(&platforms)
    {
        crate::error::bail!("platforms must be comma-separated os/arch values");
    }
    if !Path::new(&path).is_absolute() {
        crate::error::bail!("output_path must be absolute");
    }
    let template = env("TEMPLATE_PATH_INPUT", &env("DEFAULT_TEMPLATE", ""));
    if template.contains("..") {
        crate::error::bail!("template_path must not contain '..'");
    }
    let template = std::fs::read_to_string(template)?;
    let version = env("VERSION_INPUT", tag.strip_prefix('v').unwrap_or(&tag));
    let sha = env("COMMIT_SHA", "");
    let changelog = std::fs::read_to_string(env("CHANGELOG_PATH", ""))
        .unwrap_or_default()
        .trim_end_matches('\n')
        .to_owned();
    let builtins = json!({"release_name":env("RELEASE_NAME_INPUT",&tag),"version":version,"tag_name":tag,"short_sha":sha.chars().take(12).collect::<String>(),
        "commit_url":format!("{}/{}/commit/{sha}",env("SERVER_URL","https://github.com"),env("REPOSITORY","")),
        "build_date":now(),"image_section":if image.is_empty(){String::new()}else{format!("### Docker images\n\n```bash\ndocker pull {image}:{version}\ndocker pull {image}:latest\n```")},
        "platforms_section":if platforms.is_empty(){String::new()}else{format!("### Supported architectures\n\n| Platform |\n| --- |\n{}",platforms.split(',').map(|p|format!("| `{p}` |")).collect::<Vec<_>>().join("\n"))},
        "changelog_section":changelog});
    let rendered = policy::template(&template, builtins, &env("EXTRA_CONTEXT", ""))?;
    write(&path, &rendered)?;
    output("body_path", &path, None)?;
    output(
        "prerelease",
        &Regex::new(r"^v?[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9.+-]+$")
            .unwrap()
            .is_match(&tag)
            .to_string(),
        None,
    )?;
    println!(
        "Wrote {} bytes to release notes output.",
        rendered.chars().count()
    );
    Ok(0)
}
