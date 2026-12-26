use crate::{Command, CommandRunner, Result};
use automation_domain::PolicyError;
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub struct Options {
    pub files: Vec<String>,
    pub message: String,
    pub name: String,
    pub email: String,
    pub attempts: u8,
    pub branch: String,
    pub dry_run: bool,
}
#[allow(clippy::too_many_arguments)]
pub fn options(
    files: &str,
    message: &str,
    name: &str,
    email: &str,
    retries: &str,
    branch: &str,
    fallback: &str,
    dry_run: &str,
) -> Result<Options> {
    for field in [message, name, email] {
        if field.is_empty() || field.contains(['\n', '\r']) {
            return Err(error(
                "Git author and commit message must be nonempty and single-line",
            ));
        }
    }
    let attempts = crate::scanner_admission::bounded_integer(retries, 1, 10)? as u8;
    let branch = if branch.is_empty() { fallback } else { branch };
    if branch.is_empty()
        || branch.starts_with(['-', '/'])
        || branch.starts_with("refs/")
        || branch.contains(['\n', '\r', ' ', '\t', ':', '?', '*', '[', '\\'])
        || branch.contains("..")
        || branch.contains("@{")
        || branch.ends_with(['.', '/'])
    {
        return Err(error("Invalid explicit or fallback target branch"));
    }
    let mut paths = Vec::new();
    for token in files
        .split('\n')
        .flat_map(|line| line.split([' ', '\t']))
        .filter(|v| !v.is_empty() && !v.starts_with('#'))
    {
        if token.starts_with(['/', ':'])
            || token.contains("..")
            || token.contains(['\n', '\r', '*', '?', '['])
        {
            return Err(error(
                "Git paths must be literal repository-relative nonescaping paths",
            ));
        }
        paths.push(token.into());
    }
    if paths.is_empty() {
        return Err(error("No paths selected for guarded git publication"));
    }
    Ok(Options {
        files: paths,
        message: message.into(),
        name: name.into(),
        email: email.into(),
        attempts,
        branch: branch.into(),
        dry_run: crate::delivery_files::boolean(dry_run)?,
    })
}
pub struct Publication {
    pub committed: bool,
    pub sha: String,
}
fn run(port: &impl CommandRunner, args: Vec<String>) -> Result<crate::CommandOutput> {
    port.run(&Command::Argv(args), "Guarded Git")
}
fn checked(port: &impl CommandRunner, args: Vec<String>) -> Result<crate::CommandOutput> {
    let result = run(port, args)?;
    if !result.success {
        return Err(error("Guarded Git operation failed; inspect before retry"));
    }
    Ok(result)
}
fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).into()).collect()
}
fn head(port: &impl CommandRunner) -> Result<String> {
    let s = checked(port, argv(&["git", "rev-parse", "HEAD"]))?
        .stdout
        .trim()
        .to_owned();
    if !regex::Regex::new(r"^[0-9a-f]{40,64}$")
        .unwrap()
        .is_match(&s)
    {
        return Err(error("Current commit SHA is Not Assessed"));
    }
    Ok(s)
}
pub fn publish(port: &impl CommandRunner, o: &Options) -> Result<Publication> {
    checked(
        port,
        vec![
            "git".into(),
            "config".into(),
            "user.name".into(),
            o.name.clone(),
        ],
    )?;
    checked(
        port,
        vec![
            "git".into(),
            "config".into(),
            "user.email".into(),
            o.email.clone(),
        ],
    )?;
    let mut add = argv(&["git", "--literal-pathspecs", "add", "--"]);
    add.extend(o.files.clone());
    checked(port, add)?;
    let diff = run(port, argv(&["git", "diff", "--cached", "--quiet"]))?;
    if diff.success {
        return Ok(Publication {
            committed: false,
            sha: String::new(),
        });
    }
    if diff.exit_code != Some(1) {
        return Err(error(
            "Staged Git diff is Not Assessed; no commit attempted",
        ));
    }
    if o.dry_run {
        checked(port, argv(&["git", "diff", "--cached", "--stat"]))?;
        let mut reset = argv(&["git", "reset", "--quiet", "HEAD", "--"]);
        reset.extend(o.files.clone());
        checked(port, reset)?;
        return Ok(Publication {
            committed: false,
            sha: String::new(),
        });
    }
    checked(
        port,
        vec![
            "git".into(),
            "commit".into(),
            "-m".into(),
            o.message.clone(),
        ],
    )?;
    let mut sha = head(port)?;
    for attempt in 1..=o.attempts {
        if run(
            port,
            vec![
                "git".into(),
                "push".into(),
                "origin".into(),
                format!("HEAD:{}", o.branch),
            ],
        )?
        .success
        {
            return Ok(Publication {
                committed: true,
                sha,
            });
        }
        if attempt < o.attempts {
            checked(
                port,
                vec![
                    "git".into(),
                    "pull".into(),
                    "--rebase".into(),
                    "--autostash".into(),
                    "origin".into(),
                    o.branch.clone(),
                ],
            )?;
            sha = head(port)?;
        }
    }
    Err(error(
        "Git push budget exhausted; remote acknowledgment Not Assessed",
    ))
}
