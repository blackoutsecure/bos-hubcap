//! Filesystem, process and provider boundaries. No provider values are Debug.
pub mod admission;
pub mod balena_publication;
pub mod container_git;
pub mod delivery_files;
pub mod error;
pub mod fanout;
pub mod http;
pub mod maintenance;
pub mod org_setup;
pub mod provider_release;
pub mod release_metadata;
pub mod remediation;
pub mod report;
pub mod setup_server;
pub mod workflow_delivery;
pub mod workflow_metadata;
pub mod workflow_orchestration;
pub mod workflow_platform;
pub mod workflow_runtime;
pub mod yaml;
use automation_application::{Command, CommandOutput, CommandRunner, Files, Result};
use automation_domain::PolicyError;
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
    time::{Duration, Instant},
};

pub struct Workspace(pub PathBuf);
impl Files for Workspace {
    fn read(&self, path: &str) -> Result<String> {
        fs::read_to_string(self.0.join(path))
            .map_err(|_| PolicyError(format!("Unable to read {path}")))
    }
    fn exists(&self, path: &str) -> bool {
        self.0.join(path).exists()
    }
    fn is_dir(&self, path: &str) -> bool {
        self.0.join(path).is_dir()
    }
}
impl CommandRunner for Workspace {
    fn run(&self, command: &Command, label: &str) -> Result<CommandOutput> {
        let mut process = match command {
            Command::Argv(args) => {
                let (program, rest) = args
                    .split_first()
                    .ok_or_else(|| PolicyError("Empty command".into()))?;
                let mut p = Process::new(program);
                p.args(rest);
                p
            }
            Command::TrustedHook(script) => {
                let mut p = Process::new("/bin/bash");
                p.args(["-c", script]);
                p
            }
        };
        if matches!(command, Command::Argv(args) if args.first().is_some_and(|s| s=="cargo"))
            || matches!(
                label,
                "Node validation"
                    | "Python validation"
                    | "Rust validation"
                    | "Repository-specific validation"
                    | "Artifact integrity"
                    | "Upstream version read"
            )
        {
            // A trusted candidate may still run dependency build scripts or a
            // hook that invokes Cargo. Scrub provider/backend credentials for
            // every validation command, not only a direct Cargo argv.
            process.env_clear();
            for name in [
                "PATH",
                "HOME",
                "TMPDIR",
                "SYSTEMROOT",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "CI",
                "LANG",
                "LC_ALL",
                "NODE_AUTH_TOKEN",
                "NPM_TOKEN",
                "NPM_CONFIG_USERCONFIG",
                "PIP_INDEX_URL",
                "PIP_EXTRA_INDEX_URL",
                "GITHUB_WORKSPACE",
                "GITHUB_REPOSITORY",
                "GITHUB_SHA",
                "GITHUB_REF",
                "GITHUB_REF_NAME",
                "GITHUB_RUN_ID",
                "GITHUB_SERVER_URL",
                "GITHUB_OUTPUT",
                "GITHUB_STEP_SUMMARY",
                "BOS_CHROMIUM_EXECUTABLE",
                "BOS_PLAYWRIGHT_MODULE",
            ] {
                if let Ok(value) = std::env::var(name) {
                    process.env(name, value);
                }
            }
        }
        capture(
            process.current_dir(&self.0),
            label,
            Duration::from_secs(600),
            None,
        )
    }
}

/// Private, bounded process capture. Do not print argv, environment or raw
/// subprocess errors. Keeping stdout separate is essential for JSON/git readers.
pub fn capture(
    process: &mut Process,
    label: &str,
    timeout: Duration,
    input: Option<Vec<u8>>,
) -> Result<CommandOutput> {
    let fail = || {
        PolicyError(format!(
            "Unable to execute {label}; inspect the bounded operation"
        ))
    };
    let mut stdout = tempfile::tempfile().map_err(|_| fail())?;
    let mut stderr = tempfile::tempfile().map_err(|_| fail())?;
    process
        .stdout(Stdio::from(stdout.try_clone().map_err(|_| fail())?))
        .stderr(Stdio::from(stderr.try_clone().map_err(|_| fail())?))
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = process.spawn().map_err(|_| fail())?;
    let writer = if let Some(input) = input {
        let stdin = child.stdin.take();
        Some(std::thread::spawn(move || {
            if let Some(mut stdin) = stdin {
                stdin.write_all(&input)
            } else {
                Err(std::io::Error::other("stdin unavailable"))
            }
        }))
    } else {
        None
    };
    let started = Instant::now();
    let mut exceeded = false;
    let status = loop {
        if started.elapsed() > timeout
            || stdout.metadata().map_err(|_| fail())?.len() > 8 * 1024 * 1024
            || stderr.metadata().map_err(|_| fail())?.len() > 2 * 1024 * 1024
        {
            exceeded = true;
            let _ = child.kill();
            break child.wait().map_err(|_| fail())?;
        }

        if let Some(status) = child.try_wait().map_err(|_| fail())? {
            break status;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if let Some(writer) = writer {
        writer.join().map_err(|_| fail())?.map_err(|_| fail())?;
    }
    if exceeded {
        return Err(PolicyError(format!(
            "{label} exceeded its time/output budget; outcome may be unknown"
        )));
    }
    stdout.seek(SeekFrom::Start(0)).map_err(|_| fail())?;
    stderr.seek(SeekFrom::Start(0)).map_err(|_| fail())?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    stdout
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut out)
        .map_err(|_| fail())?;
    stderr
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut err)
        .map_err(|_| fail())?;
    if out.len() > 8 * 1024 * 1024 || err.len() > 2 * 1024 * 1024 {
        return Err(PolicyError(format!("{label} exceeded its output budget")));
    }
    Ok(CommandOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}
/// Credential-tool capture never touches disk, including diagnostics. It has
/// much smaller stream limits than consumer build output and a short deadline.
pub fn capture_sensitive(
    process: &mut Process,
    timeout: Duration,
    input: Option<Vec<u8>>,
) -> Result<CommandOutput> {
    let fail = || {
        PolicyError(
            "Credential-tool operation failed or outcome is unknown; inspect before retry".into(),
        )
    };
    process
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = process.spawn().map_err(|_| fail())?;
    let stdout = child.stdout.take().ok_or_else(fail)?;
    let stderr = child.stderr.take().ok_or_else(fail)?;
    let read = |stream: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stream.take(65537).read_to_end(&mut bytes).map(|_| bytes)
        })
    };
    let out = read(Box::new(stdout));
    let err = read(Box::new(stderr));
    let writer = if let Some(input) = input {
        let stdin = child.stdin.take();
        Some(std::thread::spawn(move || {
            stdin
                .ok_or_else(|| std::io::Error::other("stdin unavailable"))
                .and_then(|mut s| s.write_all(&input))
        }))
    } else {
        None
    };
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if start.elapsed() > timeout {
            timed_out = true;
            let _ = child.kill();
            break child.wait().map_err(|_| fail())?;
        }
        if let Some(status) = child.try_wait().map_err(|_| fail())? {
            break status;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if let Some(writer) = writer {
        writer.join().map_err(|_| fail())?.map_err(|_| fail())?;
    }
    let out = out.join().map_err(|_| fail())?.map_err(|_| fail())?;
    let err = err.join().map_err(|_| fail())?.map_err(|_| fail())?;
    if timed_out || out.len() > 65536 || err.len() > 65536 {
        return Err(fail());
    }
    Ok(CommandOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}
pub fn env(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.into())
}
pub fn sha256_file(path: &Path) -> crate::error::Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut bytes = [0u8; 65536];
    loop {
        let n = file.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        digest.update(&bytes[..n]);
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}
/// Merge tool output in actual pipe order, in memory only. Provider diagnostics
/// may contain credentials, so callers must redact before publishing any text.
pub fn capture_merged(
    process: &mut Process,
    label: &str,
    timeout: Duration,
    limit: usize,
) -> Result<CommandOutput> {
    let fail = || {
        PolicyError(format!(
            "{label} failed or its outcome is unknown; inspect before retry"
        ))
    };
    let (reader, writer) = std::io::pipe().map_err(|_| fail())?;
    process
        .stdout(Stdio::from(writer.try_clone().map_err(|_| fail())?))
        .stderr(Stdio::from(writer))
        .stdin(Stdio::null());
    let mut child = process.spawn().map_err(|_| fail())?;
    // Drop Command-owned pipe handles before joining the reader.
    process.stdout(Stdio::null()).stderr(Stdio::null());
    let out = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        reader
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let start = Instant::now();
    let mut timeout_hit = false;
    let status = loop {
        if start.elapsed() > timeout {
            timeout_hit = true;
            let _ = child.kill();
            break child.wait().map_err(|_| fail())?;
        }
        if let Some(status) = child.try_wait().map_err(|_| fail())? {
            break status;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let out = out.join().map_err(|_| fail())?.map_err(|_| fail())?;
    if timeout_hit || out.len() > limit {
        return Err(fail());
    }
    Ok(CommandOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::new(),
    })
}
pub fn flag(name: &str, default: bool) -> bool {
    env(name, if default { "true" } else { "false" }).eq_ignore_ascii_case("true")
}
pub fn write(path: impl AsRef<Path>, data: &str) -> crate::error::Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, data)?;
    Ok(())
}
pub fn append(path: &str, data: &str) -> crate::error::Result<()> {
    fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)?
        .write_all(data.as_bytes())?;
    Ok(())
}
pub fn output(key: &str, value: &str, delimiter: Option<&str>) -> crate::error::Result<()> {
    if key.contains(['\n', '\r', '=']) {
        crate::error::bail!("Invalid output key");
    }
    let path = env("GITHUB_OUTPUT", "");
    if path.is_empty() {
        return Ok(());
    }
    if let Some(delimiter) = delimiter {
        if value.lines().any(|line| line == delimiter) {
            crate::error::bail!("Output delimiter collision");
        }
        append(
            &path,
            &format!("{key}<<{delimiter}\n{value}\n{delimiter}\n"),
        )
    } else {
        if value.contains(['\n', '\r']) {
            crate::error::bail!("Output value must be single-line");
        }
        append(&path, &format!("{key}={value}\n"))
    }
}
