//! Use cases and ports; the CLI/UI and provider adapters depend inward.
pub mod admission;
pub mod balena_publication;
pub mod catalog;
pub mod config;
pub mod container_publication;
pub mod delivery_files;
pub mod fanout;
pub mod git_publication;
pub mod maintenance_pr;
pub mod nginx_validation;
pub mod provider_release;
pub mod refs;
pub mod release;
pub mod release_metadata;
pub mod remediation;
pub mod report;
pub mod resolver;
pub mod scanner_admission;
pub mod setup;
pub mod workflow_delivery;
pub mod workflow_metadata;
pub mod workflow_orchestration;
pub mod workflow_platform;
pub mod workflow_release;
pub mod workflow_runtime;

use automation_domain::PolicyError;
pub type Result<T> = std::result::Result<T, PolicyError>;

/// Explicit command forms: a shell is permitted only for configured, trusted
/// consumer validation hooks, never for a provider response or HTTP input.
pub enum Command {
    Argv(Vec<String>),
    TrustedHook(String),
}
pub struct CommandOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}
pub trait CommandRunner {
    fn run(&self, command: &Command, label: &str) -> Result<CommandOutput>;
}
pub trait Files {
    fn read(&self, path: &str) -> Result<String>;
    fn exists(&self, path: &str) -> bool;
    fn is_dir(&self, path: &str) -> bool;
}
pub struct HttpResponse {
    pub status: u16,
    pub body: serde_json::Value,
}
pub trait JsonHttp {
    fn request(
        &self,
        method: &str,
        path: &str,
        payload: Option<&serde_json::Value>,
    ) -> Result<HttpResponse>;
}

/// Python-compatible coercions are intentional frozen config behavior.
pub mod value {
    use serde_json::Value;
    pub fn truth(v: &Value) -> bool {
        match v {
            Value::Null => false,
            Value::Bool(v) => *v,
            Value::Number(v) => v.as_f64() != Some(0.0),
            Value::String(v) => !v.is_empty(),
            Value::Array(v) => !v.is_empty(),
            Value::Object(v) => !v.is_empty(),
        }
    }
    pub fn text(v: &Value) -> String {
        match v {
            Value::String(v) => v.clone(),
            Value::Null => "None".into(),
            Value::Bool(true) => "True".into(),
            Value::Bool(false) => "False".into(),
            Value::Array(v) => format!("[{}]", v.iter().map(repr).collect::<Vec<_>>().join(", ")),
            Value::Object(v) => format!(
                "{{{}}}",
                v.iter()
                    .map(|(k, v)| format!("{}: {}", repr(&Value::String(k.clone())), repr(v)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => v.to_string(),
        }
    }
    fn repr(v: &Value) -> String {
        if let Value::String(v) = v {
            format!(
                "'{}'",
                v.replace('\\', "\\\\")
                    .replace('\'', "\\'")
                    .replace('\n', "\\n")
                    .replace('\r', "\\r")
                    .replace('\t', "\\t")
            )
        } else {
            text(v)
        }
    }
    pub fn fallback(v: &Value, default: &str) -> String {
        if truth(v) { text(v) } else { default.into() }
    }
    pub fn integer(v: &Value, default: i64) -> i64 {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|v| v.trim().parse().ok()))
            .unwrap_or(default)
    }
}
