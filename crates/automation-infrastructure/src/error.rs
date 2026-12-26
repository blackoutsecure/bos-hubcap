//! Typed reusable-adapter failures. Neither Debug nor source chains retain
//! provider responses, URLs, credentials, subprocess output or parser snippets.
pub type Result<T> = std::result::Result<T, AdapterError>;

#[derive(thiserror::Error)]
pub enum AdapterError {
    #[error("{0}")]
    Policy(automation_domain::PolicyError),
    #[error("{0}")]
    Operation(String),
    #[error(
        "Filesystem or process I/O failed; inspect the operation without publishing private contents"
    )]
    Io,
    #[error("Structured JSON is invalid; input contents are not included")]
    Json,
    #[error("Provider transport failed; outcome may be unknown; inspect before retry")]
    Transport,
    #[error("Invalid URL or URL resolution; private URL contents are not included")]
    Url,
    #[error("Invalid scoped filesystem pattern")]
    Pattern,
    #[error("Filesystem path does not belong to the approved scope")]
    Scope,
    #[error("Encoded boundary data is invalid; private contents are not included")]
    Encoding,
    #[error("Private temporary-file persistence failed")]
    Persistence,
    #[error("Invalid executable search-path configuration")]
    SearchPath,
    #[error("Background adapter operation failed; outcome may be unknown")]
    Task,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterErrorKind {
    Policy,
    Operation,
    Io,
    Json,
    Transport,
    Url,
    Pattern,
    Scope,
    Encoding,
    Persistence,
    SearchPath,
    Task,
}
impl AdapterError {
    pub fn kind(&self) -> AdapterErrorKind {
        match self {
            Self::Policy(_) => AdapterErrorKind::Policy,
            Self::Operation(_) => AdapterErrorKind::Operation,
            Self::Io => AdapterErrorKind::Io,
            Self::Json => AdapterErrorKind::Json,
            Self::Transport => AdapterErrorKind::Transport,
            Self::Url => AdapterErrorKind::Url,
            Self::Pattern => AdapterErrorKind::Pattern,
            Self::Scope => AdapterErrorKind::Scope,
            Self::Encoding => AdapterErrorKind::Encoding,
            Self::Persistence => AdapterErrorKind::Persistence,
            Self::SearchPath => AdapterErrorKind::SearchPath,
            Self::Task => AdapterErrorKind::Task,
        }
    }
}
impl std::fmt::Debug for AdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdapterError")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}
impl From<automation_domain::PolicyError> for AdapterError {
    fn from(error: automation_domain::PolicyError) -> Self {
        Self::Policy(error)
    }
}
macro_rules! safe_conversion {
    ($source:ty,$variant:ident) => {
        impl From<$source> for AdapterError {
            fn from(_: $source) -> Self {
                Self::$variant
            }
        }
    };
}
safe_conversion!(std::io::Error, Io);
safe_conversion!(serde_json::Error, Json);
safe_conversion!(reqwest::Error, Transport);
safe_conversion!(url::ParseError, Url);
safe_conversion!(globset::Error, Pattern);
safe_conversion!(std::path::StripPrefixError, Scope);
safe_conversion!(base64::DecodeError, Encoding);
safe_conversion!(tempfile::PersistError, Persistence);
safe_conversion!(tempfile::PathPersistError, Persistence);
safe_conversion!(std::env::JoinPathsError, SearchPath);
safe_conversion!(tokio::task::JoinError, Task);

/// Only safe, already-redacted operation diagnostics belong in this variant.
#[macro_export]
macro_rules! adapter_error { ($($arg:tt)*) => { $crate::error::AdapterError::Operation(format!($($arg)*)) }; }
#[macro_export]
macro_rules! adapter_bail { ($($arg:tt)*) => { return Err($crate::adapter_error!($($arg)*)) }; }
pub use crate::{adapter_bail as bail, adapter_error as message};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn typed_errors_never_retain_raw_io_parser_debug_or_chains() {
        use std::error::Error;
        let secret = "synthetic-private-diagnostic";
        let io = AdapterError::from(std::io::Error::other(secret));
        assert_eq!(io.kind(), AdapterErrorKind::Io);
        assert!(!io.to_string().contains(secret));
        assert!(!format!("{io:?}").contains(secret));
        assert!(io.source().is_none());
        let json = AdapterError::from(
            serde_json::from_str::<serde_json::Value>(&format!("{{\"{secret}\":invalid}}"))
                .unwrap_err(),
        );
        assert_eq!(json.kind(), AdapterErrorKind::Json);
        assert!(!json.to_string().contains(secret));
        assert!(json.source().is_none());
        let policy = AdapterError::Policy(automation_domain::PolicyError(secret.into()));
        assert!(!format!("{policy:?}").contains(secret));
        assert!(policy.source().is_none());
    }
}
