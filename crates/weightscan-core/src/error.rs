use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP request error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("HTTP status {status} from {url}: {body}")]
    HttpStatus {
        status: u16,
        url: String,
        body: String,
    },

    #[error("Remote server does not support HTTP Range requests for {url}")]
    RangeUnsupported { url: String },

    #[error("Invalid target '{target}': {reason}")]
    InvalidTarget { target: String, reason: String },

    #[error("Parse error ({format}): {message}")]
    Parse { format: String, message: String },

    #[error("Header size exceeded limit ({actual} > {limit} bytes)")]
    HeaderTooLarge { actual: u64, limit: u64 },

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("Template error: {0}")]
    Template(String),

    #[error("Remediation error: {0}")]
    Remediation(String),

    #[error("Policy violation: {0}")]
    Policy(String),

    #[error("External command '{cmd}' failed: {message}")]
    ExternalCommand { cmd: String, message: String },
}
