//! Versioned indexed RPC with independent Ethereum or explicitly trusted service reads.
//! Indexed records are never proof of ownership.
mod broadcaster_discovery;
mod client;
mod events;
pub use events::*;
mod finality;
mod note_confirmation;
pub use finality::*;
pub use invisi_sdk_protocol::finality::*;
pub use note_confirmation::*;
mod trusted_provider;
pub use trusted_provider::*;
mod transport;
mod types;
pub use client::*;
pub use transport::*;
pub use types::*;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("native finality tag unsupported")]
    FinalityUnsupported,
    #[error("inconsistent native finality")]
    FinalityInconsistent,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("transport: {0}")]
    Transport(String),
    #[error("RPC connection timeout")]
    ConnectTimeout(#[source] reqwest::Error),
    #[error("RPC timeout waiting for response headers")]
    ResponseHeadersTimeout(#[source] reqwest::Error),
    #[error("RPC response body read timeout")]
    ResponseBodyTimeout(#[source] std::io::Error),
    #[error("RPC request failed: {0}")]
    Request(#[source] reqwest::Error),
    #[error("RPC response body read failed: {0}")]
    ResponseBody(#[source] std::io::Error),
    #[error("RPC response JSON decode failed: {0}")]
    ResponseJson(#[source] serde_json::Error),
    #[error("HTTP {status}")]
    Http {
        status: u16,
        retry_after: Option<String>,
    },
    #[error("RPC {code}: {message}")]
    Remote {
        code: i64,
        message: String,
        data: Option<serde_json::Value>,
    },
}
impl From<invisi_sdk_protocol::Error> for Error {
    fn from(value: invisi_sdk_protocol::Error) -> Self {
        match value {
            invisi_sdk_protocol::Error::Invalid(message) => Self::Invalid(message),
        }
    }
}
pub type Result<T> = std::result::Result<T, Error>;
