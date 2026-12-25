use super::{Error, Result};
use serde_json::{json, Value};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

/// A transport returns the complete JSON-RPC envelope, retaining request/response correlation.
pub trait RpcTransport: Send + Sync {
    fn send(&self, request: &Value) -> Result<Value>;
}
pub struct HttpTransport {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    max_response_bytes: u64,
    headers: reqwest::header::HeaderMap,
}
pub(crate) fn blocking_http_client() -> reqwest::blocking::ClientBuilder {
    let client = reqwest::blocking::Client::builder();
    #[cfg(target_os = "android")]
    let client = client.tls_certs_only(
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|cert| reqwest::Certificate::from_der(cert.as_ref()).ok()),
    );
    client
}

impl HttpTransport {
    pub fn new(endpoint: &str) -> Result<Self> {
        let endpoint =
            reqwest::Url::parse(endpoint).map_err(|e| Error::Transport(e.to_string()))?;
        if !["http", "https"].contains(&endpoint.scheme())
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(Error::Invalid("invalid RPC URL"));
        }
        let client = reqwest::Client::builder();
        #[cfg(target_os = "android")]
        let client = client.tls_certs_only(
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .filter_map(|cert| reqwest::Certificate::from_der(cert.as_ref()).ok()),
        );
        let client = client
            .connect_timeout(Duration::from_secs(3))
            .read_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::Transport(e.to_string()))?;
        Ok(Self {
            client,
            endpoint,
            max_response_bytes: 32 << 20,
            headers: reqwest::header::HeaderMap::new(),
        })
    }
    /// Lower the transport response bound for services with smaller envelopes.
    pub fn with_response_limit(mut self, bytes: u64) -> Result<Self> {
        if bytes == 0 || bytes > self.max_response_bytes {
            return Err(Error::Invalid("invalid response bound"));
        }
        self.max_response_bytes = bytes;
        Ok(self)
    }
    pub fn with_headers(mut self, headers: reqwest::header::HeaderMap) -> Self {
        self.headers = headers;
        self
    }
    pub fn protocol(endpoint: &str, chain_id: u64) -> Result<Self> {
        if chain_id == 0 {
            return Err(Error::Invalid("zero chain id"));
        }
        let mut transport = Self::new(endpoint)?;
        let path = transport.endpoint.path().trim_end_matches('/');
        let target = format!("/v1/chains/{chain_id}");
        let path = if path.ends_with("/v1") {
            format!("{path}/chains/{chain_id}")
        } else if path.ends_with(&target) {
            path.to_owned()
        } else {
            return Err(Error::Invalid("Protocol RPC endpoint chain mismatch"));
        };
        transport.endpoint.set_path(&path);
        Ok(transport)
    }
}
impl RpcTransport for HttpTransport {
    fn send(&self, request: &Value) -> Result<Value> {
        self.execute(self.client.post(self.endpoint.clone()).json(request))
    }
}
impl HttpTransport {
    // A shared executor keeps connections pooled across blocking wallet calls.
    fn execute(&self, request: reqwest::RequestBuilder) -> Result<Value> {
        static RUNTIME: std::sync::OnceLock<std::io::Result<tokio::runtime::Runtime>> =
            std::sync::OnceLock::new();
        let runtime = RUNTIME
            .get_or_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
            })
            .as_ref()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let limit = self.max_response_bytes;
        let request = request.headers(self.headers.clone());
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        runtime.spawn(async move {
            let _ = tx.send(Self::download(request, limit).await);
        });
        let bytes = rx
            .recv()
            .map_err(|_| Error::Transport("RPC worker stopped".into()))??;
        serde_json::from_slice(&bytes).map_err(Error::ResponseJson)
    }

    async fn download(request: reqwest::RequestBuilder, limit: u64) -> Result<Vec<u8>> {
        let mut response = tokio::time::timeout(Duration::from_secs(10), request.send())
            .await
            .map_err(|_| Error::Transport("RPC timeout waiting for response headers".into()))?
            .map_err(|error| match (error.is_connect(), error.is_timeout()) {
                (true, true) => Error::ConnectTimeout(error),
                (_, true) => Error::ResponseHeadersTimeout(error),
                _ => Error::Request(error),
            })?;
        if !response.status().is_success() {
            return Err(Error::Http {
                status: response.status().as_u16(),
                retry_after: response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
            });
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            if e.is_timeout() {
                Error::ResponseBodyTimeout(std::io::Error::new(std::io::ErrorKind::TimedOut, e))
            } else {
                Error::ResponseBody(std::io::Error::other(e))
            }
        })? {
            if chunk.len() as u64 > limit.saturating_sub(bytes.len() as u64) {
                return Err(Error::Invalid("RPC response too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}
pub(super) const MAX_BATCH_CALLS: usize = 20;

pub struct JsonRpc<T> {
    pub transport: T,
    sequence: AtomicU64,
}
impl<T: RpcTransport> JsonRpc<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            sequence: AtomicU64::new(0),
        }
    }
    /// Send a bounded JSON-RPC batch and restore request order after validating every envelope.
    /// A partial, duplicate, unknown or errored response rejects the complete batch.
    pub fn batch(&self, requests: &[(&str, Value)]) -> Result<Vec<Value>> {
        if requests.is_empty() || requests.len() > MAX_BATCH_CALLS {
            return Err(Error::Invalid("JSON-RPC batch must contain 1..20 requests"));
        }
        let mut ids = Vec::with_capacity(requests.len());
        let mut envelopes = Vec::with_capacity(requests.len());
        for (method, params) in requests {
            let id = self
                .sequence
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
                .map_err(|_| Error::Invalid("request id exhausted"))?
                + 1;
            ids.push(id);
            envelopes.push(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}));
        }
        let response = self.transport.send(&Value::Array(envelopes))?;
        let rows = response
            .as_array()
            .filter(|v| v.len() == ids.len())
            .ok_or(Error::Invalid("JSON-RPC batch response count mismatch"))?;
        let mut ordered = std::collections::BTreeMap::new();
        for row in rows {
            let id = row["id"]
                .as_u64()
                .ok_or(Error::Invalid("JSON-RPC batch id missing"))?;
            if row["jsonrpc"] != "2.0" || !ids.contains(&id) || ordered.contains_key(&id) {
                return Err(Error::Invalid(
                    "JSON-RPC batch response correlation mismatch",
                ));
            }
            // Use the single-call parser so valid remote errors retain retry codes/data.
            // Failed or malformed batches never fall back to unchecked single requests.
            let result = Self::response_result(row)?;
            ordered.insert(id, result);
        }
        ids.into_iter()
            .map(|id| {
                ordered
                    .remove(&id)
                    .ok_or(Error::Invalid("missing JSON-RPC batch member"))
            })
            .collect()
    }
    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let id = self
            .sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .map_err(|_| Error::Invalid("request id exhausted"))?
            + 1;
        let response = self
            .transport
            .send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        if !response.is_object()
            || response["jsonrpc"] != "2.0"
            || response["id"].as_u64() != Some(id)
        {
            return Err(Error::Invalid("JSON-RPC response envelope mismatch"));
        }
        Self::response_result(&response)
    }
    fn response_result(response: &Value) -> Result<Value> {
        if response.get("error").is_some() && response.get("result").is_some() {
            return Err(Error::Invalid("ambiguous JSON-RPC response"));
        }
        if let Some(error) = response.get("error") {
            let code = error["code"]
                .as_i64()
                .ok_or(Error::Invalid("invalid RPC error"))?;
            let message = error["message"]
                .as_str()
                .ok_or(Error::Invalid("invalid RPC error"))?
                .to_owned();
            return Err(Error::Remote {
                code,
                message,
                data: error.get("data").cloned(),
            });
        }
        response
            .get("result")
            .cloned()
            .ok_or(Error::Invalid("missing JSON-RPC result"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredChain {
    pub chain_id: u64,
    pub protocol_version: String,
    pub rpc_path: String,
    pub rpc_url: String,
}
impl HttpTransport {
    /// Discover chain endpoints from the service /v1 HTTP resource, preserving the origin.
    pub fn discover_chains(&self) -> Result<Vec<DiscoveredChain>> {
        if !self.endpoint.path().trim_end_matches('/').ends_with("/v1") {
            return Err(Error::Invalid("chain discovery requires service /v1 URL"));
        }
        let value = self.execute(self.client.get(self.endpoint.clone()))?;
        if value["apiVersion"] != "v1" {
            return Err(Error::Invalid("unsupported service version"));
        }
        let mut seen = std::collections::HashSet::new();
        value["chains"]
            .as_array()
            .ok_or(Error::Invalid("chain list required"))?
            .iter()
            .map(|row| {
                let text = row["chainId"]
                    .as_str()
                    .ok_or(Error::Invalid("chain id required"))?;
                let chain_id = super::uint(&Value::String(text.into()), 64)?;
                let rpc_path = format!("/v1/chains/{chain_id}");
                if chain_id == 0
                    || !seen.insert(chain_id)
                    || row["protocolVersion"] != "1"
                    || row["rpcPath"] != rpc_path
                {
                    return Err(Error::Invalid("invalid chain discovery entry"));
                }
                let mut endpoint = self.endpoint.clone();
                endpoint.set_path(&format!(
                    "{}/chains/{chain_id}",
                    endpoint.path().trim_end_matches('/')
                ));
                Ok(DiscoveredChain {
                    chain_id,
                    protocol_version: "1".into(),
                    rpc_path,
                    rpc_url: endpoint.to_string(),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod transport_error_tests {
    use super::*;
    use std::{
        error::Error as _,
        io::{self, BufRead, BufReader, Read, Write},
        net::TcpListener,
        thread,
    };

    fn read_http_request(reader: impl Read) -> io::Result<()> {
        let mut reader = BufReader::new(reader);
        let mut content_length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value
                        .trim()
                        .parse::<usize>()
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                }
            }
        }
        let mut body = vec![0; content_length];
        reader.read_exact(&mut body)
    }

    #[test]
    fn reads_fragmented_http_request_and_rejects_truncation() {
        struct Fragmented<'a>(&'a [u8]);
        impl Read for Fragmented<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                let length = output.len().min(3);
                self.0.read(&mut output[..length])
            }
        }
        let request = b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\ntest";
        read_http_request(Fragmented(request)).unwrap();
        for truncated in [&request[..20], &request[..request.len() - 1]] {
            assert_eq!(
                read_http_request(Fragmented(truncated)).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof,
            );
        }
    }

    fn simulate(
        scheme: &str,
        response: &'static [u8],
        connect: Duration,
        total: Duration,
    ) -> Error {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("{scheme}://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            if !response.is_empty() {
                read_http_request(&mut stream).unwrap();
                stream.write_all(response).unwrap();
            }
            thread::sleep(Duration::from_millis(750));
        });
        let mut transport = HttpTransport::new(&endpoint).unwrap();
        transport.client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(connect)
            .timeout(total)
            .build()
            .unwrap();
        let error = transport
            .send(&json!({"method":"invisi_getStatus"}))
            .unwrap_err();
        server.join().unwrap();
        error
    }

    #[test]
    fn connected_download_can_exceed_the_connect_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_http_request(&mut stream).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[")
                .unwrap();
            thread::sleep(Duration::from_millis(3200));
            stream.write_all(b"]").unwrap();
        });
        let rpc = HttpTransport::new(&endpoint).unwrap();
        assert_eq!(
            rpc.send(&json!({"method":"invisi_getEvents"})).unwrap(),
            json!([])
        );
        server.join().unwrap();
    }

    #[test]
    fn classifies_tls_handshake_timeout() {
        let error = simulate(
            "https",
            b"",
            Duration::from_millis(150),
            Duration::from_secs(2),
        );
        assert!(matches!(error, Error::ConnectTimeout(_)), "{error:?}");
        assert!(error.source().is_some());
    }

    #[test]
    fn classifies_response_body_timeout() {
        let error = simulate(
            "http",
            b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{",
            Duration::from_secs(1),
            Duration::from_millis(300),
        );
        assert!(matches!(error, Error::ResponseBodyTimeout(_)), "{error:?}");
        assert!(error.source().is_some());
    }

    #[test]
    fn preserves_retry_after_on_rate_limit() {
        let error = simulate(
            "http",
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nRetry-After: 7\r\n\r\n",
            Duration::from_secs(1),
            Duration::from_secs(2),
        );
        assert!(
            matches!(error, Error::Http { status: 429, retry_after: Some(value) } if value == "7")
        );
    }
}
