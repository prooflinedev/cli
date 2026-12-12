//! A serial stdio adapter for this console's JSON-only, stateless MCP server.

use secrecy::SecretString;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, Stdin, Stdout};
use uuid::Uuid;

use crate::api::{Http, McpHttpError};
use crate::credentials::{Credential, McpSignIn};

/// The largest input line the bridge accepts. The server's tool schemas allow
/// strings of up to 65,536 characters (`review_rule.create`'s `ast_rule`), and
/// JSON can spell each one as a six-byte `\uXXXX` escape, so 1 MiB holds any
/// call they accept with room for the envelope.
const FRAME_LIMIT: usize = 1024 * 1024;
const PROTOCOL: &str = "2025-11-25";

#[derive(Debug, thiserror::Error)]
pub(crate) enum McpError {
    #[error(transparent)]
    Http(#[from] McpHttpError),
    #[error("MCP input exceeds {FRAME_LIMIT} bytes")]
    TooLarge,
    #[error("MCP input is not UTF-8")]
    Utf8,
    #[error("MCP input ended before its newline delimiter")]
    Incomplete,
    #[error("MCP input could not be read")]
    Input,
    #[error("MCP input is not valid JSON")]
    Parse,
    #[error("MCP input is not a JSON-RPC 2.0 request or notification")]
    Envelope,
    #[error("MCP requires initialize followed by notifications/initialized before other messages")]
    Lifecycle,
    #[error("the MCP server offered an unsupported protocol version")]
    Version,
    #[error("the MCP server sent an invalid or uncorrelated JSON-RPC response")]
    Response,
    #[error("MCP organization_id must match the selected organization (--org or stored sign-in)")]
    Organization,
    #[error("MCP output could not be written")]
    Output,
    /// The bridge's credential got HTTP 401; the text names the step that
    /// replaces it, and never the token or the server's answer.
    #[error("{0}")]
    SignIn(String),
}

impl McpError {
    fn code(&self) -> i32 {
        match self {
            Self::Utf8 | Self::Parse => -32700,
            Self::TooLarge | Self::Incomplete | Self::Envelope | Self::Organization => -32600,
            Self::Http(_)
            | Self::SignIn(_)
            | Self::Input
            | Self::Lifecycle
            | Self::Version
            | Self::Response
            | Self::Output => -32000,
        }
    }

    fn category(&self) -> &'static str {
        match self {
            Self::Http(error) => error.category(),
            Self::SignIn(_) => "http",
            Self::TooLarge | Self::Utf8 | Self::Incomplete | Self::Input | Self::Organization => {
                "input"
            }
            Self::Parse | Self::Envelope => "jsonrpc",
            Self::Lifecycle | Self::Version => "lifecycle",
            Self::Response => "response",
            Self::Output => "output",
        }
    }

    fn response(&self, id: Option<&RequestId>) -> Value {
        let mut data = json!({"category": self.category()});
        match self {
            Self::Http(McpHttpError::Http(status)) => data["http_status"] = json!(status),
            Self::SignIn(_) => data["http_status"] = json!(401),
            _ => {}
        }
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": self.code(), "message": self.to_string(), "data": data}
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum RequestId {
    Number(i64),
    Text(String),
}

#[derive(Debug)]
struct Envelope(Value);

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EnvelopeVisitor;

        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = Envelope;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("one JSON-RPC object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if matches!(key.as_str(), "jsonrpc" | "id" | "result" | "error")
                        && object.contains_key(&key)
                    {
                        return Err(A::Error::custom("duplicate JSON-RPC envelope field"));
                    }
                    // Only reserved envelope fields need uniqueness here.
                    // Tool results remain opaque JSON, without a local schema.
                    object.insert(key, map.next_value::<Value>()?);
                }
                Ok(Envelope(Value::Object(object)))
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

impl RequestId {
    fn matches(&self, value: &Value) -> bool {
        match self {
            Self::Number(number) => value.as_i64() == Some(*number),
            Self::Text(text) => value.as_str() == Some(text.as_str()),
        }
    }
}

#[derive(Debug)]
struct Message {
    id: Option<RequestId>,
    method: String,
}

impl Message {
    fn parse(frame: &[u8]) -> Result<Self, McpError> {
        let text = std::str::from_utf8(frame).map_err(|_| McpError::Utf8)?;
        let value = serde_json::from_str::<Envelope>(text)
            .map_err(|error| {
                if error.is_data() {
                    McpError::Envelope
                } else {
                    McpError::Parse
                }
            })?
            .0;
        let object = value.as_object().ok_or(McpError::Envelope)?;
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || object
                .keys()
                .any(|key| !matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params"))
            || object
                .get("params")
                .is_some_and(|params| !params.is_object() && !params.is_array())
        {
            return Err(McpError::Envelope);
        }
        let method = object
            .get("method")
            .and_then(Value::as_str)
            .ok_or(McpError::Envelope)?
            .to_owned();
        let id = match object.get("id") {
            None => None,
            Some(Value::String(text)) => Some(RequestId::Text(text.clone())),
            Some(Value::Number(number)) => Some(RequestId::Number(
                number.as_i64().ok_or(McpError::Envelope)?,
            )),
            Some(_) => return Err(McpError::Envelope),
        };
        Ok(Self { id, method })
    }
}

#[derive(Debug)]
enum Session {
    New,
    Negotiated(String),
    Ready(String),
}

impl Session {
    fn protocol(&self) -> Option<&str> {
        match self {
            Self::New => None,
            Self::Negotiated(version) | Self::Ready(version) => Some(version),
        }
    }

    /// Answers a `ping` that arrives before `initialize`. MCP allows `ping` at
    /// any time, but the server refuses requests without a negotiated version.
    fn answer(&self, message: &Message) -> Option<Value> {
        let id = message.id.as_ref()?;
        (matches!(self, Self::New) && message.method == "ping")
            .then(|| json!({"jsonrpc": "2.0", "id": id, "result": {}}))
    }

    fn admit(&self, message: &Message) -> Result<(), McpError> {
        let admitted = match self {
            Self::New => message.method == "initialize" && message.id.is_some(),
            Self::Negotiated(_) => {
                (message.method == "ping" && message.id.is_some())
                    || (message.method == "notifications/initialized" && message.id.is_none())
            }
            Self::Ready(_) => !matches!(
                message.method.as_str(),
                "initialize" | "notifications/initialized"
            ),
        };
        if admitted {
            Ok(())
        } else {
            Err(McpError::Lifecycle)
        }
    }

    fn complete(&mut self, message: &Message, response: Option<&Value>) -> Result<(), McpError> {
        match self {
            Self::New => {
                if let Some(result) = response.and_then(|response| response.get("result")) {
                    let version = result
                        .get("protocolVersion")
                        .and_then(Value::as_str)
                        .filter(|version| *version == PROTOCOL)
                        .ok_or(McpError::Version)?;
                    *self = Self::Negotiated(version.to_owned());
                }
                // A valid server initialize error passes through without
                // pretending that negotiation succeeded.
            }
            Self::Negotiated(version) => {
                if message.method == "notifications/initialized" {
                    *self = Self::Ready(std::mem::take(version));
                }
            }
            Self::Ready(_) => {}
        }
        Ok(())
    }
}

async fn read_frame(input: &mut BufReader<Stdin>) -> Result<Option<Vec<u8>>, McpError> {
    // Grown as the line arrives: most frames are far below the limit.
    let mut frame = Vec::new();
    loop {
        let available = input.fill_buf().await.map_err(|_| McpError::Input)?;
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Err(McpError::Incomplete)
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let length = newline.unwrap_or(available.len());
        if length > FRAME_LIMIT - frame.len() {
            return Err(McpError::TooLarge);
        }
        frame.extend_from_slice(&available[..length]);
        input.consume(length + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(Some(frame));
        }
    }
}

fn decode_response(body: &[u8], id: &RequestId) -> Result<Value, McpError> {
    let value = serde_json::from_slice::<Envelope>(body)
        .map_err(|_| McpError::Response)?
        .0;
    let object = value.as_object().ok_or(McpError::Response)?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || !object.get("id").is_some_and(|value| id.matches(value))
        || object.contains_key("result") == object.contains_key("error")
    {
        return Err(McpError::Response);
    }
    if let Some(error) = object.get("error") {
        let error = error.as_object().ok_or(McpError::Response)?;
        if error.get("code").and_then(Value::as_i64).is_none()
            || error.get("message").and_then(Value::as_str).is_none()
        {
            return Err(McpError::Response);
        }
    }
    Ok(value)
}

async fn relay(
    http: &Http,
    token: &SecretString,
    session: &mut Session,
    message: &Message,
    frame: Vec<u8>,
) -> Result<Option<Value>, McpError> {
    if let Some(answer) = session.answer(message) {
        return Ok(Some(answer));
    }
    session.admit(message)?;
    let body = http
        .mcp(token, frame, session.protocol(), message.id.is_none())
        .await?;
    let response = message
        .id
        .as_ref()
        .map(|id| decode_response(&body, id))
        .transpose()?;
    session.complete(message, response.as_ref())?;
    Ok(response)
}

async fn write(output: &mut Stdout, response: &Value) -> Result<(), McpError> {
    let mut encoded = serde_json::to_vec(response).map_err(|_| McpError::Output)?;
    encoded.push(b'\n');
    output
        .write_all(&encoded)
        .await
        .map_err(|_| McpError::Output)?;
    output.flush().await.map_err(|_| McpError::Output)
}

/// Runs the stdio bridge with `sign_in`, whose `renew` message answers a
/// request Proofline refuses with HTTP 401. Once a Clerk sign-in's expiry has
/// passed, the bridge takes a new one from `select` before it sends the next
/// message, so the expired token is never sent and a refused request is never
/// repeated. When none can be had, that message gets the reason and the
/// bridge stops.
pub(crate) async fn run(
    http: &Http,
    mut sign_in: McpSignIn,
    select: impl AsyncFn() -> anyhow::Result<McpSignIn>,
) -> Result<(), McpError> {
    let mut input = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    let mut session = Session::New;
    loop {
        // Do not leave an uncancellable stdin read alive while waiting for
        // HTTP or output. A failed transport can then terminate with stdin open.
        let frame = match read_frame(&mut input).await {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(()),
            Err(error) => {
                write(&mut output, &error.response(None)).await?;
                return Err(error);
            }
        };
        let message = match Message::parse(&frame) {
            Ok(message) => message,
            Err(error) => {
                write(&mut output, &error.response(None)).await?;
                return Err(error);
            }
        };
        if sign_in
            .clerk_expires_at
            .is_some_and(|expires_at| expires_at <= crate::device::now())
        {
            match select().await {
                Ok(renewed) => sign_in = renewed,
                Err(error) => {
                    let error =
                        McpError::SignIn(format!("{error:#}, then restart the agent's MCP server"));
                    if let Some(id) = &message.id {
                        write(&mut output, &error.response(Some(id))).await?;
                    }
                    return Err(error);
                }
            }
        }
        match relay(http, &sign_in.token, &mut session, &message, frame).await {
            Ok(Some(response)) => write(&mut output, &response).await?,
            Ok(None) => {}
            Err(error) => {
                // An expired or revoked sign-in is the common 401. Name its
                // remedy here, where `proofline status` is out of the agent's sight.
                let error = match error {
                    McpError::Http(McpHttpError::Http(401)) => {
                        McpError::SignIn(sign_in.renew.clone())
                    }
                    error => error,
                };
                if let Some(id) = &message.id {
                    write(&mut output, &error.response(Some(id))).await?;
                }
                // A probe before the handshake or a timed-out request does not
                // invalidate the session. A timeout does not replay the POST.
                let keep_session = matches!(error, McpError::Lifecycle)
                    || (message.id.is_some()
                        && matches!(error, McpError::Http(McpHttpError::Timeout)));
                if !keep_session {
                    return Err(error);
                }
            }
        }
    }
}

/// One native command targets its resolved organization using the bridge's
/// negotiated, bounded transport. The raw stdio relay never uses this selector.
pub(crate) async fn call(
    http: &Http,
    credential: &Credential,
    name: &str,
    mut arguments: Value,
) -> Result<Value, McpError> {
    let object = arguments.as_object_mut().ok_or(McpError::Organization)?;
    if let Some(target) = object.get("organization_id") {
        let target: Uuid =
            serde_json::from_value(target.clone()).map_err(|_| McpError::Organization)?;
        if target != credential.organization_id {
            return Err(McpError::Organization);
        }
    }
    object.insert(
        "organization_id".to_owned(),
        json!(credential.organization_id),
    );
    exchange(http, &credential.token, name, arguments).await
}

/// The organization of a token that works in exactly one, such as a personal
/// token, read from `list_organizations`; `None` when it lists several or none.
pub(crate) async fn sole_organization(
    http: &Http,
    token: &SecretString,
) -> Result<Option<Uuid>, McpError> {
    let listed = exchange(http, token, "list_organizations", json!({})).await?;
    let organizations = listed
        .pointer("/structuredContent/data/organizations")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    Ok(match organizations {
        [only] => only
            .get("organization_id")
            .and_then(|id| serde_json::from_value(id.clone()).ok()),
        _ => None,
    })
}

async fn exchange(
    http: &Http,
    token: &SecretString,
    name: &str,
    arguments: Value,
) -> Result<Value, McpError> {
    let mut session = Session::New;
    let frames = [
        json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
            "protocolVersion":PROTOCOL, "capabilities":{},
            "clientInfo":{"name":"proofline-cli", "version":env!("CARGO_PKG_VERSION")}}}),
        json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{"name":name, "arguments":arguments}}),
    ];
    let mut result = None;
    for value in frames {
        let frame = serde_json::to_vec(&value).map_err(|_| McpError::Parse)?;
        if frame.len() > FRAME_LIMIT {
            return Err(McpError::TooLarge);
        }
        let message = Message::parse(&frame)?;
        result = relay(http, token, &mut session, &message, frame).await?;
        if result.as_ref().is_some_and(|r| r.get("error").is_some()) {
            return Err(McpError::Response);
        }
    }
    result
        .and_then(|mut r| r.get_mut("result").map(Value::take))
        .ok_or(McpError::Response)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{Json, Router, http::StatusCode, response::IntoResponse as _, routing::post};

    use secrecy::SecretString;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{PROTOCOL, call};
    use crate::{
        api::Http,
        credentials::{Credential, Source},
        origin::Origin,
    };

    type Seen = Arc<Mutex<Vec<Value>>>;

    /// A stand-in MCP server that completes the handshake and records the
    /// params of each `tools/call`.
    async fn serve_tools() -> (Origin, Seen, tokio::task::JoinHandle<()>) {
        let seen = Seen::default();
        let observed = Arc::clone(&seen);
        let app = Router::new().route(
            "/mcp",
            post(move |Json(body): Json<Value>| {
                let observed = Arc::clone(&observed);
                async move {
                    match body["method"].as_str().unwrap() {
                        "initialize" => Json(json!({"jsonrpc":"2.0","id":1,
                            "result":{"protocolVersion":PROTOCOL}}))
                        .into_response(),
                        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
                        "tools/call" => {
                            observed.lock().unwrap().push(body["params"].clone());
                            Json(json!({"jsonrpc":"2.0","id":2,"result":{"isError":false,"content":[]}})).into_response()
                        }
                        method => panic!("unexpected MCP method: {method}"),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Origin::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (origin, seen, server)
    }

    /// `proofline ask` sends its question through the same bounded transport.
    /// A full-length `ask_codebase` question in a CJK script is about 12 KB.
    #[tokio::test]
    async fn a_native_call_carries_a_full_length_question_in_a_cjk_script() {
        let organization_id = Uuid::parse_str("0190f3a0-0000-7000-8000-000000000001").unwrap();
        let credential = Credential {
            token: SecretString::from("pld_device_fixture"),
            organization_id,
            scope: Some("knowledge:read".to_owned()),
            expires_at: None,
            source: Source::Keychain,
        };
        let (origin, seen, server) = serve_tools().await;
        let question = "代".repeat(4000);
        call(
            &Http::new(origin).unwrap(),
            &credential,
            "ask_codebase",
            json!({"repository":"owner/name","question":question}),
        )
        .await
        .unwrap();
        assert_eq!(
            seen.lock().unwrap()[0]["arguments"]["question"],
            json!(question)
        );
        server.abort();
    }

    #[tokio::test]
    async fn native_call_preserves_a_resolved_device_credential_target() {
        let organization_id = Uuid::parse_str("0190f3a0-0000-7000-8000-000000000001").unwrap();
        // The credential loader returns this stored organization when no --org
        // is supplied. Native calls must target it just as environment calls do.
        let credential = Credential {
            token: SecretString::from("pld_device_fixture"),
            organization_id,
            scope: Some("reviews:read knowledge:read".to_owned()),
            expires_at: None,
            source: Source::Keychain,
        };
        let (origin, seen, server) = serve_tools().await;
        let result = call(
            &Http::new(origin).unwrap(),
            &credential,
            "list_wiki_pages",
            json!({"repository":"owner/name"}),
        )
        .await
        .unwrap();
        assert_eq!(result["isError"], false);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![json!({"name":"list_wiki_pages","arguments":{
                "organization_id":organization_id,"repository":"owner/name"}})]
        );
        server.abort();
    }
}
