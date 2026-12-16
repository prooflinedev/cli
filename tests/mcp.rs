//! The actual stdio binary against a channel-controlled loopback MCP origin.
//! Database authority remains covered by the server's real router fixtures.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const OTHER_ORG: &str = "0190f3a0-0000-7000-8000-000000000002";
const TOKEN: &str = "pld_CLI_MCP_SYNTHETIC_TOKEN_CANARY";
const PROTOCOL: &str = "2025-11-25";
const FRAME_LIMIT: usize = 256 * 1024;
const BODY_LIMIT: usize = 8 * 1024 * 1024;
const WAIT: Duration = Duration::from_secs(10);
const REFUSAL_CANARY: &str = "RAW_REFUSAL_BODY_CANARY";
const ENVIRONMENT_RENEWAL: &str = "Proofline refused PROOFLINE_TOKEN with HTTP 401 because it is expired, revoked or malformed; replace PROOFLINE_TOKEN in the agent's environment, then restart the agent's MCP server";

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    responses_released_at_arrival: usize,
}

impl Seen {
    fn message(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

#[derive(Debug)]
struct Captured {
    seen: Seen,
    reply: oneshot::Sender<Reply>,
}

impl Captured {
    fn respond(self, reply: Reply) {
        self.reply.send(reply).unwrap();
    }
}

#[derive(Debug)]
struct BodyGate {
    headers_sent: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

#[derive(Debug)]
struct Reply {
    status: u16,
    headers: BTreeMap<String, String>,
    chunks: Vec<Vec<u8>>,
    chunked: bool,
    gate: Option<BodyGate>,
    may_disconnect: bool,
}

impl Reply {
    fn bytes(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]),
            chunks: vec![body],
            chunked: false,
            gate: None,
            may_disconnect: false,
        }
    }

    fn json(value: &Value) -> Self {
        Self::bytes(200, serde_json::to_vec(value).unwrap())
    }

    fn notification() -> Self {
        let mut reply = Self::bytes(202, Vec::new());
        reply.headers.remove("content-type");
        reply
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.insert(name.to_owned(), value.to_owned());
        self
    }

    fn held(mut self) -> (Self, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (headers_sent, headers) = oneshot::channel();
        let (release, released) = oneshot::channel();
        self.gate = Some(BodyGate {
            headers_sent,
            release: released,
        });
        self.may_disconnect = true;
        (self, headers, release)
    }
}

#[derive(Debug)]
struct Fixture {
    origin: String,
    requests: mpsc::UnboundedReceiver<Captured>,
    traffic: Arc<Mutex<Vec<Seen>>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Fixture {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (sent, requests) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel();
        let traffic = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(serve(listener, sent, traffic.clone(), stopped));
        Self {
            origin,
            requests,
            traffic,
            stop: Some(stop),
            task: Some(task),
        }
    }

    async fn request(&mut self) -> Captured {
        timeout(WAIT, self.requests.recv()).await.unwrap().unwrap()
    }

    async fn finish(mut self) -> Vec<Seen> {
        self.stop.take().unwrap().send(()).unwrap();
        timeout(WAIT, self.task.as_mut().unwrap())
            .await
            .unwrap()
            .unwrap();
        drop(self.task.take());
        self.traffic.lock().unwrap().clone()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            // An assertion failure still closes the listener and its JoinSet.
            task.abort();
        }
    }
}

async fn serve(
    listener: TcpListener,
    requests: mpsc::UnboundedSender<Captured>,
    traffic: Arc<Mutex<Vec<Seen>>>,
    mut stopped: oneshot::Receiver<()>,
) {
    let released = Arc::new(AtomicUsize::new(0));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted.unwrap();
                connections.spawn(exchange(
                    stream,
                    requests.clone(),
                    traffic.clone(),
                    released.clone(),
                ));
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                result.unwrap();
            }
        }
    }
    while let Some(result) = connections.join_next().await {
        result.unwrap();
    }
}

async fn exchange(
    stream: TcpStream,
    requests: mpsc::UnboundedSender<Captured>,
    traffic: Arc<Mutex<Vec<Seen>>>,
    released: Arc<AtomicUsize>,
) {
    let mut stream = BufReader::new(stream);
    let mut first = String::new();
    stream.read_line(&mut first).await.unwrap();
    let words: Vec<_> = first.split_whitespace().collect();
    assert_eq!(words.len(), 3);
    let mut headers = BTreeMap::new();
    let mut header_bytes = first.len();
    loop {
        let mut line = String::new();
        let read = stream.read_line(&mut line).await.unwrap();
        assert_ne!(read, 0);
        header_bytes += read;
        assert!(header_bytes <= 16 * 1024);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        assert!(
            headers
                .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                .is_none()
        );
    }
    let length = headers
        .get("content-length")
        .map_or(0, |length| length.parse::<usize>().unwrap());
    assert!(length <= FRAME_LIMIT);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    let seen = Seen {
        method: words[0].to_owned(),
        path: words[1].to_owned(),
        headers,
        body,
        responses_released_at_arrival: released.load(Ordering::SeqCst),
    };
    traffic.lock().unwrap().push(seen.clone());
    let (reply, received) = oneshot::channel();
    requests.send(Captured { seen, reply }).unwrap();
    let reply = received.await.unwrap();
    let may_disconnect = reply.may_disconnect;
    if let Err(error) = write_reply(stream.into_inner(), reply, &released).await {
        assert!(
            may_disconnect
                && matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::NotConnected
                ),
            "unexpected fixture write failure: {error}"
        );
    }
}

async fn write_reply(
    mut stream: TcpStream,
    reply: Reply,
    released: &AtomicUsize,
) -> io::Result<()> {
    let mut headers = format!("HTTP/1.1 {} Fixture\r\nConnection: close\r\n", reply.status);
    for (name, value) in &reply.headers {
        write!(headers, "{name}: {value}\r\n").unwrap();
    }
    if reply.chunked {
        headers.push_str("Transfer-Encoding: chunked\r\n\r\n");
    } else {
        let length: usize = reply.chunks.iter().map(Vec::len).sum();
        write!(headers, "Content-Length: {length}\r\n\r\n").unwrap();
    }
    stream.write_all(headers.as_bytes()).await?;
    stream.flush().await?;
    if let Some(gate) = reply.gate {
        gate.headers_sent.send(()).unwrap();
        gate.release.await.unwrap();
    }
    // Record the release before the last body write can wake the client. A
    // socket-shutdown completion counter would race a lawful next POST.
    released.fetch_add(1, Ordering::SeqCst);
    for chunk in reply.chunks {
        if reply.chunked {
            stream
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await?;
        }
        stream.write_all(&chunk).await?;
        if reply.chunked {
            stream.write_all(b"\r\n").await?;
        }
    }
    if reply.chunked {
        stream.write_all(b"0\r\n\r\n").await?;
    }
    stream.shutdown().await
}

#[derive(Debug)]
struct Bridge {
    child: Child,
    input: Option<ChildStdin>,
    output: Option<BufReader<ChildStdout>>,
    diagnostic: ChildStderr,
    frames: Vec<Value>,
}

#[derive(Debug)]
struct Finished {
    status: ExitStatus,
    frames: Vec<Value>,
    remaining_output: Vec<u8>,
    diagnostic: Vec<u8>,
}

impl Bridge {
    fn start(origin: &str, organization: &str) -> Self {
        Self::spawn(origin, Some(organization), None)
    }

    /// A bridge whose MCP requests time out after `deadline` instead of the
    /// shipped 35 seconds. Only a debug build reads the override.
    fn with_deadline(origin: &str, organization: &str, deadline: Duration) -> Self {
        Self::spawn(origin, Some(organization), Some(deadline))
    }

    /// A bridge with no `PROOFLINE_TOKEN` that reads `TOKEN` from a stored
    /// sign-in in the credential file under `home`: the device slot, or with
    /// `clerk` the Clerk MCP slot and a Clerk configuration.
    fn stored(origin: &str, home: &std::path::Path, scope: Option<&str>, clerk: bool) -> Self {
        Self::run(stored_command(home, origin, scope, clerk), origin)
    }

    fn spawn(origin: &str, organization: Option<&str>, deadline: Option<Duration>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        command.env_clear().env("PROOFLINE_TOKEN", TOKEN);
        if let Some(deadline) = deadline {
            command.env(
                "PROOFLINE_TEST_MCP_REQUEST_TIMEOUT_MS",
                deadline.as_millis().to_string(),
            );
        }
        if let Some(organization) = organization {
            command.env("PROOFLINE_ORGANIZATION_ID", organization);
        }
        Self::run(command, origin)
    }

    fn run(mut command: Command, origin: &str) -> Self {
        let mut child = command
            .env("PATH", "")
            .current_dir(std::env::temp_dir())
            .args(["--base-url", origin, "mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take(),
            output: child.stdout.take().map(BufReader::new),
            diagnostic: child.stderr.take().unwrap(),
            child,
            frames: Vec::new(),
        }
    }

    async fn bytes(&mut self, bytes: &[u8]) {
        let input = self.input.as_mut().unwrap();
        timeout(WAIT, input.write_all(bytes))
            .await
            .unwrap()
            .unwrap();
        input.flush().await.unwrap();
    }

    async fn send(&mut self, message: &Value) {
        let mut frame = serde_json::to_vec(message).unwrap();
        frame.push(b'\n');
        self.bytes(&frame).await;
    }

    async fn response(&mut self) -> Value {
        self.response_within(WAIT).await
    }

    async fn response_within(&mut self, wait: Duration) -> Value {
        let mut line = Vec::new();
        let read = timeout(
            wait,
            self.output.as_mut().unwrap().read_until(b'\n', &mut line),
        )
        .await
        .unwrap()
        .unwrap();
        assert_ne!(read, 0, "the process produced no response frame");
        assert_eq!(line.last(), Some(&b'\n'));
        let value: Value = serde_json::from_slice(&line).unwrap();
        let mut compact = serde_json::to_vec(&value).unwrap();
        compact.push(b'\n');
        assert_eq!(line, compact, "stdout must contain compact frames only");
        assert_private(&line);
        self.frames.push(value.clone());
        value
    }

    async fn finish(mut self, close_input: bool) -> Finished {
        if close_input {
            drop(self.input.take());
        }
        let status = timeout(WAIT, self.child.wait()).await.unwrap().unwrap();
        // With close_input=false, exit is observed while stdin is still held.
        drop(self.input.take());
        let mut remaining_output = Vec::new();
        if let Some(output) = &mut self.output {
            timeout(WAIT, output.read_to_end(&mut remaining_output))
                .await
                .unwrap()
                .unwrap();
        }
        let mut diagnostic = Vec::new();
        timeout(WAIT, self.diagnostic.read_to_end(&mut diagnostic))
            .await
            .unwrap()
            .unwrap();
        assert_private(&remaining_output);
        assert_private(&diagnostic);
        Finished {
            status,
            frames: self.frames,
            remaining_output,
            diagnostic,
        }
    }
}

/// The command [`Bridge::stored`] runs, before its base URL and `mcp`, so a
/// test can add options such as `--ca-cert` or variables.
fn stored_command(
    home: &std::path::Path,
    origin: &str,
    scope: Option<&str>,
    clerk: bool,
) -> Command {
    let directory = home.join("proofline");
    std::fs::create_dir_all(&directory).unwrap();
    let key = if clerk {
        format!("{origin}#clerk-mcp")
    } else {
        origin.to_owned()
    };
    let record = json!({"token": TOKEN, "organization_id": ORG, "scope": scope});
    let file = directory.join("credentials.json");
    std::fs::write(&file, json!({ key: record }).to_string()).unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .env_clear()
        .env("XDG_CONFIG_HOME", home)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1");
    if clerk {
        command
            .env("PROOFLINE_CLERK_CLIENT_ID", "public-cli")
            .env("PROOFLINE_CLERK_ISSUER", "https://clerk.example");
    }
    command
}

/// The word a printed command runs this CLI by: the tests clear `PATH`, so
/// the bridge names its own full path.
fn program() -> String {
    std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline"))
        .unwrap()
        .display()
        .to_string()
}

fn assert_private(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for canary in [
        TOKEN,
        REFUSAL_CANARY,
        "SESSION_RESPONSE_CANARY",
        "MALFORMED_INPUT_CANARY",
    ] {
        assert!(
            !text.contains(canary),
            "diagnostic exposed fixture material"
        );
    }
}

fn assert_request(captured: &Captured, origin: &str, message: &Value, negotiated: bool) {
    let seen = &captured.seen;
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.path, "/mcp");
    assert_eq!(&seen.message(), message);
    assert_eq!(seen.headers["authorization"], format!("Bearer {TOKEN}"));
    assert_eq!(seen.headers["origin"], origin);
    assert_eq!(seen.headers["content-type"], "application/json");
    let accepts: Vec<_> = seen.headers["accept"].split(',').map(str::trim).collect();
    assert!(accepts.contains(&"application/json"));
    assert!(accepts.contains(&"text/event-stream"));
    assert_eq!(
        seen.headers.get("mcp-protocol-version").map(String::as_str),
        negotiated.then_some(PROTOCOL)
    );
    for absent in [
        "cookie",
        "mcp-session-id",
        "x-organization-id",
        "x-proofline-organization-id",
    ] {
        assert!(!seen.headers.contains_key(absent));
    }
}

fn request(id: Value, method: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method})
}

fn result(id: Value, body: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":body,"_meta":{"opaque":null}})
}

fn initialize(id: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"initialize","params":{
        "protocolVersion":"2025-03-26",
        "capabilities":{"roots":{"listChanged":true}},
        "clientInfo":{"name":"CLI fixture\nsecond line","version":"1"}
    }})
}

fn initialized() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/initialized"})
}

fn init_result(id: Value) -> Value {
    result(
        id,
        json!({
            "protocolVersion":PROTOCOL,
            "capabilities":{"tools":{}},
            "serverInfo":{"name":"proofline","version":"fixture"},
            "instructions":"fixture instruction\nkept exactly"
        }),
    )
}

async fn negotiate(bridge: &mut Bridge, fixture: &mut Fixture, early_ping: bool) {
    let message = initialize(json!("init\nquoted \" id"));
    bridge.send(&message).await;
    let captured = fixture.request().await;
    assert_request(&captured, &fixture.origin, &message, false);
    let response = init_result(message["id"].clone());
    captured.respond(Reply::json(&response));
    assert_eq!(bridge.response().await, response);
    if early_ping {
        exchange_value(
            bridge,
            fixture,
            request(json!(-8), "ping"),
            result(json!(-8), json!({"negotiated_ping":true})),
        )
        .await;
    }
    let notification = initialized();
    bridge.send(&notification).await;
    let captured = fixture.request().await;
    assert_request(&captured, &fixture.origin, &notification, true);
    captured.respond(Reply::notification());
}

fn status_call(id: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
        "name":"get_review_status",
        "arguments":{"review_id":"0199abcd-1000-7000-8000-000000000001"}
    }})
}

fn status_result(id: Value, status: &str) -> Value {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/mcp-review-status.json")).unwrap();
    let mut data = fixture["expected"].clone();
    data["status"] = json!(status);
    if status == "RUNNING" {
        data["completed_at"] = Value::Null;
    }
    let structured = json!({"ok":true,"data":data});
    result(
        id,
        json!({
            "structuredContent":structured,
            "content":[{"type":"text","text":serde_json::to_string(&structured).unwrap()}],
            "isError":false
        }),
    )
}

async fn exchange_value(
    bridge: &mut Bridge,
    fixture: &mut Fixture,
    message: Value,
    response: Value,
) {
    bridge.send(&message).await;
    let captured = fixture.request().await;
    assert_request(&captured, &fixture.origin, &message, true);
    captured.respond(Reply::json(&response));
    assert_eq!(bridge.response().await, response);
}

fn assert_failure(finished: &Finished) {
    assert_eq!(finished.status.code(), Some(1));
    assert!(finished.remaining_output.is_empty());
}

fn assert_error(response: &Value, id: &Value, code: i32, category: &str) {
    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(&response["id"], id);
    assert_eq!(response["error"]["code"], code);
    assert_eq!(response["error"]["data"]["category"], category);
    assert!(response.get("result").is_none());
    assert_eq!(response.as_object().unwrap().len(), 3);
    assert_eq!(response["error"].as_object().unwrap().len(), 3);
    assert!(response["error"]["message"].is_string());
    let data = response["error"]["data"].as_object().unwrap();
    let expected_fields = match (category, data.get("http_status").and_then(Value::as_u64)) {
        ("http", Some(401)) => 3,
        ("http", _) => 2,
        _ => 1,
    };
    assert_eq!(data.len(), expected_fields);
    assert_private(&serde_json::to_vec(response).unwrap());
}

#[tokio::test]
async fn empty_notification_acknowledgments_accept_response_media_types() {
    for media_type in [None, Some("application/json"), Some("text/html")] {
        let mut fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, ORG);
        let init = initialize(json!(1));
        bridge.send(&init).await;
        fixture
            .request()
            .await
            .respond(Reply::json(&init_result(json!(1))));
        assert_eq!(bridge.response().await, init_result(json!(1)));
        bridge.send(&initialized()).await;
        let reply = media_type.map_or_else(Reply::notification, |media_type| {
            Reply::notification().header("content-type", media_type)
        });
        fixture.request().await.respond(reply);
        let catalog = result(json!(2), json!({"tools":[]}));
        exchange_value(
            &mut bridge,
            &mut fixture,
            request(json!(2), "tools/list"),
            catalog,
        )
        .await;
        let finished = bridge.finish(true).await;
        assert!(
            finished.status.success(),
            "{media_type:?}: {:?}",
            finished.diagnostic
        );
        assert!(finished.remaining_output.is_empty());
        assert_eq!(
            finished.frames.len(),
            2,
            "notification acknowledgment must be silent"
        );
        assert_eq!(fixture.finish().await.len(), 3);
    }
}

// A service account key cannot list organizations and a person's token can
// reach several, so the bridge starts without asking which one. Its first
// request is the caller's, and a call's own target passes unchanged.
#[tokio::test]
async fn the_bridge_needs_no_organization_and_relays_each_calls_target() {
    let mut fixture = Fixture::start().await;
    let mut bridge = Bridge::spawn(&fixture.origin, None, None);
    negotiate(&mut bridge, &mut fixture, false).await;
    let mut call = status_call(json!(2));
    call["params"]["arguments"]["organization_id"] = json!("0199abcd-2000-7000-8000-000000000009");
    exchange_value(
        &mut bridge,
        &mut fixture,
        call,
        status_result(json!(2), "RUNNING"),
    )
    .await;
    let finished = bridge.finish(true).await;
    assert!(finished.status.success(), "{:?}", finished.diagnostic);
    assert_eq!(fixture.finish().await.len(), 3);
}

#[tokio::test]
async fn negotiated_stdio_forwards_exact_messages_headers_and_machine_status_without_notification_output()
 {
    let second = Fixture::start().await;
    for organization in [ORG, OTHER_ORG] {
        let mut fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, organization);
        negotiate(&mut bridge, &mut fixture, true).await;
        let tools = request(json!(-7), "tools/list");
        let catalog = result(
            json!(-7),
            json!({"tools":[{
            "name":"get_review_status",
            "description":"Recorded machine status",
            "inputSchema":{"type":"object","properties":{"review_id":{"type":"string","format":"uuid"}},"required":["review_id"],"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"untrustedContentHint":false}
        }],"nextCursor":null}),
        );
        exchange_value(&mut bridge, &mut fixture, tools, catalog).await;
        let mut call = status_call(json!("status\nstring id"));
        call["params"]["_meta"] = json!({
            "url":format!("{}/mcp", second.origin),
            "organization_id":OTHER_ORG,
            "headers":{"Authorization":"ignored data"}
        });
        // The raw bridge keeps the caller's per-call target, even when its
        // launch credential was resolved with a different local organization.
        call["params"]["arguments"]["organization_id"] = json!(OTHER_ORG);
        let status = status_result(call["id"].clone(), "INCOMPLETE");
        let assessments = status["result"]["structuredContent"]["data"]["assessments"]
            .as_array()
            .expect("review assessments");
        let production = assessments
            .iter()
            .find(|assessment| assessment["id"] == "0199abcd-1000-7000-8000-000000000004")
            .expect("production assessment");
        assert_eq!(production["status"], "INCOMPLETE");
        assert_eq!(
            status["result"]["structuredContent"]["data"]["exact_change"]["subjects"][0]["artifact_digest"],
            Value::Null
        );
        exchange_value(&mut bridge, &mut fixture, call, status).await;
        let tool_error = result(
            json!(3),
            json!({
                "structuredContent":{"ok":false,"error":{"code":"RESOURCE_NOT_FOUND","message":"Review not found"}},
                "content":[{"type":"text","text":"fixture machine error"}],
                "isError":true
            }),
        );
        exchange_value(&mut bridge, &mut fixture, status_call(json!(3)), tool_error).await;
        let rpc_error = json!({"jsonrpc":"2.0","id":4,"error":{
            "code":-32601,"message":"Method not found","data":{"server_owned":null}
        }});
        exchange_value(
            &mut bridge,
            &mut fixture,
            request(json!(4), "server/unknown"),
            rpc_error,
        )
        .await;
        exchange_value(
            &mut bridge,
            &mut fixture,
            request(json!(5), "ping"),
            result(json!(5), json!({})),
        )
        .await;
        let finished = bridge.finish(true).await;
        assert!(finished.status.success());
        assert!(finished.remaining_output.is_empty());
        assert!(finished.diagnostic.is_empty());
        assert_eq!(finished.frames.len(), 7, "initialized must be silent");
        let traffic = fixture.finish().await;
        assert_eq!(traffic.len(), 8);
        assert!(
            traffic
                .iter()
                .all(|seen| seen.path == "/mcp" && seen.method == "POST")
        );
        assert!(
            traffic
                .iter()
                .all(|seen| seen.headers["authorization"] == format!("Bearer {TOKEN}"))
        );
    }
    assert!(
        second.finish().await.is_empty(),
        "payload URLs cannot choose another origin"
    );

    let mut fixture = Fixture::start().await;
    let mut bridge = Bridge::start(&fixture.origin, ORG);
    bridge.send(&initialize(json!(1))).await;
    fixture
        .request()
        .await
        .respond(Reply::json(&init_result(json!(1))));
    assert_eq!(bridge.response().await, init_result(json!(1)));
    exchange_value(
        &mut bridge,
        &mut fixture,
        request(json!(2), "ping"),
        result(json!(2), json!({})),
    )
    .await;
    bridge.send(&request(json!(3), "tools/list")).await;
    assert_error(&bridge.response().await, &json!(3), -32000, "lifecycle");
    let finished = bridge.finish(true).await;
    assert!(
        finished.status.success(),
        "a lifecycle refusal is not fatal"
    );
    assert!(finished.remaining_output.is_empty());
    assert_eq!(
        fixture.finish().await.len(),
        2,
        "a negotiated ping does not unlock tools before initialized"
    );
}

#[tokio::test]
async fn a_request_timeout_keeps_the_stdio_session_open() {
    let mut fixture = Fixture::start().await;
    let deadline = Duration::from_secs(2);
    let mut bridge = Bridge::with_deadline(&fixture.origin, ORG, deadline);
    negotiate(&mut bridge, &mut fixture, false).await;
    let id = json!("slow read");
    bridge.send(&status_call(id.clone())).await;
    let (reply, headers, release) = Reply::json(&status_result(id.clone(), "RUNNING")).held();
    let request = fixture.request().await;
    // The bridge's deadline started just before the fixture got the POST, so
    // the time from here falls a little short of it when it fires on time.
    let started = tokio::time::Instant::now();
    request.respond(reply);
    timeout(WAIT, headers).await.unwrap().unwrap();
    let response = bridge.response_within(Duration::from_secs(45)).await;
    let elapsed = started.elapsed();
    release.send(()).unwrap();
    assert_error(&response, &id, -32000, "timeout");

    exchange_value(
        &mut bridge,
        &mut fixture,
        status_call(json!(2)),
        status_result(json!(2), "INCOMPLETE"),
    )
    .await;
    assert!(bridge.finish(true).await.status.success());
    // Only a debug build reads the override; a release test run keeps 35 s.
    let expected = if cfg!(debug_assertions) {
        deadline
    } else {
        Duration::from_secs(35)
    };
    let slack = Duration::from_millis(500);
    assert!(
        elapsed + slack >= expected && elapsed < expected + slack * 4,
        "the POST timed out after {elapsed:?}, not {expected:?}"
    );
    assert_eq!(
        fixture.finish().await.len(),
        4,
        "the timed-out POST is never retried"
    );
}

#[tokio::test]
async fn a_refused_stored_sign_in_names_its_renewal_at_initialize_and_on_a_later_call() {
    let program = program();
    let device = format!(
        "Proofline refused the sign-in for {{origin}} with HTTP 401 because it expired or was revoked; run `{program} --base-url {{origin}} login --org {ORG} --scope reviews:read --scope reviews:request`, then restart the agent's MCP server"
    );
    let clerk = format!(
        "Proofline refused the sign-in for {{origin}} with HTTP 401 because it expired or was revoked; run `{program} --base-url {{origin}} login --mcp --org {ORG}`, then restart the agent's MCP server"
    );
    for (clerk_slot, expected) in [(false, device), (true, clerk)] {
        for later in [false, true] {
            let mut fixture = Fixture::start().await;
            let home = tempfile::tempdir().unwrap();
            let mut bridge = Bridge::stored(
                &fixture.origin,
                home.path(),
                Some("reviews:read reviews:request"),
                clerk_slot,
            );
            let message = if later {
                negotiate(&mut bridge, &mut fixture, false).await;
                status_call(json!(3))
            } else {
                initialize(json!(1))
            };
            bridge.send(&message).await;
            let captured = fixture.request().await;
            assert_request(&captured, &fixture.origin, &message, later);
            captured.respond(Reply::bytes(401, REFUSAL_CANARY.as_bytes().to_vec()));
            let response = bridge.response().await;
            assert_error(&response, &message["id"], -32000, "http");
            assert_eq!(response["error"]["data"]["http_status"], 401);
            let command = if clerk_slot {
                format!(
                    "{program} --base-url {} login --mcp --org {ORG}",
                    fixture.origin
                )
            } else {
                format!(
                    "{program} --base-url {} login --org {ORG} --scope reviews:read --scope reviews:request",
                    fixture.origin
                )
            };
            assert_eq!(
                response["error"]["data"]["action"],
                json!({
                    "type":"reauthenticate", "command":command, "restart_mcp":true
                })
            );
            let text = expected.replace("{origin}", &fixture.origin);
            assert_eq!(response["error"]["message"], text);
            let finished = bridge.finish(false).await;
            assert_failure(&finished);
            assert_eq!(
                String::from_utf8(finished.diagnostic).unwrap(),
                format!("error: {text}\n")
            );
            assert_eq!(
                fixture.finish().await.len(),
                if later { 3 } else { 1 },
                "a refused sign-in is never retried"
            );
        }
    }
}

/// A bridge started behind a corporate proxy with `--ca-cert` names the same
/// bundle in its renewal command, so the sign-in reaches Proofline the way the
/// bridge did. A bundle `PROOFLINE_CA_CERT` already selects stays in the
/// environment the command inherits, and an environment token has no command.
#[tokio::test]
async fn a_refused_sign_in_renewal_keeps_the_bridges_explicit_ca_bundle() {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join("corp certs");
    std::fs::create_dir_all(&directory).unwrap();
    let bundle = directory.join("it's root.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &bundle,
    )
    .unwrap();
    let bundle = std::fs::canonicalize(bundle).unwrap();
    let quoted = format!("'{}'", bundle.display().to_string().replace('\'', r"'\''"));
    let program = program();
    // (Clerk slot, --ca-cert given, PROOFLINE_CA_CERT set, expected suffix)
    for (clerk, given, inherited, ca) in [
        (false, true, false, format!(" --ca-cert {quoted}")),
        (true, true, false, format!(" --ca-cert {quoted}")),
        (false, false, true, String::new()),
        (true, true, true, String::new()),
    ] {
        let mut fixture = Fixture::start().await;
        let mut command = stored_command(
            home.path(),
            &fixture.origin,
            Some("reviews:read reviews:request"),
            clerk,
        );
        if given {
            command.arg("--ca-cert").arg(&bundle);
        }
        if inherited {
            command.env("PROOFLINE_CA_CERT", &bundle);
        }
        let mut bridge = Bridge::run(command, &fixture.origin);
        let message = initialize(json!(1));
        bridge.send(&message).await;
        fixture
            .request()
            .await
            .respond(Reply::bytes(401, REFUSAL_CANARY.as_bytes().to_vec()));
        let response = bridge.response().await;
        let login = if clerk {
            format!("login --mcp --org {ORG}")
        } else {
            format!("login --org {ORG} --scope reviews:read --scope reviews:request")
        };
        let expected = format!("{program} --base-url {}{ca} {login}", fixture.origin);
        assert_eq!(
            response["error"]["data"]["action"],
            json!({"type":"reauthenticate", "command":expected, "restart_mcp":true}),
            "clerk {clerk}, given {given}, inherited {inherited}"
        );
        let text = response["error"]["message"].as_str().unwrap();
        assert!(text.contains(&format!("run `{expected}`")), "{text}");
        assert!(!text.contains("BEGIN CERTIFICATE"), "{text}");
        assert_failure(&bridge.finish(false).await);
        fixture.finish().await;
    }

    let mut fixture = Fixture::start().await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .env_clear()
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("PROOFLINE_ORGANIZATION_ID", ORG)
        .arg("--ca-cert")
        .arg(&bundle);
    let mut bridge = Bridge::run(command, &fixture.origin);
    let message = initialize(json!(1));
    bridge.send(&message).await;
    fixture
        .request()
        .await
        .respond(Reply::bytes(401, REFUSAL_CANARY.as_bytes().to_vec()));
    let response = bridge.response().await;
    assert_eq!(
        response["error"]["data"]["action"],
        json!({"type":"replace_environment_token", "variable":"PROOFLINE_TOKEN", "restart_mcp":true})
    );
    assert_eq!(response["error"]["message"], ENVIRONMENT_RENEWAL);
    assert_failure(&bridge.finish(false).await);
    fixture.finish().await;
}

/// A bridge that cannot start on its stored sign-in, because only a Clerk API
/// sign-in or another organization's MCP sign-in is stored, names the MCP
/// login through the same executable, deployment and CA bundle, for the
/// requested organization or a placeholder, and sends nothing to Proofline.
#[tokio::test]
async fn a_startup_refusal_names_the_mcp_login_for_the_bridges_deployment() {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join("corp certs");
    std::fs::create_dir_all(&directory).unwrap();
    let bundle = directory.join("root bundle.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &bundle,
    )
    .unwrap();
    let bundle = std::fs::canonicalize(bundle).unwrap();
    let program = program();
    let fixture = Fixture::start().await;
    let deployments = [
        (
            fixture.origin.clone(),
            Some(&bundle),
            format!(
                "{program} --base-url {} --ca-cert '{}' ",
                fixture.origin,
                bundle.display()
            ),
        ),
        (
            "https://proofline.sh".to_owned(),
            None,
            format!("{program} "),
        ),
    ];
    for (origin, ca, prefix) in deployments {
        // (stored slot and organization, requested organization, named organization)
        for (slot, stored_org, requested, named) in [
            ("clerk-api", ORG, None, "ORGANIZATION_ID"),
            ("clerk-api", ORG, Some(ORG), ORG),
            ("clerk-mcp", OTHER_ORG, Some(ORG), ORG),
        ] {
            let mut command = stored_command(home.path(), &origin, None, true);
            let record = json!({"token": TOKEN, "organization_id": stored_org, "scope": null});
            std::fs::write(
                home.path().join("proofline/credentials.json"),
                json!({ format!("{origin}#{slot}"): record }).to_string(),
            )
            .unwrap();
            if let Some(ca) = ca {
                command.arg("--ca-cert").arg(ca);
            }
            if let Some(requested) = requested {
                command.env("PROOFLINE_ORGANIZATION_ID", requested);
            }
            let finished = Bridge::run(command, &origin).finish(false).await;
            assert_failure(&finished);
            let error = String::from_utf8_lossy(&finished.diagnostic);
            let expected = format!("{prefix}login --mcp --org {named}");
            assert!(error.contains(&format!("run `{expected}`")), "{error}");
            assert!(!error.contains(&format!("--org {OTHER_ORG}`")), "{error}");
            assert!(!error.contains(TOKEN), "{error}");
        }
    }
    assert!(fixture.finish().await.is_empty());
}

#[tokio::test]
async fn a_refused_request_cannot_adopt_another_organizations_stored_sign_in() {
    let mut fixture = Fixture::start().await;
    let home = tempfile::tempdir().unwrap();
    let mut bridge = Bridge::stored(&fixture.origin, home.path(), None, true);
    bridge.send(&initialize(json!(1))).await;
    let captured = fixture.request().await;
    let file = home.path().join("proofline/credentials.json");
    let key = format!("{}#clerk-mcp", fixture.origin);
    let sibling = json!({ key: {
        "token":"sibling-token", "organization_id":"0190f3a0-0000-7000-8000-000000000099"
    }});
    std::fs::write(&file, sibling.to_string()).unwrap();
    captured.respond(Reply::bytes(401, Vec::new()));
    let response = bridge.response().await;
    assert_eq!(
        response["error"]["data"]["action"]["command"],
        format!(
            "{} --base-url {} login --mcp --org {ORG}",
            program(),
            fixture.origin
        )
    );
    assert_failure(&bridge.finish(false).await);
    assert_eq!(fixture.finish().await.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(file).unwrap()).unwrap(),
        sibling
    );
}

#[tokio::test]
async fn evolving_status_never_survives_a_live_transport_refusal_or_leaks_to_another_origin() {
    let second = Fixture::start().await;
    for status in [401, 403, 404, 429, 503, 302] {
        let mut fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, ORG);
        negotiate(&mut bridge, &mut fixture, false).await;
        for (id, state) in [(1, "RUNNING"), (2, "INCOMPLETE")] {
            exchange_value(
                &mut bridge,
                &mut fixture,
                status_call(json!(id)),
                status_result(json!(id), state),
            )
            .await;
        }
        let message = status_call(json!("retired\nrequest"));
        bridge.send(&message).await;
        let captured = fixture.request().await;
        assert_request(&captured, &fixture.origin, &message, true);
        let refusal = Reply::bytes(status, format!("{REFUSAL_CANARY} {TOKEN}").into_bytes())
            .header("content-type", "application/problem+json")
            .header("retry-after", "0")
            .header(
                "location",
                &format!("{}/capture?{REFUSAL_CANARY}", second.origin),
            );
        let (refusal, headers, release) = refusal.held();
        captured.respond(refusal);
        timeout(WAIT, headers).await.unwrap().unwrap();
        let response = bridge.response().await;
        assert_error(&response, &message["id"], -32000, "http");
        assert_eq!(response["error"]["data"]["http_status"], status);
        let message = if status == 401 {
            assert_eq!(
                response["error"]["data"]["action"],
                json!({
                    "type":"replace_environment_token", "variable":"PROOFLINE_TOKEN", "restart_mcp":true
                })
            );
            ENVIRONMENT_RENEWAL.to_owned()
        } else {
            format!("the MCP server refused the request with HTTP {status}")
        };
        assert_eq!(response["error"]["message"], message);
        assert!(
            response["error"]
                .get("data")
                .unwrap()
                .get("review")
                .is_none()
        );
        let finished = bridge.finish(false).await;
        assert_failure(&finished);
        assert_eq!(
            String::from_utf8(finished.diagnostic.clone()).unwrap(),
            format!("error: {message}\n")
        );
        assert_eq!(finished.frames.len(), 4);
        release.send(()).unwrap();
        assert_eq!(
            fixture.finish().await.len(),
            5,
            "there is one POST per message and no retry or alternate read"
        );
    }
    assert!(
        second.finish().await.is_empty(),
        "a redirect must never contact the second origin"
    );

    for (header, value) in [
        ("content-type", "text/event-stream"),
        ("content-type", "text/plain"),
        ("mcp-session-id", "SESSION_RESPONSE_CANARY"),
    ] {
        let mut fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, ORG);
        negotiate(&mut bridge, &mut fixture, false).await;
        let message = status_call(json!(8));
        bridge.send(&message).await;
        let captured = fixture.request().await;
        let (reply, headers, release) = Reply::bytes(200, REFUSAL_CANARY.as_bytes().to_vec())
            .header(header, value)
            .held();
        captured.respond(reply);
        timeout(WAIT, headers).await.unwrap().unwrap();
        assert_error(&bridge.response().await, &json!(8), -32000, "protocol");
        assert_failure(&bridge.finish(false).await);
        release.send(()).unwrap();
        assert_eq!(fixture.finish().await.len(), 3);
    }

    let malformed = [
        Vec::new(),
        format!("not JSON {REFUSAL_CANARY}").into_bytes(),
        serde_json::to_vec(&result(json!("wrong id"), json!({}))).unwrap(),
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":9,"result":{},"error":{"code":-1,"message":"both"}})).unwrap(),
        serde_json::to_vec(&json!({"jsonrpc":"1.0","id":9,"result":{}})).unwrap(),
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":9,"error":{"code":"invalid","message":REFUSAL_CANARY}})).unwrap(),
        format!("{{\"jsonrpc\":\"2.0\",\"id\":\"other\",\"id\":9,\"result\":{{\"raw\":\"{REFUSAL_CANARY}\"}}}}").into_bytes(),
        format!("{{\"jsonrpc\":\"1.0\",\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{{\"raw\":\"{REFUSAL_CANARY}\"}}}}").into_bytes(),
        format!("{{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{{\"raw\":\"{REFUSAL_CANARY}\"}},\"result\":{{}}}}").into_bytes(),
        format!("{{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{{\"code\":-1,\"message\":\"{REFUSAL_CANARY}\"}},\"error\":{{\"code\":-2,\"message\":\"last\"}}}}").into_bytes(),
    ];
    for body in malformed {
        let mut fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, ORG);
        negotiate(&mut bridge, &mut fixture, false).await;
        bridge.send(&request(json!(9), "ping")).await;
        fixture.request().await.respond(Reply::bytes(200, body));
        assert_error(&bridge.response().await, &json!(9), -32000, "response");
        assert_failure(&bridge.finish(false).await);
        assert_eq!(fixture.finish().await.len(), 3);
    }

    for chunked in [false, true] {
        let mut fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, ORG);
        negotiate(&mut bridge, &mut fixture, false).await;
        bridge.send(&request(json!(10), "ping")).await;
        let mut reply = Reply::bytes(200, vec![b'x'; BODY_LIMIT + 1]);
        reply.chunked = chunked;
        reply.may_disconnect = true;
        if chunked {
            reply.chunks = (0..64).map(|_| vec![b'x'; BODY_LIMIT / 64]).collect();
            reply.chunks.push(vec![b'x']);
        }
        fixture.request().await.respond(reply);
        assert_error(
            &bridge.response().await,
            &json!(10),
            -32000,
            "response_size",
        );
        assert_failure(&bridge.finish(false).await);
        assert_eq!(fixture.finish().await.len(), 3);
    }

    for reply in [
        Reply::bytes(202, Vec::new()),
        Reply::bytes(202, b"{}".to_vec()),
    ] {
        let mut fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, ORG);
        negotiate(&mut bridge, &mut fixture, false).await;
        bridge.send(&request(json!(11), "ping")).await;
        fixture.request().await.respond(reply);
        assert_error(&bridge.response().await, &json!(11), -32000, "protocol");
        assert_failure(&bridge.finish(false).await);
        assert_eq!(fixture.finish().await.len(), 3);
    }

    for reply in [
        Reply::bytes(200, b"{}".to_vec()),
        Reply::bytes(202, b"{}".to_vec()).header("content-type", "text/html"),
        Reply::bytes(403, REFUSAL_CANARY.as_bytes().to_vec()),
        Reply::notification().header("mcp-session-id", "SESSION_RESPONSE_CANARY"),
    ] {
        let mut fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, ORG);
        let init = initialize(json!(1));
        bridge.send(&init).await;
        fixture
            .request()
            .await
            .respond(Reply::json(&init_result(json!(1))));
        assert_eq!(bridge.response().await, init_result(json!(1)));
        bridge.send(&initialized()).await;
        fixture.request().await.respond(reply);
        let finished = bridge.finish(false).await;
        assert_failure(&finished);
        assert_eq!(
            finished.frames.len(),
            1,
            "valid notification refusal emits no id:null response"
        );
        assert!(!finished.diagnostic.is_empty());
        assert_eq!(fixture.finish().await.len(), 2);
    }

    let mut fixture = Fixture::start().await;
    let mut bridge = Bridge::start(&fixture.origin, ORG);
    bridge.send(&initialize(json!(1))).await;
    let incompatible = result(
        json!(1),
        json!({"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}),
    );
    fixture.request().await.respond(Reply::json(&incompatible));
    assert_error(&bridge.response().await, &json!(1), -32000, "lifecycle");
    assert_failure(&bridge.finish(false).await);
    assert_eq!(fixture.finish().await.len(), 1);

    let mut fixture = Fixture::start().await;
    let mut bridge = Bridge::start(&fixture.origin, ORG);
    bridge.send(&initialize(json!(1))).await;
    let refused_init = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Unsupported initialization"}});
    fixture.request().await.respond(Reply::json(&refused_init));
    assert_eq!(bridge.response().await, refused_init);
    bridge.send(&request(json!(2), "tools/list")).await;
    assert_error(&bridge.response().await, &json!(2), -32000, "lifecycle");
    let finished = bridge.finish(true).await;
    assert!(finished.status.success());
    assert!(finished.remaining_output.is_empty());
    assert_eq!(
        fixture.finish().await.len(),
        1,
        "failed initialization cannot install a protocol header or start tools"
    );
}

/// Claude Code probes with `server/discover` before `initialize`.
#[tokio::test]
async fn pre_initialize_probes_are_answered_without_ending_the_session() {
    let mut fixture = Fixture::start().await;
    let mut bridge = Bridge::start(&fixture.origin, ORG);
    let probe = json!("server-discover-probe-1");
    bridge
        .send(&request(probe.clone(), "server/discover"))
        .await;
    assert_error(&bridge.response().await, &probe, -32000, "lifecycle");
    bridge
        .send(&json!({"jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":"server-discover-probe-1"}}))
        .await;
    bridge.send(&request(json!("early-ping"), "ping")).await;
    assert_eq!(
        bridge.response().await,
        json!({"jsonrpc":"2.0","id":"early-ping","result":{}}),
        "a ping before initialize is answered without a server request"
    );

    let init = initialize(json!(0));
    bridge.send(&init).await;
    let captured = fixture.request().await;
    assert_request(&captured, &fixture.origin, &init, false);
    captured.respond(Reply::json(&init_result(json!(0))));
    assert_eq!(bridge.response().await, init_result(json!(0)));
    let notification = initialized();
    bridge.send(&notification).await;
    let captured = fixture.request().await;
    assert_request(&captured, &fixture.origin, &notification, true);
    captured.respond(Reply::notification());
    exchange_value(
        &mut bridge,
        &mut fixture,
        request(json!(1), "tools/list"),
        result(json!(1), json!({"tools":[]})),
    )
    .await;

    let finished = bridge.finish(true).await;
    assert!(finished.status.success());
    assert!(finished.remaining_output.is_empty());
    assert!(finished.diagnostic.is_empty());
    assert_eq!(finished.frames.len(), 4);
    assert_eq!(
        fixture.finish().await.len(),
        3,
        "refused and locally answered messages never reach the server"
    );
}

#[tokio::test]
async fn bounded_frames_serial_backpressure_and_broken_stdout_release_the_actual_process() {
    for (bytes, close_input, code, category) in [
        (vec![b'x'; FRAME_LIMIT + 1], false, -32600, "input"),
        (vec![b'{', 0xff, b'}', b'\n'], false, -32700, "input"),
        (
            b"{MALFORMED_INPUT_CANARY}\n".to_vec(),
            false,
            -32700,
            "jsonrpc",
        ),
        (
            serde_json::to_vec(&initialize(json!(1))).unwrap(),
            true,
            -32600,
            "input",
        ),
        (
            b"{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"initialize\"}\n".to_vec(),
            false,
            -32600,
            "jsonrpc",
        ),
        (
            b"{\"jsonrpc\":\"2.0\",\"id\":999,\"id\":1,\"method\":\"initialize\"}\n".to_vec(),
            false,
            -32600,
            "jsonrpc",
        ),
        (
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"method\":\"ping\"}\n".to_vec(),
            false,
            -32600,
            "jsonrpc",
        ),
        (
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{},\"params\":{}}\n".to_vec(),
            false,
            -32600,
            "jsonrpc",
        ),
    ] {
        let fixture = Fixture::start().await;
        let mut bridge = Bridge::start(&fixture.origin, ORG);
        bridge.bytes(&bytes).await;
        if close_input {
            drop(bridge.input.take());
        }
        assert_error(&bridge.response().await, &Value::Null, code, category);
        let finished = bridge.finish(false).await;
        assert_failure(&finished);
        assert_eq!(finished.frames.len(), 1);
        assert!(fixture.finish().await.is_empty());
    }

    let fixture = Fixture::start().await;
    let bridge = Bridge::start(&fixture.origin, ORG);
    let finished = bridge.finish(true).await;
    assert!(finished.status.success());
    assert!(finished.frames.is_empty());
    assert!(finished.remaining_output.is_empty());
    assert!(finished.diagnostic.is_empty());
    assert!(fixture.finish().await.is_empty());

    let mut fixture = Fixture::start().await;
    let mut bridge = Bridge::start(&fixture.origin, ORG);
    negotiate(&mut bridge, &mut fixture, false).await;
    let mut exact = request(json!(20), "ping");
    exact["params"] = json!({"_meta":{"padding":""}});
    let empty_length = serde_json::to_vec(&exact).unwrap().len();
    exact["params"]["_meta"]["padding"] = json!("x".repeat(FRAME_LIMIT - empty_length));
    assert_eq!(serde_json::to_vec(&exact).unwrap().len(), FRAME_LIMIT);
    exchange_value(
        &mut bridge,
        &mut fixture,
        exact,
        result(json!(20), json!({})),
    )
    .await;

    let first = request(json!(21), "ping");
    bridge.send(&first).await;
    let captured = fixture.request().await;
    assert_request(&captured, &fixture.origin, &first, true);
    let first_reply = result(json!(21), json!({"order":1}));
    let (reply, headers, release) = Reply::json(&first_reply).held();
    captured.respond(reply);
    timeout(WAIT, headers).await.unwrap().unwrap();
    let second = request(json!(22), "ping");
    let third = request(json!(23), "ping");
    let mut queued = serde_json::to_vec(&second).unwrap();
    queued.push(b'\n');
    queued.extend_from_slice(&serde_json::to_vec(&third).unwrap());
    queued.push(b'\n');
    bridge.bytes(&queued).await;
    drop(bridge.input.take());
    // The first request and its written headers establish the phase. Observe
    // the request channel while its body is still explicitly unavailable;
    // this deadline is an absence check, not an arrival sleep.
    assert!(
        timeout(Duration::from_millis(200), fixture.requests.recv())
            .await
            .is_err(),
        "queued input started a second POST while the first response was held"
    );
    release.send(()).unwrap();
    assert_eq!(bridge.response().await, first_reply);
    for (message, id, prior) in [(second, 22, 4), (third, 23, 5)] {
        let captured = fixture.request().await;
        assert_request(&captured, &fixture.origin, &message, true);
        assert_eq!(
            captured.seen.responses_released_at_arrival, prior,
            "queued POST arrived before its predecessor's response was released"
        );
        let response = result(json!(id), json!({"order":id}));
        let (reply, headers, release) = Reply::json(&response).held();
        captured.respond(reply);
        timeout(WAIT, headers).await.unwrap().unwrap();
        if id == 22 {
            assert!(
                timeout(Duration::from_millis(200), fixture.requests.recv())
                    .await
                    .is_err(),
                "the next queued POST bypassed its predecessor's held response"
            );
        }
        release.send(()).unwrap();
        assert_eq!(bridge.response().await, response);
    }
    let finished = bridge.finish(false).await;
    assert!(finished.status.success());
    assert!(finished.remaining_output.is_empty());
    assert!(finished.diagnostic.is_empty());
    assert_eq!(finished.frames.len(), 5);
    assert_eq!(fixture.finish().await.len(), 6);

    let mut fixture = Fixture::start().await;
    let mut bridge = Bridge::start(&fixture.origin, ORG);
    negotiate(&mut bridge, &mut fixture, false).await;
    bridge.send(&request(json!(30), "ping")).await;
    let captured = fixture.request().await;
    drop(bridge.output.take());
    captured.respond(Reply::json(&result(json!(30), json!({}))));
    let finished = bridge.finish(false).await;
    assert_failure(&finished);
    assert!(
        String::from_utf8_lossy(&finished.diagnostic).contains("MCP output could not be written")
    );
    assert_eq!(finished.frames.len(), 1);
    assert_eq!(
        fixture.finish().await.len(),
        3,
        "broken output terminates while stdin remains open"
    );
}
