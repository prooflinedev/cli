use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::Json;
use axum::extract::Form;
use axum::response::{IntoResponse as _, Redirect};
use axum::routing::{get, post};
use tokio::task::JoinHandle;

use super::*;

#[test]
fn ssh_disallows_an_automatic_browser_even_with_a_forwarded_display() {
    assert!(!has_local_browser_session(|name| name == "SSH_CONNECTION"));
    assert!(!has_local_browser_session(|name| matches!(
        name,
        "SSH_CONNECTION" | "DISPLAY"
    )));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_requires_a_display_or_wsl_integration() {
    assert!(!has_local_browser_session(|_| false));
    for session in ["DISPLAY", "WAYLAND_DISPLAY", "WSL_INTEROP"] {
        assert!(has_local_browser_session(|name| name == session));
    }
}

const TEST_CODE: &str = "some code+with&escaping";
const RESOURCE: &str = "https://api.example.test/v2";
const SCOPES: &str = "reviews:read findings:read";
type Params = BTreeMap<String, String>;

struct Clerk {
    client: PublicClient,
    requests: Arc<Mutex<Vec<Params>>>,
    exchanges: Arc<AtomicUsize>,
    followed_redirects: Arc<AtomicUsize>,
    server: JoinHandle<()>,
}

impl Drop for Clerk {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Clerk {
    async fn start(callback: fn(&mut Url), redirect_exchange: bool) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let base = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let requests = Arc::new(Mutex::new(Vec::<Params>::new()));
        let authorizations = requests.clone();
        let authorize = get(move |Query(params): Query<Params>| async move {
            assert_eq!(params["client_id"], "public-cli");
            assert_eq!(params["instance"], "fixture");
            assert_eq!(params["resource"], RESOURCE);
            assert_eq!(params["response_type"], "code");
            assert_eq!(params["code_challenge_method"], "S256");
            assert_eq!(params["scope"], SCOPES);
            assert_eq!(URL_SAFE_NO_PAD.decode(&params["state"]).unwrap().len(), 32);
            assert!(!params.contains_key("code_verifier"));
            let mut url = Url::parse(&params["redirect_uri"]).unwrap();
            assert_eq!(url.scheme(), "http");
            assert_eq!(url.host_str(), Some("127.0.0.1"));
            assert!(url.port().is_some_and(|port| port != 0));
            assert_eq!(url.path(), "/callback");
            assert!(url.query().is_none());
            url.query_pairs_mut()
                .extend_pairs([("state", params["state"].as_str()), ("code", TEST_CODE)]);
            callback(&mut url);
            authorizations.lock().unwrap().push(params);
            Redirect::to(url.as_str())
        });

        let exchanges = Arc::new(AtomicUsize::new(0));
        let count = exchanges.clone();
        let authorizations = requests.clone();
        let token = post(
            move |headers: axum::http::HeaderMap, Form(form): Form<Params>| async move {
                count.fetch_add(1, Ordering::SeqCst);
                let requests = authorizations.lock().unwrap();
                let auth = requests.last().unwrap();
                assert_eq!(form.len(), 6);
                assert!(!headers.contains_key(header::AUTHORIZATION));
                assert_eq!(form["client_id"], auth["client_id"]);
                assert_eq!(form["redirect_uri"], auth["redirect_uri"]);
                assert_eq!(form["resource"], auth["resource"]);
                assert_eq!(form["grant_type"], "authorization_code");
                assert_eq!(form["code"], TEST_CODE);
                let verifier = &form["code_verifier"];
                assert_eq!(URL_SAFE_NO_PAD.decode(verifier).unwrap().len(), 32);
                assert_ne!(verifier, &auth["state"]);
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
                    auth["code_challenge"]
                );
                if redirect_exchange {
                    Redirect::temporary("/elsewhere").into_response()
                } else {
                    Json(serde_json::json!({"access_token": "fixture-bearer", "token_type": "Bearer"})).into_response()
                }
            },
        );
        let followed_redirects = Arc::new(AtomicUsize::new(0));
        let redirects = followed_redirects.clone();
        let app = Router::new()
            .route("/authorize", authorize)
            .route("/token", token)
            .route(
                "/elsewhere",
                post(move || async move {
                    redirects.fetch_add(1, Ordering::SeqCst);
                }),
            );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            client: PublicClient {
                client_id: "public-cli".to_owned(),
                authorization_endpoint: base.join("/authorize?instance=fixture").unwrap(),
                token_endpoint: base.join("/token").unwrap(),
                resource: Url::parse(RESOURCE).unwrap(),
            },
            requests,
            exchanges,
            followed_redirects,
            server,
        }
    }

    async fn login(&self, status: StatusCode) -> Result<SecretString> {
        let scopes = SCOPES
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let (send_url, url) = oneshot::channel();
        let login =
            self.client
                .authorize_with(&scopes, Duration::from_secs(5), 0, |url, _| async move {
                    send_url.send(url).unwrap();
                    Ok(())
                });
        let browser = async {
            let response = crate::api::client_builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(url.await.unwrap())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = response.text().await.unwrap();
            assert!(!body.contains(TEST_CODE));
        };
        let (result, ()) = tokio::join!(login, browser);
        result.map(|signed| signed.access_token)
    }
}

#[tokio::test]
async fn exchanges_one_matching_code_per_browser_login() {
    let clerk = Clerk::start(|_| {}, false).await;
    for _ in 0..2 {
        let token = clerk.login(StatusCode::OK).await.unwrap();
        assert_eq!(token.expose_secret(), "fixture-bearer");
        assert!(!format!("{token:?}").contains("fixture-bearer"));
    }
    assert_eq!(clerk.exchanges.load(Ordering::SeqCst), 2);
    let requests = clerk.requests.lock().unwrap();
    assert_ne!(requests[0]["state"], requests[1]["state"]);
    assert_ne!(requests[0]["code_challenge"], requests[1]["code_challenge"]);
}

#[tokio::test]
async fn refuses_invalid_callbacks_before_exchange() {
    let cases: [fn(&mut Url); 6] = [
        |url| {
            url.set_query(Some("code=code&state=wrong"));
        },
        |url| {
            url.set_path("/other");
        },
        |url| {
            url.query_pairs_mut().append_pair("code", "second");
        },
        |url| {
            url.query_pairs_mut().append_pair("error", "access_denied");
        },
        |url| {
            url.set_query(Some("error=access_denied&state=wrong"));
        },
        |url| {
            let state = url
                .query_pairs()
                .find(|(key, _)| key == "state")
                .unwrap()
                .1
                .into_owned();
            url.query_pairs_mut()
                .clear()
                .extend_pairs([("state", state.as_str()), ("error", "server_error")]);
        },
    ];
    for change in cases {
        let clerk = Clerk::start(change, false).await;
        let error = clerk.login(StatusCode::BAD_REQUEST).await.unwrap_err();
        assert!(!error.is::<AuthorizationRefused>(), "{error}");
        assert_eq!(clerk.exchanges.load(Ordering::SeqCst), 0);
    }
}

/// Observe the lifecycle of the listener passed to Axum, not the state of
/// a port that a subsequent socket could already have reused.
struct ObservedListener {
    socket: Option<TcpListener>,
    closed: Arc<AtomicBool>,
}

impl Listener for ObservedListener {
    type Io = tokio::net::TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        Listener::accept(self.socket.as_mut().unwrap()).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.as_ref().unwrap().local_addr()
    }
}

impl Drop for ObservedListener {
    fn drop(&mut self) {
        drop(self.socket.take());
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn timeout_without_a_callback_skips_token_exchange() {
    let clerk = Clerk::start(|_| {}, false).await;
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let redirect = format!("http://{}{CALLBACK_PATH}", socket.local_addr().unwrap());
    let closed = Arc::new(AtomicBool::new(false));
    let listener = ObservedListener {
        socket: Some(socket),
        closed: Arc::clone(&closed),
    };
    let mut opened = false;
    let result = clerk
        .client
        .authorize_with_listener(
            &[],
            Duration::from_secs(30),
            |url, _| {
                assert_eq!(
                    url.query_pairs()
                        .find(|(key, _)| key == "redirect_uri")
                        .unwrap()
                        .1,
                    redirect
                );
                assert!(!closed.load(Ordering::SeqCst));
                opened = true;
                std::future::ready(Ok(()))
            },
            std::future::ready(Ok(listener)),
        )
        .await;
    assert!(opened);
    assert!(result.unwrap_err().to_string().contains("timed out"));
    assert!(closed.load(Ordering::SeqCst));
    assert_eq!(clerk.exchanges.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn keeps_code_and_verifier_at_the_configured_token_endpoint() {
    let clerk = Clerk::start(|_| {}, true).await;
    assert!(clerk.login(StatusCode::OK).await.is_err());
    assert_eq!(clerk.exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(clerk.followed_redirects.load(Ordering::SeqCst), 0);
}
