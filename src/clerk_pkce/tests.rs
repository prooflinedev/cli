use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Json;
use axum::extract::Form;
use axum::response::{IntoResponse as _, Redirect};
use axum::routing::{get, post};
use tokio::task::JoinHandle;

use super::*;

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
        let login = self
            .client
            .authorize_with(&scopes, Duration::from_secs(5), |url| async move {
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
        result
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
    let cases: [fn(&mut Url); 4] = [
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
    ];
    for change in cases {
        let clerk = Clerk::start(change, false).await;
        assert!(clerk.login(StatusCode::BAD_REQUEST).await.is_err());
        assert_eq!(clerk.exchanges.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn timeout_releases_the_callback_listener() {
    let clerk = Clerk::start(|_| {}, false).await;
    let mut redirect = None;
    let result = clerk
        .client
        .authorize_with(&[], Duration::from_secs(30), |url| {
            redirect = url
                .query_pairs()
                .find(|(k, _)| k == "redirect_uri")
                .map(|(_, v)| Url::parse(&v).unwrap());
            std::future::ready(Ok(()))
        })
        .await;
    assert!(result.unwrap_err().to_string().contains("timed out"));
    let port = redirect.unwrap().port().unwrap();
    assert!(
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_err()
    );
    assert_eq!(clerk.exchanges.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn keeps_code_and_verifier_at_the_configured_token_endpoint() {
    let clerk = Clerk::start(|_| {}, true).await;
    assert!(clerk.login(StatusCode::OK).await.is_err());
    assert_eq!(clerk.exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(clerk.followed_redirects.load(Ordering::SeqCst), 0);
}
