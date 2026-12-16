//! Sign-in for the web UI and API, through the real router: pages redirect
//! to /login, the API answers 401, sessions and bearer tokens get in, viewers
//! cannot change anything, and agent endpoints stay open to gateway tokens.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use edge_store::auth::{hash_password, new_token, Auth};
use edge_store::{router, PartitionConfig, Store};
use edge_twin::replay::SnapshotPolicy;
use edge_twin::{Dbc, Rules, Twin};
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

fn store_cfg() -> PartitionConfig {
    let rules: Rules = serde_json::from_str(edge_twin::SAMPLE_RULES).unwrap();
    PartitionConfig {
        twin: Twin::new(Dbc::parse(edge_twin::SAMPLE_DBC).unwrap(), rules),
        policy: SnapshotPolicy::default(),
        reorder_window_ns: 50_000_000,
        durable: false,
        segment_events: edge_store::log::DEFAULT_SEGMENT_EVENTS,
        retention: Default::default(),
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    app: axum::Router,
    op_token: String,
    viewer_token: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (op_token, op_hash) = new_token().unwrap();
    let (viewer_token, viewer_hash) = new_token().unwrap();
    let users = format!(
        r#"
session_hours = 2

[[user]]
name = "ana"
role = "operator"
password_hash = "{}"

[[user]]
name = "vic"
role = "viewer"
password_hash = "{}"

[[token]]
name = "ci"
role = "operator"
hash = "{op_hash}"

[[token]]
name = "grafana"
role = "viewer"
hash = "{viewer_hash}"
"#,
        hash_password("correct horse battery").unwrap(),
        hash_password("viewer password 1").unwrap(),
    );
    let path = dir.path().join("auth.toml");
    std::fs::write(&path, users).unwrap();
    let auth = Auth::load(&path, dir.path(), false).unwrap();
    let store = Store::open(dir.path().join("store"), store_cfg()).unwrap().with_auth(auth);
    Fixture { app: router(Arc::new(store)), _dir: dir, op_token, viewer_token }
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn get(path: &str) -> axum::http::request::Builder {
    Request::get(path).header(header::HOST, "store.local")
}

async fn login(app: &axum::Router, name: &str, password: &str) -> Option<String> {
    let form = format!("name={name}&password={}", password.replace(' ', "+"));
    let req = Request::post("/login")
        .header(header::HOST, "store.local")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let (status, headers, _) = send(app, req).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let cookie = headers.get(header::SET_COOKIE)?.to_str().unwrap();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"), "{cookie}");
    Some(cookie.split(';').next().unwrap().to_string())
}

#[tokio::test]
async fn signed_out_requests_are_turned_away() {
    let f = fixture();
    // The UI page sends a browser to the sign-in form.
    let (status, headers, _) = send(&f.app, get("/").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/login");
    // The API answers 401 with a JSON error.
    let (status, headers, body) = send(&f.app, get("/api/gateways").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers.get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");
    assert!(body.contains("sign in required"), "{body}");
    // So does /metrics, and a made-up token.
    let (status, _, _) = send(&f.app, get("/metrics").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let req = get("/api/gateways").header(header::AUTHORIZATION, "Bearer et_nope").body(Body::empty()).unwrap();
    assert_eq!(send(&f.app, req).await.0, StatusCode::UNAUTHORIZED);
    // The sign-in page itself is open.
    let (status, _, body) = send(&f.app, get("/login").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<form"), "{body}");
}

#[tokio::test]
async fn agent_endpoints_stay_open_to_gateway_tokens() {
    let f = fixture();
    // Ingest checks its own gateway token (none configured here, so an
    // empty batch is accepted); sign-in must not stand in the way.
    let req = Request::post("/api/ingest")
        .header(header::HOST, "store.local")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = send(&f.app, req).await;
    assert_ne!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, _, body) = send(&f.app, get("/api/ota/00c0ffee00000001/manifest").body(Body::empty()).unwrap()).await;
    assert_ne!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn sessions_sign_in_and_out() {
    let f = fixture();
    assert!(login(&f.app, "ana", "wrong password").await.is_none());
    let cookie = login(&f.app, "ana", "correct horse battery").await.expect("session cookie");

    let (status, _, body) = send(&f.app, get("/api/me").header(header::COOKIE, &cookie).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let me: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["user"], "ana");
    assert_eq!(me["role"], "operator");
    assert_eq!(me["via"], "session");

    let (status, _, body) = send(&f.app, get("/").header(header::COOKIE, &cookie).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<html"), "UI page");

    // A tampered cookie is refused.
    let mut bad = cookie.clone();
    bad.pop();
    bad.push(if cookie.ends_with('0') { '1' } else { '0' });
    let (status, _, _) = send(&f.app, get("/api/gateways").header(header::COOKIE, &bad).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Sign-out clears the cookie.
    let req = Request::post("/logout").header(header::HOST, "store.local").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
    let (status, headers, _) = send(&f.app, req).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().contains("Max-Age=0"));
}

#[tokio::test]
async fn roles_and_cross_site_posts() {
    let f = fixture();
    let notify_test = |auth: (header::HeaderName, String), origin: Option<&str>| {
        let mut b = Request::post("/api/notify/test").header(header::HOST, "store.local").header(auth.0, auth.1);
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        b.body(Body::empty()).unwrap()
    };
    let bearer = |t: &str| (header::AUTHORIZATION, format!("Bearer {t}"));

    // Viewers read, but cannot act.
    let req = get("/api/gateways").header(header::AUTHORIZATION, format!("Bearer {}", f.viewer_token)).body(Body::empty()).unwrap();
    assert_eq!(send(&f.app, req).await.0, StatusCode::OK);
    let (status, _, body) = send(&f.app, notify_test(bearer(&f.viewer_token), None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("operator"), "{body}");

    // Counterfactual replays change nothing, so viewers may run them (the
    // gateway is unknown here, so the handler answers, not the gate).
    let req = Request::post("/api/gateways/00c0ffee00000001/counterfactual")
        .header(header::HOST, "store.local")
        .header(header::AUTHORIZATION, format!("Bearer {}", f.viewer_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let status = send(&f.app, req).await.0;
    assert_ne!(status, StatusCode::FORBIDDEN);
    assert_ne!(status, StatusCode::UNAUTHORIZED);

    // Operators get past the gate (no notifier configured, so the handler
    // itself says so).
    let (status, _, body) = send(&f.app, notify_test(bearer(&f.op_token), None)).await;
    assert_ne!(status, StatusCode::FORBIDDEN, "{body}");
    assert_ne!(status, StatusCode::UNAUTHORIZED, "{body}");

    // A signed-in operator's cookie from another site is refused; the same
    // origin is fine.
    let cookie = login(&f.app, "ana", "correct horse battery").await.unwrap();
    let (status, _, body) = send(&f.app, notify_test((header::COOKIE, cookie.clone()), Some("https://evil.example"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("cross-site"), "{body}");
    let (status, _, body) = send(&f.app, notify_test((header::COOKIE, cookie), Some("http://store.local"))).await;
    assert_ne!(status, StatusCode::FORBIDDEN, "{body}");

    // A viewer's session cannot act either.
    let cookie = login(&f.app, "vic", "viewer password 1").await.unwrap();
    let (status, _, _) = send(&f.app, notify_test((header::COOKIE, cookie), Some("http://store.local"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn store_without_auth_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("store"), store_cfg()).unwrap();
    let app = router(Arc::new(store));
    let (status, _, body) = send(&app, get("/api/me").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"auth":false}"#);
    assert_eq!(send(&app, get("/api/gateways").body(Body::empty()).unwrap()).await.0, StatusCode::OK);
    // /login just goes home.
    assert_eq!(send(&app, get("/login").body(Body::empty()).unwrap()).await.0, StatusCode::SEE_OTHER);
}
