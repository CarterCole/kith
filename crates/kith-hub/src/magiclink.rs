//! Sign in with a link sent to a verified email address (spec 7.4.2).
//!
//! ```text
//! login page: POST /oauth/login/email {request_id, email}  → {sent: true}, Set-Cookie
//!             (the mail holds /oauth/login/link?t=…)
//! mailbox:    GET  /oauth/login/link?t=…                   → a page with one button
//!             POST /oauth/login/link {t}                   → {redirect}, hub session
//! ```
//!
//! The hub answers the request the same way for an address it knows and one it does
//! not, and sends only to an address an identity has verified and keeps fresh, so the
//! form tells a stranger nothing; the mail is sent after the answer, so the time it
//! takes says nothing either. The link is spent once and expires in
//! [`LINK_TTL`] seconds. It only works in the browser that asked for it: that browser got
//! a cookie whose hash the hub kept, so a link forwarded, scanned or opened on another
//! device signs in no one. The GET shows a button and spends nothing, because mail
//! scanners fetch links.
//!
//! A mailbox is weaker than a passkey. The sign-in is assurance level 1 with `amr`
//! `["email"]`, an app that asks for more is refused, the session holds only while the
//! address is still this identity's, and it does not open the account page.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Map};

use kith_core::session::KelResolver;
use kith_core::util::{now, random_id};

use crate::contacts::{normalize, Kind, LoginLink};
use crate::oidc::{complete_login, cookie, enc};
use crate::{pages, store, ApiError, Authn, ClientIp, Hub};

pub const LINK_TTL: i64 = 600;
const BINDING_COOKIE: &str = "kith_link";

#[derive(Deserialize)]
pub struct EmailReq {
    request_id: String,
    email: String,
}

/// `POST /oauth/login/email`: send a sign-in link.
pub async fn request(State(h): State<Arc<Hub>>, ip: ClientIp, Json(req): Json<EmailReq>) -> Response {
    if !h.cfg.contacts.magic_links_on() {
        return ApiError(StatusCode::NOT_IMPLEMENTED, "unsupported".into(), "this hub does not send sign-in links".into(), None).into_response();
    }
    let t = now();
    if h.store.request(&req.request_id).ok().flatten().is_none() {
        return ApiError::bad("invalid_request", "this sign-in request expired; go back to the app and try again").into_response();
    }
    let address = match normalize(&req.email) {
        Ok(a) if Kind::of(&a) == Kind::Email => a,
        _ => return ApiError::bad("invalid_request", "enter an email address").into_response(),
    };
    let limit = h.cfg.contacts.send_limit;
    for bucket in [format!("link-addr|{address}"), format!("link-ip|{}", ip.limit_key())] {
        if let Ok(Some(retry)) = h.store.hit(&bucket, limit, t) {
            return ApiError(StatusCode::TOO_MANY_REQUESTS, "rate_limited".into(), format!("too many links requested; try again in {retry}s"), Some(json!({"retry_after": retry}))).into_response();
        }
    }
    // Always set, so a known address and an unknown one look the same.
    let binding = random_id();
    if let Some(rec) = h.store.contact(&address).ok().flatten().filter(|r| t < h.fresh_until(r)) {
        let token = random_id();
        let link = LoginLink { did: rec.did, address: address.clone(), request_id: req.request_id.clone(), binding: store::hash(&binding), expires: t.saturating_add(LINK_TTL) };
        if h.store.put_login_link(&token, &link).is_ok() {
            let rp = &h.cfg.rp_id;
            let url = format!("{}/oauth/login/link?t={}", crate::orgreq::issuer_origin(&h.cfg.issuer), enc(&token));
            let body = format!(
                "Open this link, in the browser where you asked for it, to sign in to {rp}:\n{url}\n\nIt works once and expires in {} minutes. If you did not ask for it, ignore this message: nobody is signed in unless the link is opened.\n",
                LINK_TTL / 60
            );
            // Not waited for: how long the answer takes must not say whether the address
            // has an account.
            let (h, subject) = (h.clone(), format!("Sign in to {rp}"));
            tokio::spawn(async move {
                if let Err(e) = h.send(&address, &subject, &body).await {
                    tracing::warn!("sign-in link not sent: {e}");
                }
            });
        }
    }
    let secure = if h.secure_cookies() { "; Secure" } else { "" };
    let mut r = Json(json!({"sent": true})).into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!("{BINDING_COOKIE}={binding}; Path=/oauth/login; HttpOnly; SameSite=Lax; Max-Age={LINK_TTL}{secure}")).expect("cookie"),
    );
    r
}

/// `GET /oauth/login/link?t=…`: the page the mail opens. It spends nothing.
pub async fn page(Query(q): Query<HashMap<String, String>>) -> Response {
    match q.get("t").filter(|t| !t.is_empty() && t.len() <= 128) {
        Some(t) => pages::link(json!({"t": t})),
        None => pages::message(StatusCode::BAD_REQUEST, "Link not valid", "This sign-in link is incomplete. Ask for a new one."),
    }
}

#[derive(Deserialize)]
pub struct RedeemReq {
    t: String,
}

/// `POST /oauth/login/link`: spend the link and sign in.
pub async fn redeem(State(h): State<Arc<Hub>>, ip: ClientIp, headers: HeaderMap, Json(req): Json<RedeemReq>) -> Response {
    if !h.cfg.contacts.magic_links_on() {
        return ApiError(StatusCode::NOT_IMPLEMENTED, "unsupported".into(), "this hub does not send sign-in links".into(), None).into_response();
    }
    if let Err(r) = h.rate_limit("login", &ip, h.cfg.login_limit) {
        return r;
    }
    let refused = || ApiError::unauthorized("this link is used, expired, or was not asked for in this browser; ask for a new one").into_response();
    let Some(binding) = cookie(&headers, BINDING_COOKIE) else { return refused() };
    let t = now();
    let Some(link) = h.store.take_login_link(&req.t, &store::hash(&binding), t).ok().flatten() else { return refused() };
    // The address may have changed hands since the link was sent.
    let held = h.store.contact(&link.address).ok().flatten().is_some_and(|r| r.did == link.did && t < h.fresh_until(&r));
    let (Some(ar), true, Ok(st)) = (h.store.request(&link.request_id).ok().flatten(), held, h.resolve(&link.did)) else { return refused() };
    let a = Authn { st, dev: None, inst: None, aal: 1, amr: vec!["email".into()], auth_time: t, alias: None, contact: Some(link.address), attrs: Map::new() };
    if a.aal < ar.min_aal {
        return ApiError(
            StatusCode::UNAUTHORIZED,
            "step_up_required".into(),
            format!("this app needs assurance level {}; an emailed link reaches {}. Sign in with a passkey instead", ar.min_aal, a.aal),
            None,
        )
        .into_response();
    }
    let Some((redirect, session)) = complete_login(&h, &link.request_id, ar, a) else {
        return ApiError::bad("invalid_request", "this sign-in request was already used").into_response();
    };
    let mut r = Json(json!({"redirect": redirect})).into_response();
    r.headers_mut().append(header::SET_COOKIE, session);
    r
}
