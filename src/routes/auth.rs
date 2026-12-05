//! `/login`, `/callback`, `/verify` — Phase 1's OIDC core, scoped to a
//! single provider/base domain per the plan (multi-host resolution for
//! `/verify` lands in Phase 3; silent refresh in Phase 2).
//!
//! PKCE state (verifier, nonce, CSRF state, `rd`) lives entirely in a
//! short-lived, encrypted flow cookie on the user's own browser — never in
//! shared server-side memory. That's what makes the "two concurrent login
//! flows never cross-contaminate" property structural rather than
//! incidental (see the plan's security-review pass re: tinyauth
//! CVE-2026-33544).

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, PrivateCookieJar, SameSite};
use chrono::{Duration as ChronoDuration, Utc};
use cookie::time::Duration as CookieDuration;
use openidconnect::core::CoreAuthenticationFlow;
use openidconnect::{
    AuthorizationCode, CsrfToken, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};

use crate::db;
use crate::host::{cookies_should_be_secure, resolve_incoming_host};
use crate::oidc::CLOCK_SKEW_LEEWAY_SECS;
use crate::redirect::validate_redirect_target;
use crate::state::AppState;
use crate::templates::ErrorPage;

const SESSION_COOKIE_NAME: &str = "authward_session";
/// Flow cookie name over https. The `__Host-` prefix makes browsers refuse
/// a cookie *whose name literally starts with `__Host-`* unless it is
/// `Secure`, `Path=/` and has no `Domain` — so a sibling app on the same
/// base domain can't plant one with `Domain=.example.com`. Without that
/// guarantee an attacker could copy a valid flow cookie out of their own
/// browser (it's opaque ciphertext, but nothing ties it to a browser),
/// plant it on a victim, and send the victim to `/callback` with the
/// attacker's `code`/`state`: login CSRF, signing the victim into the
/// attacker's account.
///
/// The browser's check is on the name's literal bytes, but `cookie`'s
/// `parse_encoded` (which `PrivateCookieJar` uses) percent-decodes cookie
/// *names* too: a sibling can plant `%5F%5FHost-authward_flow` (or
/// `__Host%2Dauthward_flow`, ...) domain-wide — no prefix rules apply to
/// that name — and the jar would hand it back as `__Host-authward_flow`.
/// So `callback` never reads the flow cookie from the jar; it goes through
/// `literal_request_cookie`, which accepts only a pair whose name is
/// byte-for-byte this constant and skips (and reports, for a log line) any
/// other pair that merely decodes to it. The prefix guarantee therefore
/// holds exactly as far as the browser enforces it, and no further.
const FLOW_COOKIE_NAME_SECURE: &str = "__Host-authward_flow";
/// Flow cookie name for the plain-http (dev) case only, where a `__Host-`
/// cookie can't be set at all (it requires `Secure`).
const FLOW_COOKIE_NAME_INSECURE: &str = "authward_flow";
const FLOW_COOKIE_MAX_AGE_MINUTES: i64 = 10;

/// The flow cookie's name for this request: `__Host-authward_flow` whenever
/// cookies are `Secure` (https), plain `authward_flow` only for plain http.
/// Used both when setting the cookie (`start_authorization`) and when
/// reading and removing it (`callback`), so a cookie under the other name —
/// in particular a planted, domain-wide `authward_flow` on an https
/// deployment — is simply never looked at. (Private-cookie encryption also
/// binds the name, so a value can't be moved between names.)
///
/// Note what this does *not* cover: a plain-http request to the auth
/// subdomain reads the unprefixed `authward_flow`, which any sibling app
/// can plant. That's why plain http must be redirected to https in front
/// of authward (Caddy does so by default; see docs/deployment.md) — the
/// literal-name check in `callback` keeps the two names apart, but it
/// can't make the unprefixed one unplantable.
fn flow_cookie_name(headers: &HeaderMap) -> &'static str {
    if cookies_should_be_secure(headers) {
        FLOW_COOKIE_NAME_SECURE
    } else {
        FLOW_COOKIE_NAME_INSECURE
    }
}

/// The `reason` logged when `literal_request_cookie` skips a look-alike
/// name. The same wording the look-alike case used back when it refused
/// the whole lookup, so log searches and alerts keyed on it keep working.
const LOOK_ALIKE_REASON: &str = "percent-encoded look-alike of the cookie name";

/// What `literal_request_cookie` found for one cookie name in the raw
/// `Cookie` request header(s).
#[derive(Debug)]
struct LiteralLookup {
    /// The literal pair, if one can be used.
    cookie: LiteralCookie,
    /// How many pairs were skipped because their raw name differs from the
    /// one asked for but percent-decodes to it. Never used, never fatal —
    /// but nonzero is a sign something under the base domain is planting
    /// cookies, so the caller logs it.
    look_alikes_skipped: usize,
}

/// The literal pair's verdict within a `LiteralLookup`.
#[derive(Debug)]
enum LiteralCookie {
    /// No pair is named exactly that.
    Missing,
    /// The literal name can't be trusted for this request: it appears
    /// more than once, or the one literal pair's value doesn't decode.
    /// The `&'static str` says which, for the log line. (A *look-alike*
    /// name is not a reason to refuse — see `literal_request_cookie`.)
    Refused(&'static str),
    /// Exactly one pair is literally named that, with its value
    /// percent-decoded the same way `Cookie::parse_encoded` (and so
    /// `PrivateCookieJar`) decodes it — i.e. the inverse of the
    /// `Cookie::encoded()` that axum-extra applies when setting a cookie.
    /// Still encrypted: the caller decrypts it.
    Found(Cookie<'static>),
}

/// Finds the cookie named *literally* `name` in the request's raw `Cookie`
/// header(s), ignoring anything else that merely decodes to the same name.
///
/// Why not just `PrivateCookieJar::get`: the jar is built with
/// `Cookie::parse_encoded`, which percent-decodes cookie names as well as
/// values, and keeps only the last cookie of each decoded name. Browsers
/// apply the `__Host-` prefix rules to the name's literal bytes, so a
/// sibling app can set `%5F%5FHost-authward_flow=<ciphertext>;
/// Domain=.example.com` unhindered and the jar would decode the name and
/// decrypt it as if it were the genuine, host-only `__Host-authward_flow`
/// (see `FLOW_COOKIE_NAME_SECURE`). Here, a pair counts only if its name is
/// byte-for-byte `name`.
///
/// A look-alike — a raw name that differs from `name` but decodes to it —
/// is skipped and counted in `look_alikes_skipped`, *not* treated as a
/// reason to refuse. Its value is never read, so whether one is present
/// can't change which cookie gets decrypted: there is no header-order coin
/// toss to guard against. Refusing on it would add no safety and would
/// hand any sibling app on the base domain a denial of service — plant
/// `%5F%5FHost-authward_flow=x; Domain=.example.com` once and every login
/// in that browser fails with "Login expired" until the cookie is cleared.
/// It is still a sign of tampering, which is why the caller logs the count.
///
/// A second *literal* pair does refuse: a browser never sends two for one
/// host-only `Path=/` cookie, and there is no telling which is genuine.
///
/// Splitting mirrors axum-extra's own `cookies_from_request`: every
/// `Cookie` header line that is valid visible ASCII, split on `;`, name =
/// everything before the first `=`, trimmed. Pairs the jar would drop
/// (no `=`, empty name, invalid UTF-8 once decoded) can't alias anything
/// and are ignored, except that a *literal* `name` pair that fails to
/// decode is refused rather than silently treated as absent. Refusal stops
/// the scan, so `look_alikes_skipped` then counts only those seen before
/// it — the caller logs the refusal either way.
fn literal_request_cookie(headers: &HeaderMap, name: &str) -> LiteralLookup {
    let pairs = headers
        .get_all(axum::http::header::COOKIE)
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'));

    let mut found = None;
    let mut look_alikes_skipped = 0;
    let refused = |reason, look_alikes_skipped| LiteralLookup {
        cookie: LiteralCookie::Refused(reason),
        look_alikes_skipped,
    };
    for pair in pairs {
        let raw_name = pair.split_once('=').map_or(pair, |(raw_name, _)| raw_name);
        if raw_name.trim() == name {
            if found.is_some() {
                return refused("cookie name sent more than once", look_alikes_skipped);
            }
            match Cookie::parse_encoded(pair.to_owned()) {
                Ok(cookie) => found = Some(cookie),
                Err(_) => return refused("cookie value failed to decode", look_alikes_skipped),
            }
        } else if Cookie::parse_encoded(pair.to_owned()).is_ok_and(|decoded| decoded.name() == name)
        {
            look_alikes_skipped += 1;
        }
    }
    LiteralLookup {
        cookie: found.map_or(LiteralCookie::Missing, LiteralCookie::Found),
        look_alikes_skipped,
    }
}

#[derive(Deserialize)]
pub struct LoginParams {
    rd: Option<String>,
}

#[derive(Deserialize)]
pub struct TokenParams {
    /// Which configured host's resource to request a token for.
    host: String,
}

#[derive(Deserialize)]
pub struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct FlowState {
    csrf_state: String,
    nonce: String,
    pkce_verifier: String,
    rd: String,
    base_domain: String,
    /// Which provider this login runs against (see
    /// `config::ResolvedHost::provider_key`) — the host named by `rd`'s,
    /// or the `/token` target host's, falling back to the base domain's
    /// default. Recorded on the resulting session.
    provider_key: String,
    /// Set only for a `/token` flow (Phase 5): on success, `/callback`
    /// displays the access token once instead of creating a session.
    token: Option<TokenFlow>,
}

/// What a `/token` flow needs to remember about its target host: the
/// resource to request, and how to tell the user to send the token back.
#[derive(Serialize, Deserialize)]
struct TokenFlow {
    resource: String,
    host: String,
    header: String,
}

fn error_page(status: StatusCode, title: &str, message: &str) -> Response {
    (status, ErrorPage { title, message }).into_response()
}

/// `/callback`'s error responses carry the jar so the flow cookie's
/// removal actually reaches the browser; otherwise a failed callback
/// leaves the (still-valid) flow state sitting there for ten minutes.
fn error_page_clearing_flow(
    jar: PrivateCookieJar,
    status: StatusCode,
    title: &str,
    message: &str,
) -> Response {
    (jar, error_page(status, title, message)).into_response()
}

/// CSRF guard for the state-changing POST routes, on top of SameSite=Lax —
/// which is no help against a compromised sibling app on the same base
/// domain, since that's same-*site*. Browsers send `Sec-Fetch-Site` and
/// `Origin` on cross-origin POSTs; either one with a foreign value is
/// refused. A request with neither is a non-browser client and passes:
/// CSRF is a browser problem. Returns the 403 to send when refused.
fn same_origin_denial(headers: &HeaderMap, auth_subdomain: &str) -> Option<Response> {
    let denied = || {
        tracing::warn!("cross-origin POST to a state-changing route refused");
        error_page(
            StatusCode::FORBIDDEN,
            "Request refused",
            "This action can only be taken from the account page itself.",
        )
    };
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !matches!(site, "same-origin" | "none")
    {
        return Some(denied());
    }
    if let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        let same_origin = url::Url::parse(origin)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case(auth_subdomain)))
            .unwrap_or(false);
        if !same_origin {
            return Some(denied());
        }
    }
    None
}

/// `/verify`'s 401. For a GET it carries the login URL Caddy should
/// redirect to as `X-Login-Url`, built here with the original request URL properly
/// query-encoded inside `rd` — a Caddyfile `redir ...?rd={scheme}://{host}{uri}`
/// embeds the original URI raw, so any `&` in its query string truncates
/// `rd`. The Caddyfile reads it back as `{http.reverse_proxy.header.X-Login-Url}`.
fn unauthorized(
    state: &AppState,
    headers: &HeaderMap,
    host: &str,
    resolved_host: &crate::config::ResolvedHost,
) -> Response {
    // Only a GET (or HEAD) can be replayed by redirecting the browser
    // through login and back: the redirect chain ends in a GET of the
    // original URL, so a POST/PUT/DELETE whose session expired would
    // reach the app as a bodiless GET of its action URL. Per the plan's
    // locked-in decision, that case gets a plain "please resubmit" page
    // instead — a 401 *without* `X-Login-Url`, which the Caddyfile's
    // `@denied` matcher requires before it redirects, so Caddy relays
    // this page as-is. Caddy sets `X-Forwarded-Method`; without it
    // (direct calls, tests) the request is assumed to be a GET.
    let method = headers
        .get("x-forwarded-method")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("GET");
    if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
        return error_page(
            StatusCode::UNAUTHORIZED,
            "Session expired",
            "Your session expired before this request was submitted. Go back, sign in again if prompted, and resubmit.",
        );
    }

    let mut response = StatusCode::UNAUTHORIZED.into_response();
    let Some(base_domain) = state.config.base_domains.get(&resolved_host.base_domain) else {
        return response;
    };
    let proto = match headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
    {
        Some(p) if p.eq_ignore_ascii_case("http") => "http",
        _ => "https",
    };
    let uri = headers
        .get("x-forwarded-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/");
    let Ok(mut login) = url::Url::parse(&format!("https://{}/login", base_domain.auth_subdomain))
    else {
        return response;
    };
    login
        .query_pairs_mut()
        .append_pair("rd", &format!("{proto}://{host}{uri}"));
    if let Ok(value) = HeaderValue::from_str(login.as_str()) {
        response.headers_mut().insert("x-login-url", value);
    }
    response
}

/// Per-IP rate limit on `/login`/`/token` and `/callback` (Phase 9).
/// Returns `Some(response)` when the request should be rejected; `None`
/// means proceed. Fails open (no limiting) when the client IP can't be
/// determined — an unavailable `X-Forwarded-For` is treated as
/// "can't rate-limit this one" rather than a reason to block everyone.
fn rate_limit_check(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    let ip = crate::ratelimit::client_ip(headers)?;
    if state.login_rate_limiter.check(ip) {
        None
    } else {
        tracing::info!(%ip, "rate limit exceeded on login/callback");
        Some(error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests",
            "Please wait a moment before trying again.",
        ))
    }
}

/// `auth.<base_domain>` requests resolve to a base domain by matching the
/// incoming `Host`/`X-Forwarded-Host` against each configured base
/// domain's `auth_subdomain` — this is *not* the per-app host lookup
/// (`X-Forwarded-Host` of the protected app), which is Phase 3.
fn base_domain_for_auth_host<'a>(
    state: &'a AppState,
    host: &str,
) -> Option<&'a crate::config::BaseDomain> {
    state
        .config
        .base_domains
        .values()
        .find(|bd| bd.auth_subdomain.eq_ignore_ascii_case(host))
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LoginParams>,
    jar: PrivateCookieJar,
) -> Response {
    start_authorization(&state, &headers, jar, params.rd, None, None).await
}

/// The provider a `/login` should run against: whichever the host in the
/// (already validated, same-base-domain) `rd` uses, so a redirect from a
/// host with an `idp` override logs in at *that* IdP. Anything else —
/// no `rd`, an unconfigured host, the auth subdomain itself — is the base
/// domain's default.
fn provider_key_for_redirect(
    state: &AppState,
    rd: &str,
    base_domain: &crate::config::BaseDomain,
) -> String {
    url::Url::parse(rd)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .and_then(|host| state.config.resolve_host(&host))
        .filter(|resolved| resolved.base_domain == base_domain.name)
        .map(|resolved| resolved.provider_key.clone())
        .unwrap_or_else(|| base_domain.idp.clone())
}

/// `/token` helper (Phase 5): authenticates the user exactly like `/login`,
/// but adds `resource=<host's resource>` to the authorization request so
/// the IdP scopes the issued access token to it, and displays that token
/// once on `/callback` instead of creating a session.
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<TokenParams>,
    jar: PrivateCookieJar,
) -> Response {
    let Some(host) = resolve_incoming_host(&headers) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Bad request",
            "Missing Host header.",
        );
    };
    let Some(auth_base_domain) = base_domain_for_auth_host(&state, &host) else {
        return error_page(
            StatusCode::BAD_GATEWAY,
            "Unknown auth host",
            "This host isn't configured as an auth subdomain for any base domain.",
        );
    };

    let Some(target_host) = state.config.hosts.get(&params.host.to_ascii_lowercase()) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Unknown host",
            "That host isn't configured on this service.",
        );
    };
    if target_host.base_domain != auth_base_domain.name {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Wrong auth domain",
            "That host belongs to a different base domain than this auth subdomain.",
        );
    }
    let Some(resource) = target_host.resource.clone() else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "No API resource configured",
            "This host has no `resource` configured, so no API token can be issued for it.",
        );
    };

    start_authorization(
        &state,
        &headers,
        jar,
        None,
        Some(TokenFlow {
            resource,
            host: params.host.to_ascii_lowercase(),
            header: target_host.token_header.clone(),
        }),
        Some(target_host.provider_key.clone()),
    )
    .await
}

/// Shared by `/login` and `/token`: resolves the auth subdomain to its
/// base domain, builds the authorization URL (with PKCE/state/nonce, and
/// `resource` when requesting an API token), and stashes everything the
/// eventual `/callback` needs in an encrypted flow cookie.
async fn start_authorization(
    state: &AppState,
    headers: &HeaderMap,
    jar: PrivateCookieJar,
    rd: Option<String>,
    token: Option<TokenFlow>,
    provider_key: Option<String>,
) -> Response {
    if let Some(response) = rate_limit_check(state, headers) {
        return response;
    }

    let Some(host) = resolve_incoming_host(headers) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Bad request",
            "Missing Host header.",
        );
    };
    let Some(base_domain) = base_domain_for_auth_host(state, &host) else {
        return error_page(
            StatusCode::BAD_GATEWAY,
            "Unknown auth host",
            "This host isn't configured as an auth subdomain for any base domain.",
        );
    };

    let rd = rd
        .as_deref()
        .and_then(|rd| validate_redirect_target(rd, &base_domain.name))
        .unwrap_or_else(|| format!("https://{}/", base_domain.auth_subdomain));

    let provider_key =
        provider_key.unwrap_or_else(|| provider_key_for_redirect(state, &rd, base_domain));
    let Some(runtime) = state.provider_runtime(&provider_key) else {
        tracing::warn!(provider_key, "login refused: provider not yet discovered");
        return error_page(
            StatusCode::BAD_GATEWAY,
            "Provider unavailable",
            "The identity provider for this site can't be reached right now. Please try again in a minute.",
        );
    };
    // One discovered client per IdP, shared by every domain that uses it;
    // the redirect URI is this domain's own `/callback`.
    let oidc_client = runtime
        .client
        .clone()
        .set_redirect_uri(base_domain.redirect_url());

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

    let mut request = oidc_client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("email".to_string()))
        .add_scope(Scope::new("profile".to_string()))
        .set_pkce_challenge(pkce_challenge);
    if runtime.supports_groups_scope {
        // Needed for `required_group`: most IdPs (Pocket ID included) only
        // put group membership in the token/userinfo when this scope is
        // explicitly requested. Skipped for providers whose discovery
        // document advertises `scopes_supported` without `groups` — some
        // IdPs reject an `authorize` request for a scope they don't list,
        // rather than silently ignoring it.
        request = request.add_scope(Scope::new("groups".to_string()));
    }
    if let Some(token) = &token {
        // RFC 8707 resource indicator, so the IdP scopes the issued
        // access token's audience to this specific resource.
        request = request.add_extra_param("resource", token.resource.clone());
    }
    let (auth_url, csrf_token, nonce) = request.url();

    let flow = FlowState {
        csrf_state: csrf_token.secret().clone(),
        nonce: nonce.secret().clone(),
        pkce_verifier: pkce_verifier.secret().clone(),
        rd,
        base_domain: base_domain.name.clone(),
        provider_key,
        token,
    };
    let flow_json = match serde_json::to_string(&flow) {
        Ok(json) => json,
        Err(_) => {
            return error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
                "Failed to start login.",
            );
        }
    };

    // Host-only (no `Domain`), `Path=/` and — over https — `Secure`: all
    // three are required by the `__Host-` prefix `flow_cookie_name` picks.
    let flow_cookie = Cookie::build((flow_cookie_name(headers), flow_json))
        .path("/")
        .http_only(true)
        .secure(cookies_should_be_secure(headers))
        .same_site(SameSite::Lax)
        .max_age(CookieDuration::minutes(FLOW_COOKIE_MAX_AGE_MINUTES))
        .build();
    let jar = jar.add(flow_cookie);

    (jar, Redirect::to(auth_url.as_str())).into_response()
}

pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
    jar: PrivateCookieJar,
) -> Response {
    if let Some(response) = rate_limit_check(&state, &headers) {
        return response;
    }

    // The flow cookie is decrypted from the one raw pair literally named
    // `flow_cookie_name` — never from `jar.get`, which would also accept a
    // percent-encoded look-alike name that browsers don't hold to the
    // `__Host-` rules (see `literal_request_cookie`). A look-alike is
    // skipped — the literal pair, if any, is used as if it weren't there —
    // so planting one can't block logins; it is only logged. A duplicated
    // literal name (or one whose value won't decode) gets the same "Login
    // expired" as no cookie at all: nothing in the response tells an
    // attacker which check tripped.
    let flow_cookie_name = flow_cookie_name(&headers);
    let lookup = literal_request_cookie(&headers, flow_cookie_name);
    if lookup.look_alikes_skipped > 0 {
        tracing::warn!(
            cookie = flow_cookie_name,
            reason = LOOK_ALIKE_REASON,
            count = lookup.look_alikes_skipped,
            "callback flow cookie look-alike ignored — possible planted cookie (login CSRF attempt)"
        );
    }
    let flow_cookie = match lookup.cookie {
        LiteralCookie::Found(raw) => {
            let mut raw_jar = cookie::CookieJar::new();
            raw_jar.add_original(raw);
            raw_jar.private(&state.cookie_key).get(flow_cookie_name)
        }
        LiteralCookie::Missing => None,
        LiteralCookie::Refused(reason) => {
            tracing::warn!(
                cookie = flow_cookie_name,
                reason,
                "callback flow cookie refused — possible planted cookie (login CSRF attempt)"
            );
            None
        }
    };
    let Some(flow_cookie) = flow_cookie else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Login expired",
            "Your login session expired or was already used. Please try logging in again.",
        );
    };
    // The removal must match the original's `Path` and, for a `__Host-`
    // cookie, carry `Secure` — browsers ignore a `__Host-` Set-Cookie
    // without it, which would leave the used flow cookie in place.
    let jar = jar.clone().remove(
        Cookie::build(flow_cookie_name)
            .path("/")
            .secure(cookies_should_be_secure(&headers))
            .build(),
    );

    let flow: FlowState = match serde_json::from_str(flow_cookie.value()) {
        Ok(flow) => flow,
        Err(_) => {
            return error_page_clearing_flow(
                jar,
                StatusCode::BAD_REQUEST,
                "Login expired",
                "Please try logging in again.",
            );
        }
    };

    if let Some(error) = params.error {
        tracing::warn!(error, description = ?params.error_description, "identity provider returned an error");
        return error_page_clearing_flow(
            jar,
            StatusCode::BAD_GATEWAY,
            "Login failed",
            "The identity provider declined the login request.",
        );
    }

    let Some(returned_state) = params.state else {
        return error_page_clearing_flow(
            jar,
            StatusCode::BAD_REQUEST,
            "Login failed",
            "Missing state parameter.",
        );
    };
    // Constant-time: the state value is compared against attacker-
    // influenceable input (the callback query string), so a naive `!=`
    // could in principle leak timing information about the real value —
    // standard JWT/cookie-signing libraries already do this internally
    // for their own comparisons, but this one is ours (Phase 11).
    use subtle::ConstantTimeEq;
    if returned_state
        .as_bytes()
        .ct_eq(flow.csrf_state.as_bytes())
        .unwrap_u8()
        != 1
    {
        tracing::warn!("callback state mismatch — possible CSRF or stale flow cookie");
        return error_page_clearing_flow(
            jar,
            StatusCode::BAD_REQUEST,
            "Login failed",
            "Invalid login state.",
        );
    }

    let Some(code) = params.code else {
        return error_page_clearing_flow(
            jar,
            StatusCode::BAD_REQUEST,
            "Login failed",
            "Missing authorization code.",
        );
    };

    let Some(runtime) = state.provider_runtime(&flow.provider_key) else {
        return error_page_clearing_flow(
            jar,
            StatusCode::BAD_GATEWAY,
            "Provider unavailable",
            "Unknown provider for this login.",
        );
    };
    // The token request must carry the same redirect URI the
    // authorization request used: the flow's domain's `/callback`.
    let Some(flow_domain) = state.config.base_domains.get(&flow.base_domain) else {
        return error_page_clearing_flow(
            jar,
            StatusCode::BAD_GATEWAY,
            "Login failed",
            "Unknown domain for this login.",
        );
    };
    let oidc_client = runtime
        .client
        .clone()
        .set_redirect_uri(flow_domain.redirect_url());

    let token_request = match oidc_client.exchange_code(AuthorizationCode::new(code)) {
        Ok(req) => req,
        Err(err) => {
            tracing::error!(%err, "failed to build token exchange request");
            return error_page_clearing_flow(
                jar,
                StatusCode::BAD_GATEWAY,
                "Login failed",
                "Could not contact the identity provider.",
            );
        }
    };

    let mut token_request =
        token_request.set_pkce_verifier(PkceCodeVerifier::new(flow.pkce_verifier.clone()));
    if let Some(token) = &flow.token {
        // RFC 8707: include the resource indicator on the token request
        // too, not just the authorization request.
        token_request = token_request.add_extra_param("resource", token.resource.clone());
    }

    let token_response = match token_request.request_async(&state.http_client).await {
        Ok(response) => response,
        Err(err) => {
            tracing::error!(%err, "token exchange failed");
            return error_page_clearing_flow(
                jar,
                StatusCode::BAD_GATEWAY,
                "Login failed",
                "The identity provider rejected the login or could not be reached.",
            );
        }
    };

    let Some(id_token) = token_response.id_token() else {
        return error_page_clearing_flow(
            jar,
            StatusCode::BAD_GATEWAY,
            "Login failed",
            "The identity provider did not return an ID token.",
        );
    };

    let verifier = oidc_client
        .id_token_verifier()
        .set_time_fn(|| Utc::now() - ChronoDuration::seconds(CLOCK_SKEW_LEEWAY_SECS))
        .set_issue_time_verifier_fn(|iat| {
            if iat > Utc::now() + ChronoDuration::seconds(CLOCK_SKEW_LEEWAY_SECS) {
                Err(
                    "id_token issued too far in the future (clock skew beyond allowed leeway)"
                        .to_string(),
                )
            } else {
                Ok(())
            }
        });

    let claims = match id_token.claims(&verifier, &Nonce::new(flow.nonce.clone())) {
        Ok(claims) => claims,
        Err(err) => {
            tracing::warn!(?err, "id_token claims verification failed");
            return error_page_clearing_flow(
                jar,
                StatusCode::BAD_GATEWAY,
                "Login failed",
                "Could not verify the identity provider's response.",
            );
        }
    };

    if let Some(token) = &flow.token {
        // /token flow (Phase 5): show the access token once, no session,
        // along with the exact header the host expects it in.
        let access_token = token_response.access_token().secret().clone();
        let (header_name, header_value) = token_header_display(&token.header, &access_token);
        return (
            jar,
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            crate::templates::TokenPage {
                resource: &token.resource,
                host: &token.host,
                header_name: &header_name,
                header_value: &header_value,
                access_token: &access_token,
            },
        )
            .into_response();
    }

    let subject = claims.subject().as_str().to_string();
    // An unverified email is whatever the user typed into their profile;
    // forwarding it as X-Auth-Email would let them impersonate anyone at a
    // backend that keys on email. Verified or nothing.
    let email = match (claims.email(), claims.email_verified()) {
        (Some(email), Some(true)) => Some(email.as_str().to_string()),
        (Some(_), _) => {
            tracing::debug!(
                subject,
                "id_token email is not marked verified; not storing it"
            );
            None
        }
        (None, _) => None,
    };
    let claims_json = crate::oidc::decode_claims_json(&id_token.to_string()).unwrap_or_else(|err| {
        tracing::warn!(%err, "failed to decode id_token claims for group checks; treating as empty");
        serde_json::Value::Null
    });

    let session_id = crate::crypto::random_hex(32);
    let refresh_token = token_response
        .refresh_token()
        .map(|t| state.refresh_cipher.encrypt(t.secret()));
    let ttl = token_response
        .expires_in()
        .unwrap_or(state.config.global.session_ttl_fallback);
    let expires_at = Utc::now()
        + ChronoDuration::from_std(ttl).unwrap_or_else(|_| {
            ChronoDuration::seconds(state.config.global.session_ttl_fallback.as_secs() as i64)
        });
    let user_agent = headers.get("user-agent").and_then(|v| v.to_str().ok());
    // The only place a binding is ever set: the login request's own
    // address, never anything a later `/verify` call claims.
    let client_ip = state
        .config
        .global
        .bind_session_to_client_ip
        .then(|| crate::ratelimit::bound_client_ip(&headers))
        .flatten();

    if let Err(err) = db::create_session(
        &state.db,
        &session_id,
        &flow.base_domain,
        &flow.provider_key,
        &subject,
        email.as_deref(),
        refresh_token,
        expires_at,
        user_agent,
        &claims_json,
        client_ip,
    )
    .await
    {
        tracing::error!(%err, "failed to persist session");
        return error_page_clearing_flow(
            jar,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Login failed",
            "Could not create a session.",
        );
    }

    tracing::info!(
        subject,
        base_domain = flow.base_domain,
        provider_key = flow.provider_key,
        "login succeeded"
    );

    let session_cookie = Cookie::build((SESSION_COOKIE_NAME, session_id))
        .domain(format!(".{}", flow.base_domain))
        .path("/")
        .http_only(true)
        .secure(cookies_should_be_secure(&headers))
        .same_site(SameSite::Lax)
        .build();
    let jar = jar.add(session_cookie);

    (jar, Redirect::to(&flow.rd)).into_response()
}

pub async fn verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: PrivateCookieJar,
) -> Response {
    let Some(host) = resolve_incoming_host(&headers) else {
        tracing::error!("verify: request has no Host or X-Forwarded-Host header");
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let Some(resolved_host) = state.config.resolve_host(&host) else {
        tracing::error!(
            host,
            "verify: no [host] block for this host and no fallback on its domain"
        );
        return StatusCode::UNAUTHORIZED.into_response();
    };

    let uri = headers.get("x-forwarded-uri").and_then(|v| v.to_str().ok());
    let method = headers
        .get("x-forwarded-method")
        .and_then(|v| v.to_str().ok());

    // Bypass paths (Phase 9) skip auth entirely — checked before touching
    // the session/bearer-token logic at all. Caddy carries the original
    // app request's path+query in X-Forwarded-Uri and its method in
    // X-Forwarded-Method; either's absence just means no (method-scoped)
    // bypass can apply (fails closed into normal auth, not open).
    if let Some(uri) = uri
        && crate::bypass::matches_bypass(uri, method, &resolved_host.bypass_paths)
    {
        return cacheable(
            &state,
            resolved_host,
            ok_with_identity("", "", ""),
            None,
            None,
        );
    }

    // No usable session — no cookie at all, or one that no longer names a
    // valid session for this host — falls back to a resource-scoped bearer
    // token (Phase 5), for non-browser clients. A stale cookie must not
    // shadow a good bearer token: a script on a machine whose browser
    // profile once logged in would otherwise get 401s until that cookie
    // expired. Unavailable for this host (no `resource` configured, or
    // provider has no JWKS cache) is not an error — it just means there's
    // nothing left to try, and `bearer_auth` answers with the same 401.
    let Some(cookie) = jar.get(SESSION_COOKIE_NAME) else {
        return bearer_auth(&state, &headers, &host, resolved_host).await;
    };

    let session = match crate::session::verify_session(
        &state,
        cookie.value(),
        &resolved_host.base_domain,
        Some(&resolved_host.provider_key),
        &headers,
    )
    .await
    {
        crate::session::VerifyOutcome::Valid(session) => session,
        crate::session::VerifyOutcome::Invalid => {
            return bearer_auth(&state, &headers, &host, resolved_host).await;
        }
    };

    // Group-membership authorization (Phase 4): no `required_group`
    // configured on this host means no check, any valid login passes. A
    // path matching `path_required_groups` overrides `required_group`
    // entirely for this request rather than adding to it. A request
    // target that can't be safely matched against `path_required_groups`
    // (non-canonical, or matching only case-insensitively) is denied
    // outright rather than falling back to `required_group`, which may
    // be unset or weaker than the override it might have dodged.
    let effective_required_group = match crate::authz::matching_path_required_group(
        uri,
        &resolved_host.path_required_groups,
    ) {
        crate::authz::PathGroupOverride::Override(group) => Some(group),
        crate::authz::PathGroupOverride::NoOverride => resolved_host.required_group.as_deref(),
        crate::authz::PathGroupOverride::Ambiguous => {
            tracing::info!(subject = %session.subject, host, uri, "denied: ambiguous path under path_required_groups");
            return error_page(
                StatusCode::FORBIDDEN,
                "Not authorized",
                "You're signed in, but you don't have access to this application.",
            );
        }
    };
    if let Some(required_group) = effective_required_group
        && !crate::authz::has_required_group(
            &session.claims_json,
            &resolved_host.group_claim_name,
            required_group,
        )
    {
        tracing::info!(subject = %session.subject, host, required_group, "denied: missing required group");
        return error_page(
            StatusCode::FORBIDDEN,
            "Not authorized",
            "You're signed in, but you don't have access to this application.",
        );
    }

    // Cacheable only until the session next needs verify_session's
    // attention: its access/ID token expiring (the refresh that re-checks
    // groups) or its absolute max age, whichever comes first.
    let now = Utc::now();
    let max_age_deadline = session.created_at
        + ChronoDuration::from_std(state.config.global.session_max_age)
            .unwrap_or(ChronoDuration::MAX);
    let valid_for = (session.expires_at.min(max_age_deadline) - now).num_seconds();
    let response = ok_response(
        resolved_host,
        &session.subject,
        session.email.as_deref(),
        &session.claims_json,
    );
    cacheable(&state, resolved_host, response, Some(valid_for), None)
}

/// Lets the proxy cache a successful `/verify` answer: `max-age` is the
/// smaller of `verify_cache_max_age` and `valid_for` (seconds the
/// credential stays good for, `None` for "no credential involved").
/// Anything but a 2xx is returned untouched, so it keeps the blanket
/// `no-store` — a 401 in particular is what Caddy turns into the login
/// redirect, and must never be replayed from a cache.
///
/// `Vary` names every request header the answer depends on: the session
/// cookie, the protected app's host (one cookie spans the whole base
/// domain, but `required_group` is per host), the original path and
/// method when the host has path-dependent rules, and `token_header`
/// when the answer came from an API token. The app's host is listed both
/// as `X-Forwarded-Host` and as `Host`: nginx matches `Vary` against the
/// client's own request, where `X-Forwarded-Host` doesn't exist yet (the
/// proxy adds it) but `Host` is the app's — without it, nginx's default
/// cache key serves one app's 200 for another (see
/// tests/nginx_cache_integration.rs). A cache that ignores `Vary` would
/// serve one user's identity headers to everyone — see docs/deployment.md.
fn cacheable(
    state: &AppState,
    resolved_host: &crate::config::ResolvedHost,
    mut response: Response,
    valid_for: Option<i64>,
    token_header: Option<&str>,
) -> Response {
    let cap = state.config.global.verify_cache_max_age.as_secs();
    let max_age = match valid_for {
        Some(secs) => cap.min(secs.max(0) as u64),
        None => cap,
    };
    if max_age == 0 || !response.status().is_success() {
        return response;
    }

    let mut vary = vec!["cookie", "host", "x-forwarded-host"];
    if !resolved_host.bypass_paths.is_empty() || !resolved_host.path_required_groups.is_empty() {
        vary.extend(["x-forwarded-uri", "x-forwarded-method"]);
    }
    // A cached answer for one client address must not be served to another.
    if state.config.global.bind_session_to_client_ip {
        vary.push("x-forwarded-for");
    }
    vary.extend(token_header);
    let (Ok(cache_control), Ok(vary)) = (
        HeaderValue::from_str(&format!("max-age={max_age}")),
        HeaderValue::from_str(&vary.join(", ")),
    ) else {
        return response;
    };
    let headers = response.headers_mut();
    headers.insert(axum::http::header::CACHE_CONTROL, cache_control);
    headers.insert(axum::http::header::VARY, vary);
    response
}

/// Resource-scoped bearer-token bypass (Phase 5) for non-browser clients.
/// Reached when `/verify` found no session cookie, or one that doesn't
/// name a valid session for this host.
async fn bearer_auth(
    state: &AppState,
    headers: &HeaderMap,
    host: &str,
    resolved_host: &crate::config::ResolvedHost,
) -> Response {
    let Some(resource) = &resolved_host.resource else {
        return unauthorized(state, headers, host, resolved_host);
    };
    let Some(runtime) = state.provider_runtime(&resolved_host.provider_key) else {
        return unauthorized(state, headers, host, resolved_host);
    };
    let cache = &runtime.jwks;
    let Some(token) = headers
        .get(resolved_host.token_header.as_str())
        .and_then(|v| v.to_str().ok())
        .and_then(|v| extract_token(&resolved_host.token_header, v))
    else {
        return unauthorized(state, headers, host, resolved_host);
    };

    match crate::bearer::validate(
        cache,
        &state.http_client,
        resource,
        resolved_host.required_scope.as_deref(),
        token,
    )
    .await
    {
        Ok(claims) => {
            // Group-membership authorization applies to resource-scoped
            // tokens too (Phase 11 decision), not just browser sessions —
            // a host that requires a group shouldn't be reachable via an
            // API token just because that path skipped the check. If the
            // IdP's access tokens don't carry the group claim at all,
            // this fails closed (denies) rather than silently skipping
            // the check, consistent with the rest of this codebase. Same
            // `path_required_groups` override as the cookie-session path,
            // including denying a request target that can't be safely
            // matched against it rather than falling back.
            let uri = headers.get("x-forwarded-uri").and_then(|v| v.to_str().ok());
            let effective_required_group = match crate::authz::matching_path_required_group(
                uri,
                &resolved_host.path_required_groups,
            ) {
                crate::authz::PathGroupOverride::Override(group) => Some(group),
                crate::authz::PathGroupOverride::NoOverride => {
                    resolved_host.required_group.as_deref()
                }
                crate::authz::PathGroupOverride::Ambiguous => {
                    tracing::info!(host = ?resolved_host.host, uri, "bearer token denied: ambiguous path under path_required_groups");
                    return StatusCode::FORBIDDEN.into_response();
                }
            };
            if let Some(required_group) = effective_required_group
                && !crate::authz::has_required_group(
                    &claims,
                    &resolved_host.group_claim_name,
                    required_group,
                )
            {
                tracing::info!(host = ?resolved_host.host, required_group, "bearer token denied: missing required group");
                return StatusCode::FORBIDDEN.into_response();
            }

            let subject = claims
                .get("sub")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            // Same rule as the login path: verified email or nothing.
            let email = claims
                .get("email")
                .and_then(|v| v.as_str())
                .filter(|_| claims.get("email_verified").and_then(|v| v.as_bool()) == Some(true));
            let valid_for = claims
                .get("exp")
                .and_then(|v| v.as_i64())
                .map(|exp| exp - Utc::now().timestamp());
            let response = ok_response(resolved_host, subject, email, &claims);
            cacheable(
                state,
                resolved_host,
                response,
                // `validate` already rejects a token without `exp`; zero
                // here just means "don't cache" if that ever changes.
                Some(valid_for.unwrap_or(0)),
                Some(&resolved_host.token_header),
            )
        }
        Err(err) => {
            tracing::info!(%err, host = ?resolved_host.host, "bearer token rejected");
            unauthorized(state, headers, host, resolved_host)
        }
    }
}

/// Pulls the token out of the configured header's value. `Authorization`
/// must use the `Bearer` scheme (RFC 9110 §11.1: scheme names are
/// case-insensitive, so `bearer` and `BEARER` are the same scheme). Any
/// other header carries the raw token — a leading `Bearer ` is tolerated
/// there too, since people paste it out of habit and it's unambiguous.
fn extract_token<'a>(header: &str, value: &'a str) -> Option<&'a str> {
    let value = value.trim();
    let bearer = value.split_once(' ').and_then(|(scheme, rest)| {
        scheme
            .eq_ignore_ascii_case("bearer")
            .then(|| rest.trim_start())
    });
    let token = if header.eq_ignore_ascii_case("authorization") {
        bearer?
    } else {
        bearer.unwrap_or(value)
    };
    (!token.is_empty()).then_some(token)
}

/// How the token page tells the user to send the token: the header name
/// in conventional casing, and its full value — `Bearer <token>` for
/// `Authorization`, the bare token for anything else.
fn token_header_display(header: &str, access_token: &str) -> (String, String) {
    let name = if header.eq_ignore_ascii_case("authorization") {
        "Authorization".to_string()
    } else if header.eq_ignore_ascii_case(crate::config::DEFAULT_TOKEN_HEADER) {
        "X-Auth-Token".to_string()
    } else {
        // Capitalize each dash-separated word, e.g. `x-api-token` →
        // `X-Api-Token`; header names are case-insensitive on the wire.
        header
            .split('-')
            .map(|word| {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join("-")
    };
    let value = if name == "Authorization" {
        format!("Bearer {access_token}")
    } else {
        access_token.to_string()
    };
    (name, value)
}

const IDENTITY_HEADER_NAMES: [&str; 3] = ["x-auth-user", "x-auth-email", "x-auth-groups"];

/// Every successful `/verify` response carries all three identity headers,
/// even when there's nothing to forward (host has `forward_identity_headers`
/// off, bypass path, no email claim) — as empty values in that case.
///
/// Caddy's `copy_headers` only overwrites a client-supplied header when this
/// response actually carries it; on Caddy 2.10.0–2.11.1 (GHSA-7r4p-vjf4-gxv4)
/// an absent header leaves the client's own `X-Auth-User` in place and
/// forwards it to the backend. Emitting the header unconditionally makes
/// the overwrite happen on every Caddy version. A value that can't be
/// encoded as a header is a hard failure rather than a silently dropped
/// header, for the same reason.
fn ok_with_identity(user: &str, email: &str, groups: &str) -> Response {
    let mut headers = HeaderMap::new();
    for (name, value) in IDENTITY_HEADER_NAMES.iter().zip([user, email, groups]) {
        match HeaderValue::from_str(value) {
            Ok(value) => {
                headers.insert(*name, value);
            }
            Err(_) => {
                tracing::error!(
                    header = name,
                    "identity value is not a valid HTTP header value; refusing to forward"
                );
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }
    (StatusCode::OK, headers).into_response()
}

/// Successful `/verify` response with verified identity (Phase 7) when the
/// host has `forward_identity_headers` enabled. The backend must still be
/// unreachable except through the proxy (see the plan's trust-boundary
/// decision) — the overwrite is Caddy's job, not something this response
/// can enforce by itself.
fn ok_response(
    resolved_host: &crate::config::ResolvedHost,
    subject: &str,
    email: Option<&str>,
    claims_json: &serde_json::Value,
) -> Response {
    if !resolved_host.forward_identity_headers {
        return ok_with_identity("", "", "");
    }

    let groups = match claims_json.get(&resolved_host.group_claim_name) {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(","),
        Some(serde_json::Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    ok_with_identity(subject, email.unwrap_or(""), &groups)
}

#[derive(Deserialize)]
pub struct RevokeParams {
    /// A `session::session_handle`, never a raw session ID.
    session: String,
}

/// `/` overview page (Phase 6): who's logged in, their other active
/// sessions on this base domain, and links to request an API token for
/// any host that has one configured. Behind normal auth, exactly like a
/// protected app — redirects to `/login` if there's no valid session.
pub async fn overview(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: PrivateCookieJar,
) -> Response {
    let Some(host) = resolve_incoming_host(&headers) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Bad request",
            "Missing Host header.",
        );
    };
    let Some(base_domain) = base_domain_for_auth_host(&state, &host) else {
        return error_page(
            StatusCode::BAD_GATEWAY,
            "Unknown auth host",
            "This host isn't configured as an auth subdomain for any base domain.",
        );
    };

    let Some(session) = current_session(&state, &jar, &headers, &base_domain.name).await else {
        return redirect_to_login(&base_domain.auth_subdomain);
    };

    let sessions = match db::list_sessions_for_subject(
        &state.db,
        &base_domain.name,
        &session.provider_key,
        &session.subject,
    )
    .await
    {
        Ok(sessions) => sessions,
        Err(err) => {
            tracing::error!(%err, "failed to list sessions for dashboard");
            return error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Error",
                "Could not load your sessions.",
            );
        }
    };

    let session_rows = sessions
        .iter()
        .map(|s| crate::templates::SessionRow {
            handle: crate::session::session_handle(&s.id),
            created_at: s.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            user_agent: s
                .user_agent
                .clone()
                .unwrap_or_else(|| "unknown device".to_string()),
            is_current: s.id == session.id,
        })
        .collect();

    let token_hosts: Vec<&str> = state
        .config
        .hosts
        .values()
        .filter(|h| h.base_domain == base_domain.name && h.resource.is_some())
        .filter_map(|h| h.host.as_deref())
        .collect();

    let name = session
        .claims_json
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    crate::templates::DashboardPage {
        subject: &session.subject,
        name,
        email: session.email.as_deref(),
        sessions: session_rows,
        token_hosts,
    }
    .into_response()
}

/// Logs out a *different* device (Phase 6) — deletes one session row,
/// named by its opaque handle. POST-only (see the router), same-origin
/// only, and the handle is only ever matched against the caller's own
/// sessions on this base domain, so a valid session lets you manage your
/// own other sessions but never anyone else's.
pub async fn revoke_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: PrivateCookieJar,
    Form(params): Form<RevokeParams>,
) -> Response {
    let Some(host) = resolve_incoming_host(&headers) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(base_domain) = base_domain_for_auth_host(&state, &host) else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    if let Some(response) = same_origin_denial(&headers, &base_domain.auth_subdomain) {
        return response;
    }

    let Some(session) = current_session(&state, &jar, &headers, &base_domain.name).await else {
        return redirect_to_login(&base_domain.auth_subdomain);
    };

    match db::list_sessions_for_subject(
        &state.db,
        &base_domain.name,
        &session.provider_key,
        &session.subject,
    )
    .await
    {
        Ok(own_sessions) => {
            match own_sessions
                .iter()
                .find(|s| crate::session::session_handle(&s.id) == params.session)
            {
                Some(target) => {
                    if let Err(err) = db::delete_session(&state.db, &target.id).await {
                        tracing::error!(%err, "failed to revoke session");
                    }
                }
                None => {
                    tracing::warn!(subject = %session.subject, "attempted to revoke a session that isn't theirs; ignoring");
                }
            }
        }
        Err(err) => tracing::error!(%err, "failed to look up sessions to revoke"),
    }

    Redirect::to(&format!("https://{}/", base_domain.auth_subdomain)).into_response()
}

fn redirect_to_login(auth_subdomain: &str) -> Response {
    Redirect::to(&format!("https://{auth_subdomain}/login")).into_response()
}

/// Looks up the caller's own current session from their cookie, requiring
/// it to be valid for `base_domain`. Used by the dashboard routes, which
/// live on the auth subdomain itself rather than behind `forward_auth`.
async fn current_session(
    state: &AppState,
    jar: &PrivateCookieJar,
    headers: &HeaderMap,
    base_domain: &str,
) -> Option<crate::db::Session> {
    let cookie = jar.get(SESSION_COOKIE_NAME)?;
    match crate::session::verify_session(state, cookie.value(), base_domain, None, headers).await {
        crate::session::VerifyOutcome::Valid(session) => Some(session),
        crate::session::VerifyOutcome::Invalid => None,
    }
}

#[derive(Deserialize)]
pub struct LogoutParams {
    rd: Option<String>,
}

/// `/logout` (Phase 8), POST-only (see the router — CSRF hardening,
/// matching `/sessions/revoke`). Always clears the local session
/// regardless of whether the provider supports RP-Initiated Logout;
/// when it does (`end_session_endpoint` from discovery), the browser is
/// sent there afterward so the IdP's own session ends too, rather than
/// just ours.
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LogoutParams>,
    jar: PrivateCookieJar,
) -> Response {
    let Some(host) = resolve_incoming_host(&headers) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Bad request",
            "Missing Host header.",
        );
    };
    let Some(base_domain) = base_domain_for_auth_host(&state, &host) else {
        return error_page(
            StatusCode::BAD_GATEWAY,
            "Unknown auth host",
            "This host isn't configured as an auth subdomain for any base domain.",
        );
    };
    if let Some(response) = same_origin_denial(&headers, &base_domain.auth_subdomain) {
        return response;
    }

    // The IdP to log out of is the one that logged this session in — read
    // before deleting. No session (or a foreign one) means the base
    // domain's default, which is where a stray browser most likely was.
    let mut provider_key = base_domain.idp.clone();
    if let Some(cookie) = jar.get(SESSION_COOKIE_NAME) {
        if let Ok(Some(session)) = db::get_session(&state.db, cookie.value()).await
            && session.base_domain == base_domain.name
        {
            provider_key = session.provider_key;
        }
        if let Err(err) = db::delete_session(&state.db, cookie.value()).await {
            tracing::error!(%err, "failed to delete session on logout");
        }
    }

    // Must match the Domain/Path the session cookie was originally set
    // with, or the browser treats this as removing an unrelated
    // host-only cookie and leaves the real one in place.
    let removal_cookie = Cookie::build((SESSION_COOKIE_NAME, ""))
        .domain(format!(".{}", base_domain.name))
        .path("/")
        .build();
    let jar = jar.remove(removal_cookie);

    // Same open-redirect validation as /login's rd — no separate, less
    // strict path for logout's redirect target (Phase 8's locked-in
    // decision, extending Phase 3's).
    let local_logged_out_url = format!("https://{}/logged-out", base_domain.auth_subdomain);
    let post_logout_target = params
        .rd
        .as_deref()
        .and_then(|rd| validate_redirect_target(rd, &base_domain.name))
        .unwrap_or(local_logged_out_url);

    let end_session_endpoint = state
        .provider_runtime(&provider_key)
        .and_then(|runtime| runtime.end_session_endpoint.clone());
    let redirect_url = match (end_session_endpoint, state.config.idps.get(&provider_key)) {
        (Some(end_session_endpoint), Some(provider)) => {
            let mut url = end_session_endpoint;
            url.query_pairs_mut()
                .append_pair("client_id", &provider.client_id)
                .append_pair("post_logout_redirect_uri", &post_logout_target);
            url.to_string()
        }
        _ => post_logout_target,
    };

    (jar, Redirect::to(&redirect_url)).into_response()
}

/// Local "logged out" confirmation page (Phase 8) — the default
/// post-logout redirect target when the provider has no RP-Initiated
/// Logout support, or when `/logout` itself was reached without one.
pub async fn logged_out() -> Response {
    error_page(StatusCode::OK, "Logged out", "You have been signed out.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cookie_headers(cookie_lines: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for line in cookie_lines {
            headers.append(
                axum::http::header::COOKIE,
                HeaderValue::from_str(line).unwrap(),
            );
        }
        headers
    }

    fn found_value(lookup: LiteralLookup) -> String {
        match lookup.cookie {
            LiteralCookie::Found(cookie) => cookie.value().to_string(),
            other => panic!("expected Found, got {other:?}"),
        }
    }

    fn lookup(lines: &[&str], name: &str) -> LiteralLookup {
        literal_request_cookie(&cookie_headers(lines), name)
    }

    #[test]
    fn literal_request_cookie_finds_the_literal_pair_among_others() {
        let found = lookup(
            &["a=1; __Host-authward_flow=abc; b=2"],
            FLOW_COOKIE_NAME_SECURE,
        );
        assert_eq!(found.look_alikes_skipped, 0);
        assert_eq!(found_value(found), "abc");
        // Across several header lines too.
        assert_eq!(
            found_value(lookup(
                &["a=1", "__Host-authward_flow=abc"],
                FLOW_COOKIE_NAME_SECURE
            )),
            "abc"
        );
    }

    #[test]
    fn literal_request_cookie_decodes_the_value_like_the_jar_does() {
        // axum-extra sets cookies via `Cookie::encoded()`, so the value
        // may arrive percent-encoded; it must come back decoded, exactly
        // as `PrivateCookieJar` would have seen it.
        assert_eq!(
            found_value(lookup(
                &["__Host-authward_flow=a%2Bb%3D"],
                FLOW_COOKIE_NAME_SECURE
            )),
            "a+b="
        );
    }

    #[test]
    fn literal_request_cookie_is_missing_without_a_literal_pair() {
        for lines in [
            &[][..],
            &["a=1; b=2"][..],
            // Only the unprefixed name: never a stand-in for the prefixed one.
            &["authward_flow=abc"][..],
            // Different case: not the same cookie name.
            &["__host-authward_flow=abc"][..],
        ] {
            let found = lookup(lines, FLOW_COOKIE_NAME_SECURE);
            assert!(matches!(found.cookie, LiteralCookie::Missing), "{lines:?}");
            assert_eq!(found.look_alikes_skipped, 0, "{lines:?}");
        }
    }

    #[test]
    fn literal_request_cookie_skips_encoded_look_alikes_and_counts_them() {
        // Alone, a look-alike is never a stand-in for the literal name:
        // the lookup comes back empty-handed (and the caller logs it).
        for lines in [
            &["%5F%5FHost-authward_flow=evil"][..],
            &["__Host%2Dauthward_flow=evil"][..],
            &["_%5fHost-authward_flow=evil"][..],
        ] {
            let found = lookup(lines, FLOW_COOKIE_NAME_SECURE);
            assert!(matches!(found.cookie, LiteralCookie::Missing), "{lines:?}");
            assert_eq!(found.look_alikes_skipped, 1, "{lines:?}");
        }
        // Next to a genuine cookie — in either order, on one header line
        // or several — the genuine value is used and the look-alike's
        // never is, so a planted one can't block (or hijack) a login.
        for lines in [
            &["__Host-authward_flow=good; %5F%5FHost-authward_flow=evil"][..],
            &["%5F%5FHost-authward_flow=evil; __Host-authward_flow=good"][..],
            &["__Host-authward_flow=good", "__Host%2Dauthward_flow=evil"][..],
            &["__Host%2Dauthward_flow=evil", "__Host-authward_flow=good"][..],
        ] {
            let found = lookup(lines, FLOW_COOKIE_NAME_SECURE);
            assert_eq!(found.look_alikes_skipped, 1, "{lines:?}");
            assert_eq!(found_value(found), "good", "{lines:?}");
        }
        // Several are all counted.
        let found = lookup(
            &["%5F%5FHost-authward_flow=x; __Host-authward_flow=good; __Host%2Dauthward_flow=y"],
            FLOW_COOKIE_NAME_SECURE,
        );
        assert_eq!(found.look_alikes_skipped, 2);
        assert_eq!(found_value(found), "good");
        // Same rule for the plain-http name.
        let found = lookup(
            &["authward_flow=good; authward%5Fflow=evil"],
            FLOW_COOKIE_NAME_INSECURE,
        );
        assert_eq!(found.look_alikes_skipped, 1);
        assert_eq!(found_value(found), "good");
    }

    #[test]
    fn literal_request_cookie_refuses_a_duplicated_literal_name() {
        for lines in [
            &["__Host-authward_flow=a; __Host-authward_flow=b"][..],
            &["__Host-authward_flow=a", "__Host-authward_flow=b"][..],
            // A look-alike alongside doesn't rescue it.
            &["__Host-authward_flow=a; %5F%5FHost-authward_flow=x; __Host-authward_flow=b"][..],
        ] {
            assert!(
                matches!(
                    lookup(lines, FLOW_COOKIE_NAME_SECURE).cookie,
                    LiteralCookie::Refused(_)
                ),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn literal_request_cookie_refuses_a_literal_value_that_fails_to_decode() {
        // `%FF` decodes to a byte that isn't UTF-8 — and a look-alike with
        // a decodable value next to it is not used instead.
        for lines in [
            &["__Host-authward_flow=%FF"][..],
            &["__Host-authward_flow=%FF; %5F%5FHost-authward_flow=good"][..],
        ] {
            assert!(
                matches!(
                    lookup(lines, FLOW_COOKIE_NAME_SECURE).cookie,
                    LiteralCookie::Refused("cookie value failed to decode")
                ),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn literal_request_cookie_ignores_unrelated_encoded_names() {
        // Percent-encoded names that decode to something else are none of
        // our business — not even counted as look-alikes.
        let found = lookup(
            &["x%5Fy=1; __Host-authward_flow=abc; %ZZ=2"],
            FLOW_COOKIE_NAME_SECURE,
        );
        assert_eq!(found.look_alikes_skipped, 0);
        assert_eq!(found_value(found), "abc");
    }
}
