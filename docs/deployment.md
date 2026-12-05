# Deployment guide

## What you're deploying

A single Rust binary (`authward`) plus one TOML config file and one
SQLite database file. No external services required — not even the
database is separate. This is deliberate: see the plan's locked-in
"single instance, no HA requirement" decision. There's no clustering
story and no shared session state; if you need authward on more than
one machine, run one instance per deployment, each with its own config
and SQLite file.

## The trust boundary — read this first

authward trusts three things unconditionally, because they're only
supposed to be set by a proxy it trusts, not by end clients:

- `X-Forwarded-Host` (falls back to `Host`) — which host config to apply
- `X-Forwarded-Proto` — whether to set the `Secure` cookie flag
- `X-Forwarded-For` (last hop only) — the client IP used for rate limiting
- `X-Forwarded-Uri` — the original request path, checked against
  `bypass_paths`; a match skips authentication entirely for that
  request. If a client can reach `/verify` directly (see below), it can
  set this header to whatever it wants — so a configured `bypass_paths`
  entry, especially a `/*`-style wildcard covering a whole subtree, is
  only as safe as this trust boundary actually holding.

And on the way out, when a host has `forward_identity_headers = true`,
authward's `/verify` response carries `X-Auth-User` /
`X-Auth-Email` / `X-Auth-Groups`, which Caddy's `copy_headers` then
overwrites onto the request forwarded to the backend app.

None of this is safe unless **both** of the following hold:

1. **authward itself is unreachable except through Caddy.** Bind it
   to `127.0.0.1` (the default) or a private network address, never
   `0.0.0.0` on a host with a public interface, and never put it behind
   a second proxy that doesn't strip/overwrite these headers.
2. **Every backend app is unreachable except through Caddy.** If a
   client can reach `app.example.com`'s backend directly — a
   misconfigured firewall, a second exposed port, a container network
   with no isolation — they can set their own `X-Auth-User` header and
   the backend will trust it, because `copy_headers`' overwrite never
   happens for a request that skipped Caddy entirely.

In practice: put Caddy and every backend app on an internal network with
no other route in (a dedicated Docker network, a private VPC, or
loopback-only binds on a single host), and don't rely on the backend app
itself to defend against a spoofed identity header — it has no way to
tell authward's header apart from a client's.

## Files on disk

| File | Contents | Permissions |
|---|---|---|
| the config file | OIDC client secrets, and (unless you use the env-var overrides below) the cookie-signing and refresh-token-encryption keys | must be `0600` — authward refuses to start if key material lives in a config file that's group/other-readable |
| the SQLite database (`sqlite_path`, default `authward.db`) | session rows: subject, email, encrypted refresh token, expiry, raw ID token claims | chmod'd to `0600` automatically at startup |

As a second layer, authward sets `umask 0o077` for its own process
at startup, so any file it creates defaults to owner-only permissions
even if a call site forgot to `chmod` explicitly.

Secrets can also come from the environment instead of the file:
`AUTHWARD_COOKIE_KEY` and `AUTHWARD_REFRESH_KEY` take precedence
over the config file's `cookie_signing_key` / `refresh_token_encryption_key`
when set — useful for a secrets manager or container orchestrator that
injects env vars rather than files.

## Running it

```sh
authward --config /etc/authward/config.toml
```

There's no daemonization built in — run it under systemd, a container
supervisor, or whatever your platform already uses for long-running
services. It handles `SIGINT`/ctrl-c with a graceful shutdown (finishes
in-flight requests, then exits); there's no separate `SIGTERM` handling
distinct from that.

A minimal systemd unit:

```ini
[Unit]
Description=authward
After=network.target

[Service]
ExecStart=/usr/local/bin/authward --config /etc/authward/config.toml
Restart=on-failure
User=authward
WorkingDirectory=/var/lib/authward

[Install]
WantedBy=multi-user.target
```

Run it as a dedicated non-root user that owns its config and database
directory — nothing here needs root.

### Startup and IdP availability

Every configured `[idp]` is discovered at startup (its
`.well-known/openid-configuration` and JWKS are fetched). A provider
whose IdP can't be reached is logged as an error and retried in the
background every 30 seconds; its hosts answer with a "Provider
unavailable" page at `/login` (and a plain 401 for bearer tokens) until
the retry succeeds, while every other provider's hosts serve normally.
So a restart during one IdP's outage doesn't take the others down with
it. If *no* provider can be discovered, authward refuses to start and
prints every failure — with nothing to serve, a config mistake is the
likelier explanation than an outage, and a crash-loop under systemd's
`Restart=on-failure` is the right way to keep trying.

### Login rate limiting

`/login`, `/token` and `/callback` share a per-client-IP token bucket:
a burst of 20 requests, refilling at 20 per minute. One login costs two
(the `/login` redirect and the `/callback`), so a single address gets
about 10 logins a minute sustained, plus the initial burst. IPv6
clients are keyed per /64, since one subscriber typically holds a whole
/64. There is no per-account lockout — the limit throttles a source
address, never a user, so it can't be turned into a targeted lockout.

The thresholds aren't configurable. They're generous for a household or
a small team, but an office behind a single NAT address logging in en
masse at the same minute can hit them and see "Too many requests" for a
few seconds; `/verify` — every request to an already-signed-in app — is
never rate limited, so existing sessions are unaffected. The client
address comes from the last hop of `X-Forwarded-For`, i.e. what Caddy
itself observed; a second proxy layer or CDN in front of Caddy would
collapse everyone behind it into one bucket unless Caddy is configured
to trust that layer's forwarded address.

## Caddy

See [`deploy/Caddyfile`](../deploy/Caddyfile) for a fully-commented
reference (validated with `caddy adapt`). The shape is: one plain
`reverse_proxy` block for the auth subdomain, and one `forward_auth`
block per protected app with an explicit `handle_response` for the 401
case — `forward_auth` does not redirect on non-2xx by default, it relays
the response verbatim, so without that block a denied request would show
authward's raw 401 instead of sending the user to `/login`. The 401
carries the login URL to redirect to in `X-Login-Url` (with the original
request URL query-encoded inside `rd`); use
`redir * {http.reverse_proxy.header.X-Login-Url} 302` rather than
splicing `{uri}` into a query string yourself, which breaks on any `&`
in the original request.

Match that `handle_response` on *both* the 401 status and the presence
of `X-Login-Url`, as the reference file does. Only a GET (or HEAD) can
be replayed by sending the browser through login and back; a POST, PUT
or DELETE whose session expired would come out of that redirect chain
as a bodiless GET of its action URL. For those authward answers a 401
*without* `X-Login-Url` and a plain "session expired, please go back
and resubmit" page, which Caddy relays as-is. The submitted body is not
buffered or replayed — that's an accepted limitation.

One more trust-boundary note: the session cookie is scoped to
`Domain=.<domain>` — that's what makes single sign-on across the
apps work — so every subdomain under a domain is *same-site* as far
as the browser is concerned. authward's own state-changing routes
(`/logout`, `/sessions/revoke`) additionally check `Origin` /
`Sec-Fetch-Site` so a compromised sibling app can't drive them, but a
sibling app can still *set* a cookie for the whole domain. Only put
apps under one domain that you'd trust with each other's sessions.

That's also why, over https, the short-lived login-flow cookie (PKCE
verifier, `state`, `nonce`) is named `__Host-authward_flow`: browsers
only accept a cookie whose name *literally* starts with `__Host-` if it
is `Secure`, host-only and `Path=/`, so a sibling app can't plant its
own flow cookie on the browser and finish a login into the attacker's
account (login CSRF). The browser's check is on the name's literal
bytes, so a sibling *can* still plant a look-alike such as
`%5F%5FHost-authward_flow` domain-wide; authward's `/callback` therefore
reads only a cookie whose name is byte-for-byte `__Host-authward_flow`.
Any other cookie name that percent-decodes to it is ignored — the login
still completes with the genuine cookie, so planting look-alikes can't
lock users out — and logged as a
`"callback flow cookie look-alike ignored — possible planted cookie"`
warning. If the genuine name itself is sent twice (or its value doesn't
decode), the login is refused ("Login expired", plus a
`"callback flow cookie refused — possible planted cookie"` warning).
Either warning means something under the domain is likely planting
cookies. Only plain-http requests (`X-Forwarded-Proto: http`, for
local development) use the unprefixed `authward_flow`, and an https
`/callback` never reads it. Logins that are in flight when you upgrade
to a version with this change fail once with "Login expired"; signing
in again works.

The unprefixed name *can* be planted by a sibling app, so plain-http
requests to the auth subdomain must never reach authward in production:
redirect http to https in front of it. Caddy does this by default
(automatic HTTPS redirects every `http://` request for a site it serves
over https); if you've turned that off with `auto_https off` or
`disable_redirects`, or put authward behind another proxy, add the
redirect yourself.

The same domain scoping means the browser sends `authward_session` to
every app under the domain, and `forward_auth` passes the original
request — cookie included — on to the backend. A backend that logs,
leaks, or is compromised could therefore replay that cookie as a
single-sign-on session against every sibling app. No backend ever needs
the cookie (identity arrives in the `X-Auth-*` headers), so the
reference Caddyfile strips it with two `header_up Cookie` rewrites on
each app's `reverse_proxy`:

```caddyfile
reverse_proxy localhost:9000 {
	header_up Cookie ";\s*authward_session=[^;]*" ""
	header_up Cookie "^authward_session=[^;]*;?\s*" ""
}
```

The first pattern removes the cookie from the middle or end of the
`Cookie` header, the second from the start; other cookies pass through
untouched. Keep both lines on every app block.

**Requires Caddy v2.11.2 or newer.** Caddy 2.10.0 through 2.11.1 carry
[GHSA-7r4p-vjf4-gxv4](https://github.com/caddyserver/caddy/security/advisories/GHSA-7r4p-vjf4-gxv4):
`copy_headers` only overwrites a client-supplied header when the auth
response includes that header, so a request that arrived with its own
`X-Auth-User` would reach the backend with it intact whenever authward
had nothing to forward. authward defends in depth by sending all three
`X-Auth-*` headers on every successful `/verify` — empty when the host has
`forward_identity_headers = false`, on bypass paths, or when a claim is
absent — so the overwrite always happens. Run a patched Caddy anyway, and
keep `copy_headers X-Auth-User X-Auth-Email X-Auth-Groups` on every
protected host, not just the ones that forward identity. Verified against
v2.11.4.

### Caching `/verify` answers

By default every `/verify` answer is `Cache-Control: no-store`, so the
proxy asks authward on every single request. Setting
`verify_cache_max_age_seconds` in `[global]` makes *successful* (2xx)
answers cacheable, with `Cache-Control: max-age=N` where `N` is the
smallest of:

- `verify_cache_max_age_seconds`,
- the time left until the session's access/ID token expires (the point
  where authward would refresh it and re-check group membership),
- the time left until the session's `session_max_age_seconds`,
- for an API token, the time left until its `exp`.

A 401 (including the one Caddy turns into the login redirect), a 403, and
every other status stay `no-store`, as do all routes other than
`/verify`.

This only helps when the proxy actually caches. Caddy's `forward_auth`
does not, unless you add a cache plugin in front of it; nginx
`auth_request` combined with `proxy_cache` does.

**Security trade-offs — read before enabling:**

- **Logging out or revoking a session doesn't take effect right away.**
  authward deletes the session at once, but a cached 200 keeps letting
  that cookie in until its `max-age` runs out. The same applies to a
  stolen cookie you've revoked, to a user removed from a group, and to
  config changes (a removed bypass path, a newly required group). Keep
  the value short: 60 seconds or less is a reasonable ceiling.
- **The cache key must include everything the answer depends on.** A
  cached 200 carries the `X-Auth-User`/`-Email`/`-Groups` identity
  headers. If the cache serves it for the wrong request, one user's
  identity reaches the backend for everyone else, and a user who may
  only use one app gets into another. authward lists those headers in
  `Vary`: `Cookie`, `Host` and `X-Forwarded-Host` always;
  `X-Forwarded-Uri` and `X-Forwarded-Method` when the host has
  `bypass_paths` or `path_required_groups`; the host's
  `token_header` when the answer came from an API token; and
  `X-Forwarded-For` while `bind_session_to_client_ip` is on (see
  [Binding sessions to the client IP](#binding-sessions-to-the-client-ip)),
  so an answer cached for one address is never served to another.

  Watch out for how a cache evaluates `Vary`. nginx matches it against
  the *browser's* request, where proxy-added headers like
  `X-Forwarded-Host` don't exist yet. That's why `Host` is listed too:
  without it, nginx's default cache key (`$scheme$proxy_host$request_uri`,
  which names authward's address, not the app's) served a user's cached
  200 from one app for another app that requires a group the user isn't
  in. Don't rely on `Vary` alone. Set an explicit key that covers the
  app's host, the method, the original URI, the cookie and the token
  header. For nginx:

  ```nginx
  proxy_cache_key "$host|$request_method|$request_uri|$http_cookie|$http_x_auth_token|$http_authorization";
  ```

  With `bind_session_to_client_ip` on, also add the client address to
  the key (for nginx at the edge, `$remote_addr`), or a cached answer
  for the victim's address is served to a thief. nginx does not
  evaluate `Vary` against the headers you set on the subrequest.

  Replace `$http_x_auth_token` if a host uses another `token_header`.
  [`tests/nginx_cache_integration.rs`](../tests/nginx_cache_integration.rs)
  runs a real nginx with both this key and nginx's default one, checking
  that no cached answer crosses users, apps, API tokens or paths. Never
  put a cache that ignores `Vary` in front of `/verify` without such a
  key, and for any other cache, test it the same way before relying on
  it.
- **Lots of cache entries.** `Cookie` holds every cookie for the domain,
  and varying on the URI adds one entry per path and query string, so hit
  rates for hosts with path rules will be low. A client can also fill the
  cache by sending random cookies or query strings, so size the cache and
  let it evict.
- Answers to requests carrying `Authorization` may not be reused by a
  strictly standards-compliant shared cache (RFC 9111 §3.5), which is
  safe, just without benefit. nginx does cache them, and keys them
  correctly with the key above.

## Binding sessions to the client IP

The session cookie is scoped to the whole base domain, so the browser
sends it to every service on that domain. Whoever runs one of those
services can read the cookie from their own server and replay it against
`/verify` through any other proxy. With `bind_session_to_client_ip`
(`[global]`, **on by default**), authward records the client address when
the session is created at login and afterwards accepts the session only
from that address. Set it to `false` to turn the feature off entirely;
nothing is recorded or checked, and `Vary` is left as it was.

- A request from another address gets exactly the answer an
  unauthenticated request gets (401, same body and headers). The mismatch
  is only logged, at `warn` level, with a short session-id fingerprint
  and both addresses. The session itself is untouched, so the owner is
  not signed out.
- The address comes from `X-Forwarded-For`, on the login request and on
  `/verify`. It must hold **one** address and nothing else. A missing
  header, several values (`a, b`, or two header lines) or something that
  isn't an IP means the address is *unknown*: at login nothing is bound,
  so that session works without protection. At `/verify` an
  unknown address is refused for a **bound** session, exactly like a
  different address (401, logged at `warn`, session untouched): otherwise
  anyone able to make the header multi-valued could replay a stolen
  cookie with no check at all. Behind a proxy that doesn't send the
  header, logins simply create unbound sessions; but if the proxy in
  front of `/verify` stops sending it (or starts sending a chain) while
  the one in front of login still does, every bound session is refused
  there until the proxy is fixed.
- Sessions created before this option existed, or while the address was
  unknown, have no binding and are never bound later; for them the
  address isn't checked at all. The binding is set at login only, never
  from `/verify`.
- IPv4-mapped IPv6 (`::ffff:192.0.2.1`) and IPv4 compare equal, as do
  differently written IPv6 forms.
- Every device logs in separately, so one user has several sessions,
  each bound to its own address. A user whose address changes (a phone
  moving between networks) has to sign in again.
- **Your proxy must send a trustworthy, single-valued `X-Forwarded-For`.**
  A proxy that passes a client-supplied chain along defeats the check:
  if the attacker's value is the only one, they can claim the victim's
  address (and a header with several values makes every bound session
  fail, including the owner's). Have the proxy overwrite the header with the address it saw
  (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`; Caddy: set
  `trusted_proxies` correctly, and note that its `reverse_proxy` appends
  to a client-supplied header unless it isn't trusted). Do this for
  `auth.*` (login) as well as for the `/verify` subrequest.

## Observability

JSON logs go to stdout always; level is controlled by `RUST_LOG`
(defaults to `info`). Set `otel_endpoint` in `[global]` to also export
logs via OTLP/gRPC to a collector. See the [runbook](runbook.md) for what
to look for when diagnosing an auth failure.

## What's explicitly not supported

Per the plan's "Deferred" list: no multi-instance/shared session state,
no zero-downtime key rotation (rotating `cookie_signing_key` or
`refresh_token_encryption_key` invalidates all existing sessions — see
the [runbook](runbook.md)'s rotation section for the safe procedure), no
retry/backoff if the IdP is unreachable during a login or refresh (you
get a plain error page; only startup discovery is retried), no buffering
of a non-GET request body across a login redirect (a plain "please
resubmit" page instead), and no central "logout everywhere" across
multiple domains.
