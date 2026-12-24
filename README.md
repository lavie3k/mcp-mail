# mcp-mail

MCP (streamable HTTP) server that exposes IMAP inboxes as agent tools: alias
bookkeeping per bug-bounty platform, list, read, targeted OTP extraction,
usage logging, and a small web dashboard.

Written in Rust (axum + tokio + imap). The MCP wire contract matches the
original Go server byte-for-byte (same JSON-RPC shapes, tool schemas, error
strings, HTTP statuses) — existing clients (ARTEX) need no changes.

## Tools

| Tool | Purpose |
|---|---|
| `mail_guide` | **Start here.** Which alias address to use on each platform, and the OTP workflow |
| `mail_add` | Record the address a program mails to; omit `address` to mint the next sequential alias (tag 1, 2, 3, ...). Recorded addresses are domain-checked against the account's configured addresses |
| `mail_aliases` | Recorded aliases, configured inbox addresses, minting capability |
| `mail_list` | Newest messages with envelope + snippet; filter `from` / `subject` / `to`, `limit` ≤ 50 |
| `mail_read` | One message by `uid`: decoded headers, flattened body, one-time code and links |
| `mail_status` | Current highest UID — call before submitting a form, pass as `after_uid` |
| `mail_wait` | Wait for a new matching message (UID > `after_uid`), bounded by `timeout_seconds` ≤ 180 |
| `mail_otp` | Find an OTP by sender / subject / recipient, optionally scanning recent mail, with digit-count or regex code matching |

The `to` filter matches both the original recipient (`To:`) and the final
one (`Delivered-To:`), so mail forwarded from platform aliases still matches.
`mail_wait` / `mail_otp` also watch the account's spam mailbox — auto-detected
via the `\Junk` LIST flag so localized Gmail folder names still work; a match
found there is returned with a `mailbox` field.

## Which email to use (platform guide)

`mail_guide` (and the dashboard) generate this from config:

| Platform | Account | Address pattern | Forwards into |
|---|---|---|---|
| Bugcrowd | `bugcrowd` | mint `<handle>+<n>@bugcrowdninja.com` | the Bugcrowd Gmail |
| Intigriti | `intigriti` | mint `<username>+<n>@intigriti.me` (wildcards forward) | the Intigriti Gmail |
| YesWeHack | `yeswehack` | portal-created `<username>-ywh-<hex>@yeswehack.ninja`, record with `mail_add address=` | the YesWeHack Gmail |
| HackerOne | `hackerone` | mint `<handle>+<n>@wearehackerone.com` | the HackerOne Gmail |

Workflow for agents: `mail_guide` → `mail_add` (mint/record) → register on
the platform → `mail_status` (keep `after_uid`) → `mail_otp` with
`to=<tag>` right after submitting → verify. Sequential numeric tags make the
address → registration mapping readable and reproducible.

## Configuration

| Variable | Meaning |
|---|---|
| `MAIL_MCP_ADDR` | Listen address, default `:8090` |
| `MAIL_MCP_TOKEN` | **Required** bearer token for `/mcp` and the dashboard login |
| `MAIL_DATA_DIR` | Alias storage, default `/data` |
| `MAIL_ACCOUNTS` | Comma-separated account names |
| `MAIL_ACCOUNT_<NAME>_IMAP_ADDR` | `host:993`, implicit TLS |
| `MAIL_ACCOUNT_<NAME>_IMAP_USER` / `_IMAP_PASS` | IMAP credentials |
| `MAIL_ACCOUNT_<NAME>_IMAP_MAILBOX` | Mailbox, default `INBOX` |
| `MAIL_ACCOUNT_<NAME>_KNOWN_ADDRESSES` | Comma-separated addresses that reach the inbox |
| `MAIL_ACCOUNT_<NAME>_ALIAS_LOCAL` / `_ALIAS_DOMAIN` | Sequential minting, `local+<n>@domain`; omit for portal-only platforms |
| `MAIL_ACCOUNT_<NAME>_PLATFORM` | Platform label shown in the guide |
| `MAIL_ACCOUNT_<NAME>_USAGE` | Optional text overriding the generated guide line |
| `MAIL_ACCOUNT_<NAME>_SPAM_MAILBOX` | Fallback watched by `mail_wait`/`mail_otp`. Unset = auto-detect via the `\Junk` LIST flag (survives localized folder names, e.g. Gmail in Vietnamese); `-` disables |

With no `MAIL_ACCOUNTS`, one account named `default` is built from the
unsuffixed variables. With one account the `account` argument is optional;
with several it is required (except `mail_guide`).

## Run

```sh
cp docker-compose.example.yml docker-compose.yml   # fill in credentials
docker compose up -d --build
docker compose logs -f
```

`docker-compose.yml` (real credentials) and `data/` (recorded aliases) are
git-ignored; `docker-compose.example.yml` is the masked template.

Multi-stage build: `rust:1-slim-bookworm` → `debian:bookworm-slim`, binary
~4.5 MB, runs as uid 10002, `/data` mode 0700.

MCP endpoint: `http://127.0.0.1:8090/mcp`, loopback only, every request needs
`Authorization: Bearer $MAIL_MCP_TOKEN`. Initialize first and keep the
returned `Mcp-Session-Id`.

## Dashboard

`http://127.0.0.1:8090/` — login once with the MCP token (form → 24 h cookie;
HTTP Basic works too). Shows:

- call counters (total / ok / errors / uptime) and per-tool usage,
- the platform guide (address pattern, target inbox, usage text per account),
- the usage log: time, tool, account, duration, argument summary, error, IP —
  paginated (50 per page), auto-refresh 3 s, events kept **2 days**,
  filterable by account and by tool (the counters follow the filter),
- per-tool latency (p50/p95/max, computed from retained events),
- alias counts and minting capability per account.

Every call is also appended to `./data/logs/usage-YYYYMMDD.jsonl` (one JSON
object per line, same 2-day retention), so history survives container
recreation — `docker logs` cannot. `docker logs` mirrors every call live:

```
mcp-mail: 2026/12/23 11:04:41 call tools/call mail_status account=bugcrowd ok 975ms
mcp-mail: 2026/12/23 11:04:43 call tools/call mail_read account=bugcrowd err 417ms uid=999999 error="message uid 999999 not found"
```

## Health, tests and CI

`GET /healthz` answers `200` without a token — the compose file wires it
into a Docker `healthcheck`, so a hung server is reported (and restarted
with `restart: unless-stopped` after 3 consecutive failures).

```sh
cargo test            # unit + wire-contract integration tests
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

CI (`.github/workflows/ci.yml`) runs on every push: rustfmt, clippy with
`-D warnings`, the test suite, a full Docker image build and gitleaks over
the whole history.

## Implementation notes

- One IMAP session per tool call, served from a small per-account connection
  pool (idle sessions re-SELECTed on checkout, dropped after 10 min idle);
  `mail_wait`/`mail_otp` keep a single session across their poll loop and
  reconnect once if the server drops it. Pooled calls skip the TLS + LOGIN
  handshake (~0.25 s vs ~1 s on Gmail).
- `mail_list` fetches `(UID ENVELOPE BODYSTRUCTURE)` in one round trip, then
  only the MIME text parts needed for snippets, grouped by part path;
  attachments are never downloaded.
- `mail_read` picks the first `text/plain` (fallback `text/html`) part;
  embedded `message/rfc822` parts are opaque leaves.
- Non-ASCII search values go as `CHARSET UTF-8` non-synchronizing literals
  (`{N+}`, RFC 7888) — Gmail rejects raw UTF-8 quoted strings.
- Sequential tags are derived from the recorded aliases under the store lock
  (max numeric tag + 1), so the series survives restarts; no random state.
- HTML flattened, RFC 2047 headers decoded, one-time codes are `\b\d{4,8}\b`,
  links deduplicated; alias files written atomically (0600).
- HTTP: constant-time token compare, sessions with 24 h TTL, notifications
  answered `202`, batch arrays supported, `GET /mcp` holds an idle SSE stream,
  dashboard cookie stores only SHA-256(token).

## Data

`./data` is bind-mounted at `/data` and holds `aliases-<account>.json`.
Back it up with the compose file. The previous Go image is retained as
`mcp-mail:go-backup` for rollback.

## Limits

`mail_list` default 10 / max 50. `mail_read` `max_chars` default 4000 / max
100000. `mail_wait` / `mail_otp` default 60 s / max 180 s, poll every 2 s.
`mail_otp` `scan_recent` max 50, `code_length` max 32. Dashboard pages of
200 events max; usage events kept 2 days.
