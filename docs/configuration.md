# Configuration reference

SysKnife reads configuration from three places, in **lowest-to-highest
priority**:

1. **Built-in defaults** — compiled into `sysknife-brain` and `sysknife-core`
2. **`~/.config/sysknife/config.toml`** — optional, user-owned
3. **Environment variables** — always win

Set whatever's stable for your install in `config.toml`; override with env
vars when you need to (CI runs, ad-hoc experiments, distro packagers).

## `config.toml` reference

Path: `$XDG_CONFIG_HOME/sysknife/config.toml`, falling back to
`~/.config/sysknife/config.toml`. The daemon, the CLI and the MCP server
(`sysknife mcp-server`, which shares the CLI's entry point) read it at startup.

Values in the file are applied as **defaults**: anything already set in the
environment wins, so a one-off `SYSKNIFE_SOCKET=… sysknife doctor` still
overrides the file. The load happens before the async runtime starts, because
applying it sets environment variables and that is only sound while the process
is single-threaded.

> The system daemon is configured by its unit, not by this file. `Environment=`
> lines in `packaging/sysknife-daemon.service` reach only the daemon's own
> process, so the CLI and MCP audit readers cannot expect to inherit
> `SYSKNIFE_DATABASE_PATH`. They prefer an existing per-user store and fall back
> to the system daemon's store when no per-user store exists.

```toml
# ─── [daemon] ────────────────────────────────────────────────────────
[daemon]
# Unix socket path the daemon listens on. CLI / shell connect here.
socket   = "/run/sysknife/daemon.sock"
# SQLite database path for the local audit log.
# Production deployments should switch to [storage] backend = "postgres"
# (see below).
database = "/var/lib/sysknife/daemon.sqlite"
# Optional: pin the audit key this host trusts. Paste the SHA-256
# fingerprint `sysknife doctor` prints as `audit key`. When set, every
# command that talks to the daemon or reads an audit key refuses if the
# key it found differs -- or if the daemon reports none at all (an older
# daemon never passes a pin). One pin per host; per-host inventory pins
# arrive with the fleet commands (#617/#654).
# daemon_key = "3a7f1c9e5b2d8046f1c3a5e7b9d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6"

# ─── [llm] ───────────────────────────────────────────────────────────
[llm]
provider     = "ollama"          # ollama | anthropic | openai | gemini |
                                 # groq | deepseek | mistral | xai
model        = "qwen3:8b"        # provider-specific model identifier
ollama_url   = "http://localhost:11434"
anthropic_url = "https://api.anthropic.com"
max_turns    = 10                # planning loop turn limit (>= 1)

# Optional: override the auto-detected thinking mode for Ollama.
# Default: auto-detect from the model name (qwen3 / qwq / deepseek-r → true).
# Set to `false` on CPU-only hosts running thinking models — thinking
# traces exceed Ollama's internal request timeout on 4 vCPUs.
# ollama_think = false

# ─── [storage] ───────────────────────────────────────────────────────
# Audit-log backend. Default (absent or backend = "sqlite") uses the
# local rusqlite store at [daemon].database. Production deployments
# should set backend = "postgres" — the SQLite path dies with the host.
[storage]
backend = "postgres"
url     = "postgres://sysknife:${PG_PASSWORD}@db.example.com:5432/audit?sslmode=verify-full"

[storage.pool]
max_connections          = 8
acquire_timeout_secs     = 10
statement_cache_capacity = 100   # set to 0 for transaction-mode poolers

# ─── [policy] ────────────────────────────────────────────────────────
# Per-action risk-level overrides. Map from action name → risk level
# ("Low" | "Medium" | "High"). Validated at startup; unknown action
# names or attempted downgrades are fatal — overrides may only RAISE
# the minimum role required, never lower it.
[policy.risk_overrides]
InstallFlatpak = "High"     # require Admin in this org (default: Medium/Dev)

# ─── [audit.forward] ─────────────────────────────────────────────────
# Optional SIEM forwarding. Best-effort — never blocks daemon execution.
# Phase 1 ships RFC 5424 syslog over UDP; CEF and NDJSON-over-TCP
# arrive in follow-up PRs. `host` is a loopback IP literal and a port:
# the datagrams are clear text, so the daemon refuses to start on any
# other address. See "Forwarding audit events to a remote collector".
[audit.forward.syslog]
host     = "127.0.0.1:514"
facility = 1                 # 1 = user-level (default)
enterprise_number = 32473    # IANA Private Enterprise Number for the SD-ID.
                              # Defaults to RFC 5612's documentation/test PEN
                              # (32473) — replace with your own IANA-assigned
                              # PEN before forwarding into a production SIEM.
                              # Rejected at startup if set to 0.
```

The transaction database is the durable audit record. Safety-fence JSONL,
journald watermarks, and UDP syslog forwarding are operational signals and may
be unavailable or lossy. PostgreSQL migrations run automatically at daemon
startup; backup and restore requirements are documented in
[`storage-cloud.md`](storage-cloud.md).

## Forwarding audit events to a remote collector

The daemon sends audit events as plain UDP datagrams, with no encryption and
no authentication, so `[audit.forward.syslog] host` must be a loopback address
(`127.0.0.0/8` or `[::1]`). Any other address is a startup error that names the
sink. `host` takes an IP literal, so `localhost:514` is rejected too.

To reach a remote SIEM or collector, run a relay or agent on the same host that
listens on loopback and speaks TLS upstream. With rsyslog, install `rsyslog`
and `rsyslog-openssl`, then add `/etc/rsyslog.d/30-sysknife-audit.conf`:

```
module(load="imudp")
input(type="imudp" address="127.0.0.1" port="514" ruleset="sysknife-audit")

ruleset(name="sysknife-audit") {
    action(type="omfwd"
           target="siem.internal" port="6514" protocol="tcp"
           StreamDriver="ossl" StreamDriverMode="1"
           StreamDriverAuthMode="x509/name"
           StreamDriverPermittedPeers="siem.internal"
           StreamDriver.CAFile="/etc/ssl/certs/siem-ca.pem"
           TCP_Framing="octet-counted"
           template="RSYSLOG_SyslogProtocol23Format"
           queue.type="LinkedList" action.resumeRetryCount="-1")
}
```

Replace `siem.internal` with your collector and `siem-ca.pem` with the CA that
signed its certificate. `RSYSLOG_SyslogProtocol23Format` keeps the structured
data (`[sysknife@... seq=... chain_hash=...]`); rsyslog's default forwarding
format drops it. If your rsyslog configuration already loads `imudp`, leave out
the `module` line. Then point SysKnife at the relay and restart both services:

```toml
[audit.forward.syslog]
host = "127.0.0.1:514"
```

The loopback listener does not authenticate senders: any local user can send it
a datagram. Check a suspicious record against the signed chain with
`sysknife audit verify` and the transaction database. Events sent while the
relay is stopped are lost.

## Environment variables

Env vars **always win** over `config.toml`. Useful for CI runs, distro
packagers, and ad-hoc experiments. Variable names mirror the config
file's section.field path.

| Variable | Default | What it sets |
|---|---|---|
| `SYSKNIFE_LISTEN_URI` | `unix://$XDG_RUNTIME_DIR/sysknife/daemon.sock` (falls back to `unix:///tmp/sysknife-$UID.sock` if `XDG_RUNTIME_DIR` is unset; production systemd unit sets `unix:///run/sysknife/daemon.sock`) | Daemon socket / vsock URI |
| `SYSKNIFE_DATABASE_PATH` | `$XDG_STATE_HOME/sysknife/daemon.sqlite` (falls back to `~/.local/state/sysknife/daemon.sqlite`; production systemd unit sets `/var/lib/sysknife/daemon.sqlite`) | SQLite audit log path |
| `SYSKNIFE_LLM_PROVIDER` | auto-detect | LLM provider name (8 supported) |
| `SYSKNIFE_LLM_MODEL` | provider default | Model identifier |
| `SYSKNIFE_OLLAMA_URL` | `http://localhost:11434` | Ollama base URL |
| `SYSKNIFE_OLLAMA_THINK` | auto-detect | `true` / `false` thinking-mode override |
| `SYSKNIFE_ANTHROPIC_URL` | `https://api.anthropic.com` | Anthropic base URL |
| `SYSKNIFE_BRAIN_MAX_TURNS` | `10` | Planning loop turn limit |
| `SYSKNIFE_PROVIDER_CONNECT_TIMEOUT_SECS` | `10` | Connect timeout for every provider HTTP client (all 8 providers). A non-numeric or zero value is ignored with a warning |
| `SYSKNIFE_PROVIDER_TIMEOUT_SECS` | `600` (10 minutes) | Whole-request timeout for every provider call. A timeout is retryable, so it is re-attempted up to the planning retry limit and then reported as a failure naming it, instead of holding the turn open forever. A non-numeric or zero value is ignored with a warning. Deliberately generous: local Ollama on a CPU host can legitimately spend minutes on one turn |
| `SYSKNIFE_MAX_RPM` | `20` | Rate limit (requests / 60s sliding window) |
| `SYSKNIFE_AUDIT_KEY_PATH` | `<db_dir>/audit-key` | Ed25519 signing key path for the audit chain (daemon, CLI/MCP: e.g. `audit verify`, `audit checkpoint`, `doctor`) |
| `SYSKNIFE_CHECKPOINT_DB` | `[audit] checkpoint_db` in config.toml | Postgres URL of the external checkpoint-anchor database. Used by the daemon's periodic anchoring and by `audit checkpoint` / `audit verify`. Can also be set as `[audit] checkpoint_db` in config.toml; an explicit env var wins. Note that each process reads its own config.toml (resolved from `XDG_CONFIG_HOME`/`HOME`): the packaged daemon (`User=sysknife`) reads `/var/lib/sysknife/.config/sysknife/config.toml`, while a `sudo` CLI run under the default `env_reset` reads root's — set the key in both, or use the env var per process |
| `SYSKNIFE_SOCKET` | falls back to the same default as `SYSKNIFE_LISTEN_URI` | CLI / MCP daemon address |
| `SYSKNIFE_DAEMON_KEY` | — | Pin the audit key this host trusts: the SHA-256 fingerprint `sysknife doctor` prints as `audit key` (64 lowercase hex). When set, commands that talk to a daemon or read an audit key refuse a different key **or no fingerprint at all** — an older daemon never passes a pin. Also `[daemon] daemon_key`; an explicit env var wins. Exit `4` for the daemon-probe commands, exit `2` for `audit` |
| `SYSKNIFE_TOKEN` | — | Vsock auth token (when daemon runs in a VM) |
| `SYSKNIFE_TOKEN_ROLE` | `Dev` | `CallerRole` granted to a vsock caller that presents `SYSKNIFE_TOKEN`. An unrecognised value fails closed to `Observer` (read-only) with a warning rather than granting the mutating tier on a typo |
| `SYSKNIFE_ACTION_TIMEOUT_SECS` | `7200` (2 hours) | Backstop before the daemon kills a running action. Deliberately generous: a release upgrade or an OSTree rebase legitimately runs for tens of minutes, and killing a half-finished package transaction is worse than waiting. A non-numeric or zero value is ignored with a warning |
| `XDG_CONFIG_HOME` | `~/.config` | Base path for `sysknife/config.toml` |

### Provider API keys

Required when the corresponding provider is selected:

- `OPENAI_API_KEY` — OpenAI
- `ANTHROPIC_API_KEY` — Anthropic
- `GEMINI_API_KEY` — Gemini
- `GROQ_API_KEY` — Groq
- `DEEPSEEK_API_KEY` — DeepSeek
- `MISTRAL_API_KEY` — Mistral
- `XAI_API_KEY` — xAI
- _none_ — Ollama (local, no key)

## Validating your config

```sh
sysknife doctor
```

Reports connectivity and the resolved daemon configuration (socket, host,
provider, model, and distro). For audit chain integrity, use
`sysknife audit verify`. A failing `doctor` is the fastest way to catch a
typo'd env var, a bad socket path, or an unreachable daemon.

## Where each setting lives in the source

For maintainers — the canonical types are:

- `crates/sysknife-core/src/config.rs` — `LacsConfig`, `DaemonSection`,
  `LlmSection`, `PolicySection`, `AuditSection`, `StorageSection`,
  `StoragePoolSection`
- `crates/sysknife-brain/src/config.rs` — `BrainConfig`, `ProviderConfig`
- `crates/sysknife-core/src/lib.rs` — `default_listen_uri`,
  `default_database_path`
- `crates/sysknife-core/src/config.rs` — `prefs_path`

Adding a new config knob: add the field to `LacsConfig`, surface the env
var in `apply_defaults_to_env`, and update this document. A test in
`crates/sysknife-core/src/config.rs` should cover the new field.
