# Scopechain (`v0.1.0` — Preview / Alpha)

A minimal, drop-in **Model Context Protocol (MCP)** runtime policy and payload-bound Human-in-the-Loop (HITL) enforcement proxy written in strict TypeScript (Node.js 22+, ESM).

> **Status:** `v0.1.0` preview/alpha. Designed for early adopters evaluating deterministic MCP argument enforcement, single-use payload-bound HITL approvals, and signed local receipt ledgers.

## Quickstart

```bash
npm ci
npm run build
npm run demo
```

`npm run demo` runs a local mock MCP server behind Scopechain and simulates a prompt-injected agent attempting SQL `DROP TABLE` injection, unauthorized webhook egress, HITL payload mutation, and single-use approval replay, then runs `scopechain verify-ledger` against the Ed25519 receipt chain.

## Security Console (`npm run dev` / Docker)

Launch the interactive 4-screen dark-mode Security Console alongside the live `/mcp` Streamable HTTP proxy and `/health` endpoint on port `3000`:

```bash
# Local Node.js 22+ turnkey start (auto-builds ui/dist/ if needed)
npm run dev
```

Or run the containerized stack with Docker Compose:

```bash
docker compose up --build
```

Open `http://localhost:3000/` to access:
- **Live Traffic & Attack Simulator** (real-time SSE feed + one-click SQL injection, webhook exfil, HITL refund, and mutation/replay simulations)
- **HITL Approval Queue** (live TTL countdown, untruncated RFC 8785 canonical JSON payload inspection, 1-click approve/deny, and inline mutation/replay verification)
- **Policy Studio & Dry-Run Tester** (live Zod-validated `policy.yaml` editor with hot-reload + zero-receipt dry-run evaluator)
- **Receipt Ledger & Tamper Verifier** (searchable hash chain, Ed25519 verification, detached checkpoint export/upload/verify, tail-truncation simulation, and sandbox reset)

## CLI Usage

Verify the built CLI binary directly:

```bash
npx . --help
```

### Wrap an Existing `stdio` MCP Server

```bash
npx . wrap --policy ./policy.yaml -- npx -y @modelcontextprotocol/server-postgres
```

### Reverse-Proxy a Streamable HTTP (`2026-07-28`) MCP Server

```bash
npx . serve \
  --policy ./policy.yaml \
  --target http://localhost:3001/mcp \
  --port 4000
```

- Enforces `Mcp-Method` and `Mcp-Name` header agreement with the JSON-RPC body.
- Rejects JSON-RPC batch arrays (`HTTP 400` / JSON-RPC `-32600`, single JSON-RPC object required) so partial batch failures can never record phantom `ALLOW` receipts for unexecuted calls.
- Passes standard OAuth 2.1 / MCP auth and session headers (`Authorization`, `Mcp-Session-Id`) through intact.
- Bounded inline HITL wait (`hitl.http_wait_timeout_ms`, default `25000` ms): if approval is still pending when the wait expires, Scopechain returns a structured JSON-RPC `APPROVAL_PENDING` response containing `approval_id`, `payload_hash`, `expires_at`, and `retry_header` (`x-scopechain-approval-id`) so callers can approve out-of-band and retry once.

### Approve or Deny a Pending HITL Request

```bash
npx . approve apr_0123456789abcdef01234567
npx . deny    apr_0123456789abcdef01234567
```

### Create a Detached Checkpoint & Verify Receipt Ledger Integrity

```bash
# Export an Ed25519-signed checkpoint to external/immutable storage
npx . checkpoint --policy ./policy.yaml --out ./checkpoint.json

# Verify all SHA-256 links, Ed25519 signatures, and check for SQLite tail truncation
npx . verify-ledger --policy ./policy.yaml --checkpoint ./checkpoint.json
```

## Shell Environment Variables

Scopechain reads configuration overrides directly from **shell environment variables** and does **not** auto-load `.env` files. Export any desired overrides in your shell or service unit before starting Scopechain:

| Variable | Purpose | Default |
| --- | --- | --- |
| `SCOPECHAIN_DB_PATH` | Override SQLite database path | `~/.scopechain/scopechain.db` |
| `SCOPECHAIN_KEYS_DIR` | Override Ed25519 keypair & `broker.token` directory | `~/.scopechain/keys` |
| `SCOPECHAIN_BROKER_TOKEN` | Override 32-byte hex Bearer token required by the localhost HITL broker API | `<keys_dir>/broker.token` |
| `SCOPECHAIN_SLACK_WEBHOOK_URL` | Optional Slack Incoming Webhook HTTPS URL for HITL alerts | _(unset)_ |

## Architecture

- **MCP Interception Proxy (`src/proxy/`)**: `stdio` wrapper (`@modelcontextprotocol/server` + `@modelcontextprotocol/client` v2) and Streamable HTTP reverse proxy (`Mcp-Method`/`Mcp-Name` validation, single-object JSON-RPC enforcement, W3C `traceparent` correlation, untrusted tool annotations like `readOnlyHint` ignored).
- **Deterministic Argument Policy Engine (`src/policy/`)**: Zod-validated `policy.yaml` with `sql_readonly` (AST-based `node-sql-parser` blocking DML/DDL, multi-statement queries, `EXPLAIN`/`COPY`, dangerous PostgreSQL functions, and sensitive catalog views), `numeric_cap`, and `path_and_egress_guard`.
- **Payload-Bound HITL Broker (`src/hitl/`)**: RFC 8785 JCS + SHA-256 `payload_hash`, SQLite `BEGIN IMMEDIATE` single-use (`max_calls=1`) atomic consumption, Bearer-authenticated localhost approval endpoint (`POST /approvals/:id/decision` with `Origin` CSRF rejection and strict `application/json` enforcement), and terminal/Slack notifiers.
- **Tamper-Evident Ed25519 Ledger (`src/ledger/`)**: Auto-generated local Ed25519 keypair (`0600` private key), serialized `prev_hash -> curr_hash` receipt chaining, and detached signed checkpoints.

## Threat Model & Known Limitations

1. **SQL AST validation is defense-in-depth**: `sql_readonly` blocks mutating statements, `EXPLAIN`/`COPY`, sensitive catalog relations, and known dangerous PostgreSQL functions at the AST layer, but parser dialects evolve and custom database extensions may expose site-specific side-effect functions. Always pair Scopechain with a **least-privilege, read-only database role** (`SET default_transaction_read_only = on`, revoked write/admin grants).
2. **Egress URL allowlisting validates call arguments pre-execution**: `path_and_egress_guard` validates hostnames, schemes, and literal private/metadata IP addresses before forwarding an MCP tool call. It cannot inspect downstream HTTP client behavior inside an upstream MCP server, so it does **not** replace OS/network-level egress controls (firewalls, egress proxies, or no-redirect HTTP clients) against upstream HTTP `302` redirects or DNS rebinding.
3. **Local SQLite receipt integrity against tail truncation**: Hash chaining and Ed25519 signatures detect modified fields, forged hashes, and deleted interior rows, but an attacker with local write access to SQLite could delete the most recent rows (tail truncation) unless the ledger is compared against an externally persisted checkpoint created via `scopechain checkpoint --out ...` and verified with `scopechain verify-ledger --checkpoint ...`.
4. **Process and filesystem isolation from untrusted agents**: Run the Scopechain proxy and HITL broker under a **separate OS user or container** from untrusted agents that have shell or filesystem access, so an untrusted agent cannot read `<keys_dir>/broker.token`, the Ed25519 private key, or modify the local SQLite database directly.
5. **Unredacted HITL payloads in `v0.1.0`**: `v0.1.0` stores unredacted tool arguments (`canonical_payload`) in local SQLite approval records and displays them in terminal, Slack, and Console HITL views, so operators should avoid routing raw secrets through HITL rules until field redaction and retention controls are added.

## Development & Testing

```bash
npm run lint
npm run build
npm test
npm run demo
npm pack --dry-run
```

## License

Apache-2.0. See [LICENSE](./LICENSE).
