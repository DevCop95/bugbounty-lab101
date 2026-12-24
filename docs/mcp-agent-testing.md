# JSON-RPC and MCP Testing — Read the Envelope, Not the Status

An MCP server speaks JSON-RPC 2.0 over a transport, usually Streamable HTTP. A
request can return HTTP 200 and still carry a JSON-RPC error, or return HTTP 400
and still carry a result. The HTTP status describes the transport; the JSON-RPC
envelope describes the call. Judge the call by the envelope.

This guide covers the protocol and transport layer. For the surrounding agent
and LLM concerns — prompt injection, tool poisoning, the model-to-tool
authorization boundary — read [AI & LLM Security Research](ai-llm-security.md),
whose "Model → tool or MCP server" boundary is the one these checks exercise.

The checklist follows the method proposed for OWASP WSTG as
[WSTG-APIT-13 (JSON-RPC and MCP)](https://github.com/OWASP/wstg/pull/1911). Keep
every test within written authorization and pass the target through
`scope_guard.py` first; the `mcp-probe` subcommand does this before it sends a
single request.

## What to test

| Check | A strict server | A lenient server (worth reporting) |
| --- | --- | --- |
| Malformed JSON | Returns `-32700` Parse error | Returns a result, or a generic HTTP error with no JSON-RPC error |
| Unknown method | Returns `-32601` Method not found | Runs something, or returns an empty result |
| Wrong-shape params | Returns `-32602` Invalid params | Maps a by-position array onto a by-name method, or runs with defaults |
| Notification (no `id`) | Sends no JSON-RPC response; over Streamable HTTP, `202 Accepted` with no body | Returns a full JSON-RPC response to a message that must not get one |
| Batch array | Rejected where the negotiated revision removed batching (MCP 2025-06-18) | Accepted, letting one request drive many operations |
| `server/discover` | Implemented from protocol version 2026-07-28 | Absent, or leaks capabilities without authentication |
| Cross-site `Origin` | Rejected with `403` | Accepted, exposing the server to DNS rebinding and CSRF |
| Wrong `Host` | Rejected with `421` or `400` | Accepted, so the server trusts an arbitrary Host |

Read the envelope at every step: an HTTP success carrying a JSON-RPC error, or
an HTTP error carrying a result, is itself a finding about how the server maps
protocol outcomes onto the transport.

## Run the probe

```bash
# Read-only conformance probe; authorizes the target first, skips under BB_PASSIVE_ONLY=1
./bugbounty/bugbounty-hunter.sh mcp-probe https://target.example/mcp
```

The probe is read-only: it never calls a tool or mutates server state. It sends
a valid request, a malformed body, an unknown method, a notification, a batch,
and the same valid request with a cross-site `Origin` and a wrong `Host`, then
classifies each answer. Verdicts marked `WEAK` are leads, not conclusions:
confirm each manually before reporting.

For the offensive tooling beyond conformance, the registry's `ai-offensive`
category lists the scanners this release adds:

```bash
source auto-scanner/tools/registry.sh
search_by_category ai-offensive
```

| Tool | Use |
| --- | --- |
| `snyk-agent-scan` | Scan an MCP server for tool poisoning and prompt injection (formerly Invariant `mcp-scan`) |
| `agentic-radar` | Map an agent's workflow and flag unsafe tools |
| `garak` | Probe a reachable LLM for injection, jailbreak and leakage |
| `agentic_security` | Fuzz an agent endpoint for vulnerable behavior |
| `spikee` | Build and replay prompt-injection test sets |

## Why it matters — real-world cases

Verify affected versions on each NVD page before acting on an entry. These are
tracked in [`known-cve-watchlist.md`](known-cve-watchlist.md).

| CVE | Product | Maps to | Lesson |
| --- | --- | --- | --- |
| [CVE-2026-11624](https://nvd.nist.gov/vuln/detail/CVE-2026-11624) | MCP SDK `< 0.25.0` | `bad_origin` | CVSS 9.4 — servers could not validate `Origin`, enabling DNS rebinding against local MCP servers |
| [CVE-2026-42559](https://nvd.nist.gov/vuln/detail/CVE-2026-42559) | RMCP `< 1.4.0` | `bad_host` | The Streamable HTTP server did not validate the `Host` header |
| [CVE-2025-49596](https://nvd.nist.gov/vuln/detail/CVE-2025-49596) | MCP Inspector `< 0.14.1` | transport auth | No auth plus CSRF reached `localhost` and ran code |
| [CVE-2025-6514](https://nvd.nist.gov/vuln/detail/CVE-2025-6514) | `mcp-remote` | untrusted peer | OS command injection from a crafted `authorization_endpoint` on an untrusted MCP server |
| [CVE-2026-8446](https://nvd.nist.gov/vuln/detail/CVE-2026-8446) | IBM Langflow `1.0.0`–`1.10.3` | authn | Authentication bypass in the MCP composer endpoint |

The pattern repeats: the dangerous surface is the transport and its trust
controls — authentication, `Origin` and `Host` validation, the untrusted peer on
the other end — not the model. Test that surface directly.

## Remediation to recommend

- Validate `Origin` against an allowlist and bind local servers to `127.0.0.1`;
  reject an unexpected `Host`.
- Authenticate the transport. A developer tool on `localhost` is still reachable
  from a browser a victim visits.
- Return the correct JSON-RPC error code, and do not run a method whose params
  fail validation.
- Treat a connected MCP server as untrusted input: validate every field of its
  responses before acting on them.
- Pin MCP server and client versions, and track their advisories alongside the
  rest of the stack.
