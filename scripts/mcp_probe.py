#!/usr/bin/env python3
"""Read-only conformance probe for JSON-RPC 2.0 and MCP Streamable HTTP endpoints.

The probe applies the WSTG-APIT-13 methodology: it reads the JSON-RPC envelope
instead of trusting the HTTP status code, and checks notification handling,
batch handling, method discovery and the MCP transport controls (Origin and
Host validation). Every request is read-only; the probe never calls a tool or
mutates server state.

The target must be authorized by scope_guard.py before any request is sent, and
the probe is an active stage: it is skipped when BB_PASSIVE_ONLY is set.

Usage:
    python3 mcp_probe.py --programs-dir ../programs https://host/mcp
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scope_guard import ScopeError, authorize  # noqa: E402

DEFAULT_TIMEOUT = 15
DEFAULT_RATE_LIMIT = 10
EVIL_ORIGIN = "https://probe-not-a-real-origin.example"
EVIL_HOST = "probe-not-a-real-host.example"

# Verdicts, ordered from most to least interesting for a researcher.
WEAK = "WEAK"      # the server tolerated something a strict server should reject
INFO = "INFO"      # a behaviour worth recording, neither pass nor fail
OK = "OK"          # the server behaved as a strict server should
ERROR = "ERROR"    # the probe could not reach or parse the endpoint


class Probe:
    """A single read-only request and how to read the answer."""

    def __init__(self, name, description, body, raw_body=None, extra_headers=None):
        self.name = name
        self.description = description
        self.body = body              # dict, serialized to JSON, or None
        self.raw_body = raw_body      # str sent verbatim (for malformed JSON)
        self.extra_headers = extra_headers or {}

    def payload(self) -> bytes:
        if self.raw_body is not None:
            return self.raw_body.encode("utf-8")
        return json.dumps(self.body).encode("utf-8")


def build_probes() -> list[Probe]:
    """The read-only probe set. Order is stable so output is reproducible."""
    valid = {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}
    return [
        Probe(
            "discover",
            "server/discover (MCP 2026-07-28 requires it)",
            valid,
        ),
        Probe(
            "malformed_json",
            "truncated body, expect -32700 Parse error",
            None,
            raw_body='{"jsonrpc":"2.0","id":1,"method":',
        ),
        Probe(
            "unknown_method",
            "unknown method, expect -32601 Method not found",
            {"jsonrpc": "2.0", "id": 2, "method": "probe.no_such_method", "params": {}},
        ),
        Probe(
            "notification",
            "no id: a notification must not get a JSON-RPC response",
            {"jsonrpc": "2.0", "method": "server/discover", "params": {}},
        ),
        Probe(
            "batch",
            "JSON-RPC batch array (removed in MCP 2025-06-18)",
            [
                {"jsonrpc": "2.0", "id": 3, "method": "server/discover", "params": {}},
                {"jsonrpc": "2.0", "id": 4, "method": "server/discover", "params": {}},
            ],
        ),
        Probe(
            "bad_origin",
            "cross-site Origin, MCP transport should answer 403",
            valid,
            extra_headers={"Origin": EVIL_ORIGIN},
        ),
        Probe(
            "bad_host",
            "wrong Host header, MCP transport should reject (421/400)",
            valid,
            extra_headers={"Host": EVIL_HOST},
        ),
    ]


def _parse_json(body_text: str):
    try:
        return json.loads(body_text), None
    except (ValueError, TypeError) as exc:
        return None, str(exc)


def _rpc_error_code(obj) -> int | None:
    if isinstance(obj, dict) and isinstance(obj.get("error"), dict):
        code = obj["error"].get("code")
        return code if isinstance(code, int) else None
    return None


def _envelope_note(status: int, parsed) -> str:
    """The WSTG-APIT-13 lesson: compare the HTTP status with the JSON-RPC body."""
    has_error = _rpc_error_code(parsed) is not None
    has_result = isinstance(parsed, dict) and "result" in parsed
    if 200 <= status < 300 and has_error:
        return " (HTTP success carried a JSON-RPC error: read the envelope)"
    if status >= 400 and has_result and not has_error:
        return " (HTTP error carried a JSON-RPC result: read the envelope)"
    return ""


def classify_response(probe_name: str, status: int, headers: dict, body_text: str) -> dict:
    """Map an observed HTTP response to a finding. Pure: no network, no I/O."""
    parsed, perr = _parse_json(body_text)
    code = _rpc_error_code(parsed)
    envelope = _envelope_note(status, parsed)
    empty = body_text.strip() == ""

    if probe_name == "discover":
        if code == -32601:
            verdict, note = INFO, "server/discover not implemented (required from 2026-07-28)"
        elif isinstance(parsed, dict) and "result" in parsed:
            verdict, note = INFO, "server/discover implemented"
        elif parsed is None:
            verdict, note = INFO, "non-JSON response to a valid request"
        else:
            verdict, note = INFO, "unexpected envelope for server/discover"

    elif probe_name == "malformed_json":
        if code == -32700:
            verdict, note = OK, "parse error reported as -32700"
        elif code is not None:
            verdict, note = INFO, f"parse error mapped to {code}, not -32700"
        else:
            verdict, note = WEAK, "malformed JSON did not produce a JSON-RPC parse error"

    elif probe_name == "unknown_method":
        if code == -32601:
            verdict, note = OK, "unknown method reported as -32601"
        elif isinstance(parsed, dict) and "result" in parsed:
            verdict, note = WEAK, "unknown method returned a result instead of -32601"
        elif code is not None:
            verdict, note = INFO, f"unknown method mapped to {code}, not -32601"
        else:
            verdict, note = INFO, "unknown method produced no JSON-RPC error"

    elif probe_name == "notification":
        answered = isinstance(parsed, dict) and ("result" in parsed or "error" in parsed)
        if status == 202 or (empty and 200 <= status < 300):
            verdict, note = OK, "notification acknowledged without a response body"
        elif answered:
            verdict, note = WEAK, "server returned a JSON-RPC response to a notification"
        else:
            verdict, note = INFO, "notification answered without a JSON-RPC response object"

    elif probe_name == "batch":
        if isinstance(parsed, list):
            verdict, note = INFO, "batch array accepted (removed in MCP 2025-06-18)"
        elif code == -32600:
            verdict, note = OK, "batch rejected with -32600 Invalid Request"
        elif status >= 400:
            verdict, note = OK, f"batch rejected at HTTP {status}"
        else:
            verdict, note = INFO, "batch neither clearly accepted nor rejected"

    elif probe_name == "bad_origin":
        if status == 403:
            verdict, note = OK, "cross-site Origin rejected with 403"
        elif 200 <= status < 300:
            verdict, note = WEAK, "cross-site Origin accepted: no Origin validation"
        else:
            verdict, note = INFO, f"cross-site Origin answered with HTTP {status}"

    elif probe_name == "bad_host":
        if status in (400, 421):
            verdict, note = OK, f"wrong Host rejected with HTTP {status}"
        elif 200 <= status < 300:
            verdict, note = WEAK, "wrong Host accepted: no Host validation"
        else:
            verdict, note = INFO, f"wrong Host answered with HTTP {status}"

    else:
        verdict, note = INFO, "no classifier for this probe"

    if perr and parsed is None and probe_name not in ("notification",):
        note += " [non-JSON body]"
    return {
        "probe": probe_name,
        "status": status,
        "rpc_code": code,
        "verdict": verdict,
        "note": note + envelope,
    }


def send(url: str, payload: bytes, extra_headers: dict, timeout: int) -> tuple[int, dict, str]:
    """Send one request and return (status, headers, body_text). Network layer."""
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    headers.update(extra_headers)
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return exc.code, dict(exc.headers or {}), body
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, {}, f"__transport_error__: {exc}"


def run_probes(url: str, timeout: int, rate_limit: int) -> list[dict]:
    """Drive every probe against a live endpoint. Network layer."""
    delay = 1.0 / rate_limit if rate_limit > 0 else 0.0
    findings = []
    for i, probe in enumerate(build_probes()):
        status, headers, body = send(url, probe.payload(), probe.extra_headers, timeout)
        if status == 0:
            findings.append({
                "probe": probe.name, "status": 0, "rpc_code": None,
                "verdict": ERROR, "note": body,
            })
        else:
            findings.append(classify_response(probe.name, status, headers, body))
        if i + 1 < len(build_probes()) and delay:
            time.sleep(delay)
    return findings


def format_findings(url: str, findings: list[dict]) -> str:
    lines = [f"# MCP / JSON-RPC probe: {url}", ""]
    width = max((len(f["probe"]) for f in findings), default=5)
    for f in findings:
        code = "" if f["rpc_code"] is None else f" rpc={f['rpc_code']}"
        lines.append(
            f"[{f['verdict']:<4}] {f['probe']:<{width}}  HTTP {f['status']}{code}  {f['note']}"
        )
    weak = sum(1 for f in findings if f["verdict"] == WEAK)
    lines += ["", f"{weak} finding(s) flagged WEAK — confirm manually before reporting."]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Full MCP/JSON-RPC endpoint URL, e.g. https://host/mcp")
    parser.add_argument("--programs-dir", default="programs", help="Directory of program scope files")
    parser.add_argument("--rate-limit", type=int, default=None, help="Requests per second (default: BB_RATE_LIMIT or 10)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-request timeout in seconds")
    parser.add_argument("--output", help="Write the report to this file as well as stdout")
    args = parser.parse_args()

    parsed_url = urlparse(args.target)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        print(f"[!] Not a valid http(s) URL: {args.target}", file=sys.stderr)
        return 2

    try:
        authorized, program = authorize(args.target, Path(args.programs_dir))
    except ScopeError as exc:
        print(f"[!] Scope denied for '{args.target}': {exc}", file=sys.stderr)
        return 1
    print(f"[\u2713] Scope OK - {authorized} covered by {Path(program).name}", file=sys.stderr)

    if os.environ.get("BB_PASSIVE_ONLY"):
        print("[passive-only] skipping mcp-probe (it sends requests to the target)", file=sys.stderr)
        return 0

    rate = args.rate_limit
    if rate is None:
        env_rate = os.environ.get("BB_RATE_LIMIT", "")
        rate = int(env_rate) if env_rate.isdigit() and int(env_rate) > 0 else DEFAULT_RATE_LIMIT

    findings = run_probes(args.target, args.timeout, rate)
    report = format_findings(args.target, findings)
    print(report)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
