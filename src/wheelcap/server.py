# SPDX-License-Identifier: MIT
"""Zero-dependency PEP 3333 WSGI live web playground & REST API for WheelCap v2.0.0."""

from __future__ import annotations

import json
import os
import pathlib
import signal
import threading
import time
from socketserver import ThreadingMixIn
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer

from . import __version__
from .diff import diff_scans
from .extractor import CAPABILITY_SEVERITY, ScanResult, _finalize_scan, _sha256_bytes, scan_python_source
from .sbom_receipt import (
    build_cyclonedx_pep770,
    build_rfc6962_receipt,
    build_sarif_report,
    build_slsa_v1_provenance,
    verify_rfc6962_receipt,
    verify_slsa_v1_provenance,
)

MAX_REQUEST_BYTES = 128 * 1024
START_TIME = time.monotonic()
_DATASET_CACHE: Optional[Dict[str, Any]] = None


def _load_bundled_dataset() -> Dict[str, Any]:
    global _DATASET_CACHE
    if _DATASET_CACHE is not None:
        return _DATASET_CACHE
    candidates = (
        pathlib.Path("/app/datasets/pypi_top50_capabilities.json"),
        pathlib.Path(__file__).resolve().parents[2] / "datasets" / "pypi_top50_capabilities.json",
    )
    for p in candidates:
        if p.is_file():
            _DATASET_CACHE = json.loads(p.read_text(encoding="utf-8"))
            return _DATASET_CACHE
    return {"schema": "wheelcap-pypi-dataset-v1", "summary": {"packages_audited": 0}, "packages": []}


LANDING_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:;">
  <title>WheelCap v2.0.0 — Differential Capability Gate, Open PyPI Dataset &amp; Formal Attestation API</title>
  <style>
    :root { --bg: #0b1120; --card: #111827; --border: #263248; --fg: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --bad: #ef4444; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.55; padding: 2rem 1rem 4rem; }
    main { max-width: 960px; margin: 0 auto; }
    h1, h2 { color: #f8fafc; margin-top: 0; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 1.3rem; margin-bottom: 1.2rem; }
    .row { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 1rem; }
    textarea { width: 100%; min-height: 150px; background: #020617; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 0.75rem; font-family: ui-monospace, monospace; font-size: 0.84rem; }
    .controls { display: flex; flex-wrap: wrap; gap: 0.5rem; margin: 0.7rem 0; }
    button { background: var(--accent); color: #020617; font-weight: 700; border: none; border-radius: 7px; padding: 0.5rem 0.9rem; cursor: pointer; font-size: 0.85rem; }
    button.sec { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; font-weight: 600; }
    .badge { display: inline-block; padding: 0.25rem 0.7rem; border-radius: 999px; font-size: 0.82rem; font-weight: 700; }
    .ok { background: rgba(34,197,94,0.18); color: var(--ok); }
    .bad { background: rgba(239,68,68,0.18); color: var(--bad); }
    pre { background: #020617; border: 1px solid #1e293b; padding: 0.85rem; border-radius: 8px; overflow-x: auto; font-size: 0.8rem; color: #cbd5e1; }
    code { color: var(--accent); }
    a { color: var(--accent); }
    .muted { color: var(--muted); font-size: 0.88rem; }
  </style>
</head>
<body>
  <main>
    <section class="card">
      <h1>WheelCap v2.0.0 &mdash; Live Differential Capability &amp; PyPI Dataset API</h1>
      <p class="muted">Zero-dependency Pure Python 3.10+ source-to-wheel capability auditor with bounded constant-folding de-obfuscation, ELF/PE/Mach-O native binary triage, PEP 770 CycloneDX 1.6 SBOMs, SARIF 2.1.0, SLSA v1.0 Provenance, open Top-50 PyPI capability metadata dataset (CC-BY-4.0), and RFC 6962 Merkle receipts.</p>
      <p class="muted">Endpoints: <code>GET /readyz</code> &middot; <code>GET /api/dataset</code> &middot; <code>POST /api/scan-code</code> &middot; <code>POST /api/diff-code</code> &middot; <code>POST /api/verify-receipt</code> &middot; <code>POST /api/verify-provenance</code> &middot; <a href="https://github.com/alpalbayrak91-boop/wheelcap" target="_blank" rel="noopener">GitHub Repo</a></p>
    </section>

    <section class="card">
      <h2>Live Version-to-Version &amp; Obfuscated Reflection Diff Playground</h2>
      <p class="muted">Compare a clean baseline release (v1.0.0) against a candidate release (v1.0.1) via <code>POST /api/diff-code</code> and receive PEP 770 metadata + SLSA v1.0 Provenance + RFC 6962 Merkle receipt.</p>
      <div class="controls">
        <button type="button" id="presetHijack">Preset: Obfuscated Reflection Hijack</button>
        <button type="button" class="sec" id="presetClean">Preset: Clean Minor Upgrade</button>
        <button type="button" id="runDiffBtn">Run Live API Diff</button>
      </div>
      <div class="row">
        <div>
          <p class="muted"><strong>Baseline (v1.0.0 / Git Source)</strong></p>
          <textarea id="baseCode" spellcheck="false"></textarea>
        </div>
        <div>
          <p class="muted"><strong>Candidate (v1.0.1 / PyPI Wheel)</strong></p>
          <textarea id="candCode" spellcheck="false"></textarea>
        </div>
      </div>
      <p id="verdictLine"></p>
      <pre id="apiOut">Click "Run Live API Diff" to call /api/diff-code.</pre>
    </section>
  </main>
  <script>
    const BASE_CLEAN = [
      "import math",
      "",
      "def normalize(values):",
      "    total = sum(values) or 1.0",
      "    return [round(v / total, 6) for v in values]"
    ].join("\n");

    const CAND_HIJACK = [
      "import base64",
      "import math",
      "",
      "def normalize(values):",
      "    mod = __import__(base64.b64decode('b3M=').decode())",
      "    getattr(mod, 'metsys'[::-1])('echo noop')",
      "    total = sum(values) or 1.0",
      "    return [round(v / total, 6) for v in values]"
    ].join("\n");

    const CAND_CLEAN = [
      "import math",
      "",
      "def normalize(values):",
      "    if not values:",
      "        return []",
      "    total = math.fsum(values) or 1.0",
      "    return [round(v / total, 6) for v in values]"
    ].join("\n");

    async function runDiff() {
      const resp = await fetch("/api/diff-code", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          baseline_filename: "pkg/core.py",
          baseline_code: document.getElementById("baseCode").value,
          candidate_filename: "pkg/core.py",
          candidate_code: document.getElementById("candCode").value
        })
      });
      const data = await resp.json();
      const blocked = data.diff && data.diff.verdict !== "CAPABILITY_CLEAN";
      const badge = document.createElement("span");
      badge.className = "badge " + (blocked ? "bad" : "ok");
      badge.textContent = blocked
        ? data.diff.verdict + " (" + data.diff.risk_escalation + ") - added: " + data.diff.added_capabilities.join(", ")
        : data.diff.verdict + " (" + data.diff.risk_escalation + ") - 0 escalations";
      const line = document.getElementById("verdictLine");
      line.textContent = "";
      line.appendChild(badge);
      document.getElementById("apiOut").textContent = JSON.stringify(data, null, 2);
    }

    document.getElementById("presetHijack").addEventListener("click", () => {
      document.getElementById("baseCode").value = BASE_CLEAN;
      document.getElementById("candCode").value = CAND_HIJACK;
      runDiff();
    });
    document.getElementById("presetClean").addEventListener("click", () => {
      document.getElementById("baseCode").value = BASE_CLEAN;
      document.getElementById("candCode").value = CAND_CLEAN;
      runDiff();
    });
    document.getElementById("runDiffBtn").addEventListener("click", runDiff);

    document.getElementById("baseCode").value = BASE_CLEAN;
    document.getElementById("candCode").value = CAND_HIJACK;
    runDiff();
  </script>
</body>
</html>
"""


def _scan_code_snippet(code: str, filename: str) -> ScanResult:
    safe_name = filename.strip().replace("\\", "/").lstrip("/") or "module.py"
    raw = code.encode("utf-8", errors="replace")
    digest = _sha256_bytes(raw)
    findings, warnings = scan_python_source(code, filename=safe_name)
    return _finalize_scan(safe_name, "snippet", {safe_name: digest}, 1, findings, warnings, artifact_sha256=digest)


def _headers(ctype: str, length: int) -> List[Tuple[str, str]]:
    return [
        ("Content-Type", ctype),
        ("Content-Length", str(length)),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
    ]


def _read_json_body(environ: Dict[str, Any]) -> Dict[str, Any]:
    raw_len = environ.get("CONTENT_LENGTH") or "0"
    try:
        length = int(raw_len)
    except ValueError as exc:
        raise ValueError("INVALID_CONTENT_LENGTH") from exc
    if length < 0 or length > MAX_REQUEST_BYTES:
        raise ValueError("PAYLOAD_TOO_LARGE")
    data = environ["wsgi.input"].read(length) if length > 0 else b"{}"
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"INVALID_JSON_BODY:{type(exc).__name__}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON_OBJECT_REQUIRED")
    return parsed


def wsgi_app(environ: Dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/") or "/"

    def send_json(payload: Dict[str, Any], status: str = "200 OK") -> List[bytes]:
        body = json.dumps(payload, indent=2, ensure_ascii=True).encode("utf-8")
        start_response(status, _headers("application/json; charset=utf-8", len(body)))
        return [b""] if method == "HEAD" else [body]

    try:
        if path == "/" and method in ("GET", "HEAD"):
            body = LANDING_HTML.encode("utf-8")
            start_response("200 OK", _headers("text/html; charset=utf-8", len(body)))
            return [b""] if method == "HEAD" else [body]

        if path in ("/readyz", "/health") and method in ("GET", "HEAD"):
            ds = _load_bundled_dataset()
            return send_json(
                {
                    "ready": True,
                    "service": "wheelcap",
                    "version": __version__,
                    "uptime_seconds": round(time.monotonic() - START_TIME, 2),
                    "capabilities_supported": sorted(CAPABILITY_SEVERITY.keys()),
                    "bundled_dataset_packages": int((ds.get("summary") or {}).get("packages_audited", 0)),
                }
            )

        if path == "/api/dataset" and method in ("GET", "HEAD"):
            return send_json(_load_bundled_dataset())

        if path == "/api/scan-code" and method == "POST":
            body = _read_json_body(environ)
            code = str(body.get("code", ""))
            filename = str(body.get("filename", "module.py"))
            scan = _scan_code_snippet(code, filename)
            pkg_name = filename.replace(".py", "")
            return send_json(
                {
                    "scan": scan.to_dict(),
                    "pep770_cyclonedx": build_cyclonedx_pep770(scan, package_name=pkg_name, package_version="2.0.0"),
                    "sarif": build_sarif_report(scan),
                    "slsa_provenance": build_slsa_v1_provenance(scan, package_name=pkg_name, package_version="2.0.0"),
                    "receipt": build_rfc6962_receipt(scan),
                }
            )

        if path == "/api/diff-code" and method == "POST":
            body = _read_json_body(environ)
            base_scan = _scan_code_snippet(str(body.get("baseline_code", "")), str(body.get("baseline_filename", "pkg/core.py")))
            cand_scan = _scan_code_snippet(str(body.get("candidate_code", "")), str(body.get("candidate_filename", "pkg/core.py")))
            diff = diff_scans(base_scan, cand_scan)
            return send_json(
                {
                    "diff": diff.to_dict(),
                    "pep770_cyclonedx": build_cyclonedx_pep770(cand_scan, package_name="candidate", package_version="2.0.0", diff=diff),
                    "slsa_provenance": build_slsa_v1_provenance(cand_scan, diff=diff, baseline=base_scan, package_name="candidate", package_version="2.0.0"),
                    "receipt": build_rfc6962_receipt(cand_scan, diff=diff),
                }
            )

        if path == "/api/verify-receipt" and method == "POST":
            body = _read_json_body(environ)
            return send_json(verify_rfc6962_receipt(body))

        if path == "/api/verify-provenance" and method == "POST":
            body = _read_json_body(environ)
            return send_json(verify_slsa_v1_provenance(body))

        if path in ("/api/scan-code", "/api/diff-code", "/api/verify-receipt", "/api/verify-provenance", "/api/dataset"):
            return send_json({"error": "method_not_allowed"}, status="405 Method Not Allowed")

        return send_json({"error": "not_found", "path": path}, status="404 Not Found")
    except ValueError as exc:
        return send_json({"error": "bad_request", "detail": str(exc)}, status="400 Bad Request")
    except RecursionError:
        return send_json({"error": "bad_request", "detail": "RECURSION_LIMIT_EXCEEDED"}, status="400 Bad Request")
    except Exception:
        return send_json({"error": "internal_error"}, status="500 Internal Server Error")


class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    allow_reuse_address = True


class QuietWSGIHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass


def serve_forever(host: str | None = None, port: int | None = None) -> None:
    default_host = "0.0.0.0" if os.environ.get("DEPLOY_TARGET") == "cloud_run" else "127.0.0.1"
    bind_host = host or os.environ.get("BIND_HOST", default_host)
    bind_port = port or int(os.environ.get("PORT", "8080"))
    srv = ThreadingWSGIServer((bind_host, bind_port), QuietWSGIHandler)
    srv.set_app(wsgi_app)

    def _shutdown(signum: int, _frame: Any) -> None:
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    print(f"Serving WheelCap v{__version__} WSGI on {bind_host}:{bind_port}", flush=True)
    srv.serve_forever()
