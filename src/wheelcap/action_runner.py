# SPDX-License-Identifier: MIT
"""GitHub Actions Docker runner entrypoint for WheelCap v2.0.0."""

from __future__ import annotations

import json
import os
import pathlib
import sys
from typing import List, Mapping, Optional

from . import cli


def _resolve_workspace_path(raw: str, workspace: str) -> str:
    p = pathlib.Path(raw)
    if p.is_absolute() or not workspace:
        return str(p)
    return str(pathlib.Path(workspace) / p)


def run_from_env(env: Optional[Mapping[str, str]] = None) -> int:
    """Read GitHub Actions INPUT_* environment variables and run `wheelcap diff`."""
    cur_env = env if env is not None else os.environ
    workspace = cur_env.get("GITHUB_WORKSPACE", "").strip()
    baseline = cur_env.get("INPUT_BASELINE", "").strip()
    candidate = cur_env.get("INPUT_CANDIDATE", "").strip()
    sarif_out = cur_env.get("INPUT_SARIF_OUT", "").strip()
    sbom_out = cur_env.get("INPUT_SBOM_OUT", "").strip()
    receipt_out = cur_env.get("INPUT_RECEIPT_OUT", "").strip()
    provenance_out = cur_env.get("INPUT_PROVENANCE_OUT", "").strip()
    strict_flag = cur_env.get("INPUT_STRICT_RECORD", "true").strip().lower()

    if not baseline or not candidate:
        print(
            json.dumps(
                {
                    "error": "MissingActionInput",
                    "detail": "INPUT_BASELINE and INPUT_CANDIDATE are required",
                    "fail_closed": True,
                },
                ensure_ascii=True,
            )
        )
        return 2

    argv: List[str] = [
        "diff",
        _resolve_workspace_path(baseline, workspace),
        _resolve_workspace_path(candidate, workspace),
    ]
    if strict_flag not in ("false", "0", "no"):
        argv.append("--strict-record")
    if sarif_out:
        argv.extend(["--sarif-out", _resolve_workspace_path(sarif_out, workspace)])
    if sbom_out:
        argv.extend(["--sbom-out", _resolve_workspace_path(sbom_out, workspace)])
    if receipt_out:
        argv.extend(["--receipt-out", _resolve_workspace_path(receipt_out, workspace)])
    if provenance_out:
        argv.extend(["--provenance-out", _resolve_workspace_path(provenance_out, workspace)])

    return cli.main(argv)


if __name__ == "__main__":
    sys.exit(run_from_env())
