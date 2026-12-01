"""Zero-dependency FLOSS/fund funding.json v1.0.0/v1.1.0 & go-funding-json validator.

Validates structural JSON-Schema constraints (fundingjson.org v1.0.0 & v1.1.0)
and reference Go validator semantics (floss-fund/go-funding-json & portal):
  - SemVer major version v1 enforcement (v1.0.0 canonical target),
  - Strict ID/tag lexical rules (no consecutive hyphens, lowercase ASCII),
  - SPDX license prefix & common OSI identifier verification,
  - ISO-4217 3-letter currency code & non-negative amount bounds,
  - Channel GUID referential integrity across funding.plans[].channels,
  - CDN host blocklist (*.githubusercontent.com, *.amazonaws.com) on canonical
    manifest URLs and 4-state WellKnownURL provenance resolution.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from email.utils import parseaddr
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

VALID_ENTITY_TYPES: Set[str] = {"individual", "group", "organisation", "other"}
VALID_ENTITY_ROLES: Set[str] = {"owner", "steward", "maintainer", "contributor", "other"}
VALID_CHANNEL_TYPES: Set[str] = {"bank", "payment-provider", "cheque", "cash", "other"}
VALID_PLAN_STATUS: Set[str] = {"active", "inactive"}
VALID_PLAN_FREQUENCIES: Set[str] = {
    "one-time",
    "weekly",
    "fortnightly",
    "monthly",
    "yearly",
    "other",
}
VALID_CURRENCIES: Set[str] = {
    "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD", "JPY", "SGD", "INR", "SEK", "NOK", "DKK", "PLN", "TRY",
}
VALID_SPDX_IDS: Set[str] = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.1-only",
    "LGPL-3.0-only",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "MPL-2.0",
    "ISC",
    "Unlicense",
    "CC0-1.0",
}

SEMVER_V1_RE = re.compile(r"\Av1\.\d+\.\d+\Z")
ID_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\Z")
TAG_RE = re.compile(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\Z")
PHONE_RE = re.compile(r"\A\+?(?:\d+-)*\d+\Z")
CURRENCY_RE = re.compile(r"\A[A-Z]{3}\Z")
DISALLOWED_CDN_SUFFIXES: Tuple[str, ...] = (".githubusercontent.com", ".amazonaws.com")


def is_valid_id(value: str) -> bool:
    return isinstance(value, str) and 3 <= len(value) <= 32 and "--" not in value and bool(ID_RE.match(value))


def is_valid_tag(value: str) -> bool:
    return isinstance(value, str) and 2 <= len(value) <= 32 and bool(TAG_RE.match(value))


def is_disallowed_cdn_host(host: str) -> bool:
    h = host.lower().strip()
    return any(h == suf.lstrip(".") or h.endswith(suf) for suf in DISALLOWED_CDN_SUFFIXES)


def _norm_dir_path(url_path: str, is_manifest: bool = False) -> str:
    p = url_path or "/"
    if is_manifest and "/" in p:
        p = p.rsplit("/", 1)[0] + "/"
    if not p.endswith("/"):
        p += "/"
    return p


def classify_well_known(
    manifest_url: str,
    target_url: str,
    well_known_url: str,
    well_known_lines: Optional[Sequence[str]] = None,
) -> Tuple[str, Optional[str]]:
    """Replicate go-funding-json 4-state WellKnownURL + CheckProvenance logic.

    Returns (state, error_or_warning_message) where state is one of:
      - 'not_required'
      - 'required'
      - 'valid'
      - 'invalid'
    """
    mp = urlparse(manifest_url)
    tp = urlparse(target_url)
    if mp.scheme not in {"http", "https"} or not mp.netloc:
        return "invalid", "manifest_url must be a valid http(s) URL"
    if is_disallowed_cdn_host(mp.hostname or ""):
        return "invalid", f"manifest_url host '{mp.hostname}' is blocked by portal CDN rules"
    if tp.scheme not in {"http", "https"} or not tp.netloc:
        return "invalid", "target url must be a valid http(s) URL"

    m_host = (mp.hostname or "").lower()
    t_host = (tp.hostname or "").lower()
    mf_dir = _norm_dir_path(mp.path, is_manifest=True)
    tg_dir = _norm_dir_path(tp.path, is_manifest=False)

    same_origin_verified = False
    if m_host == t_host:
        if mf_dir == "/" or tg_dir.startswith(mf_dir) or mf_dir.startswith(tg_dir):
            same_origin_verified = True
        elif m_host == "github.com":
            m_parts = [seg for seg in mp.path.split("/") if seg]
            t_parts = [seg for seg in tp.path.split("/") if seg]
            if len(m_parts) >= 2 and len(t_parts) >= 1 and m_parts[0] == m_parts[1] == t_parts[0]:
                same_origin_verified = True

    if same_origin_verified:
        return "not_required", None

    if not well_known_url:
        return "required", "cross-origin or sibling-repo target requires wellKnown provenance"

    wp = urlparse(well_known_url)
    w_host = (wp.hostname or "").lower()
    if wp.scheme not in {"http", "https"} or not w_host:
        return "invalid", "wellKnown must be a valid http(s) URL"
    if is_disallowed_cdn_host(w_host):
        return "invalid", f"wellKnown host '{w_host}' uses a disallowed CDN domain"
    if w_host != t_host:
        return "invalid", f"wellKnown host '{w_host}' must match target host '{t_host}'"
    if not wp.path.endswith("/.well-known/funding-manifest-urls"):
        return "invalid", "wellKnown path must end with /.well-known/funding-manifest-urls"

    wk_prefix = wp.path[: -len("/.well-known/funding-manifest-urls")] + "/"
    if wk_prefix != "/" and not tg_dir.startswith(wk_prefix):
        return "invalid", f"wellKnown prefix '{wk_prefix}' does not cover target path '{tg_dir}'"

    if well_known_lines is not None:
        scanned = [ln.strip() for ln in list(well_known_lines)[:100] if ln.strip()]
        if manifest_url not in scanned:
            return "invalid", f"canonical manifest_url '{manifest_url}' not found in well-known lines"

    return "valid", None


def _validate_url_obj(
    obj: Any,
    field_path: str,
    errors: List[str],
    warnings: List[str],
    manifest_url: Optional[str],
    well_known_lines: Optional[Sequence[str]],
) -> None:
    if not isinstance(obj, dict):
        errors.append(f"{field_path}: expected object with 'url'")
        return
    extra = set(obj.keys()) - {"url", "wellKnown"}
    if extra:
        errors.append(f"{field_path}: unexpected properties {sorted(extra)}")
    url = obj.get("url")
    wk = obj.get("wellKnown", "")
    if not isinstance(url, str) or not (10 <= len(url) <= 250):
        errors.append(f"{field_path}.url: must be string of length 10..250")
        return
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        errors.append(f"{field_path}.url: invalid http(s) URL '{url}'")
        return
    if not isinstance(wk, str) or len(wk) > 250:
        errors.append(f"{field_path}.wellKnown: must be string of length 0..250")
        return
    if manifest_url:
        state, msg = classify_well_known(manifest_url, url, wk, well_known_lines)
        if state == "invalid":
            errors.append(f"{field_path}.wellKnown: {msg}")
        elif state == "required":
            warnings.append(f"{field_path}.wellKnown: {msg}")
        elif state == "not_required" and wk != "":
            warnings.append(f"{field_path}.wellKnown: redundant non-empty wellKnown on same-origin prefix")


def validate_funding_manifest(
    data: Any,
    *,
    schema_mode: str = "v1.0.0",
    manifest_url: Optional[str] = None,
    well_known_lines: Optional[Sequence[str]] = None,
    raw_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Validate parsed funding.json dictionary and optional raw byte hygiene."""
    errors: List[str] = []
    warnings: List[str] = []

    if raw_bytes is not None and raw_bytes.count(36) > 0:
        errors.append("raw_bytes: contains forbidden ASCII-36 currency symbol byte")

    if not isinstance(data, dict):
        return {"valid": False, "errors": ["root: manifest must be a JSON object"], "warnings": []}

    allowed_root = {"version", "entity", "projects", "funding"}
    extra_root = set(data.keys()) - allowed_root
    if extra_root:
        errors.append(f"root: unexpected properties {sorted(extra_root)}")

    version = data.get("version")
    if schema_mode == "v1.0.0" and version is None:
        errors.append("version: required in v1.0.0 schema mode")
    if version is not None:
        if not isinstance(version, str) or not SEMVER_V1_RE.match(version):
            errors.append("version: must match SemVer v1.x.y (e.g. 'v1.0.0')")
        elif version != "v1.0.0":
            warnings.append(f"version: '{version}' differs from go-funding-json CurrentVersion 'v1.0.0'")
    else:
        errors.append("version: go-funding-json requires major version v1 even when v1.1.0 schema omits it")

    entity = data.get("entity")
    if not isinstance(entity, dict):
        errors.append("entity: required object")
    else:
        extra_ent = set(entity.keys()) - {"type", "role", "name", "email", "phone", "description", "webpageUrl"}
        if extra_ent:
            errors.append(f"entity: unexpected properties {sorted(extra_ent)}")
        if entity.get("type") not in VALID_ENTITY_TYPES:
            errors.append(f"entity.type: must be one of {sorted(VALID_ENTITY_TYPES)}")
        if entity.get("role") not in VALID_ENTITY_ROLES:
            errors.append(f"entity.role: must be one of {sorted(VALID_ENTITY_ROLES)}")
        name = entity.get("name")
        if not isinstance(name, str) or not (2 <= len(name.strip()) <= 250):
            errors.append("entity.name: must be string of length 2..250")
        email = entity.get("email")
        if not isinstance(email, str) or not (3 <= len(email) <= 250):
            errors.append("entity.email: must be string of length 3..250")
        else:
            disp, addr = parseaddr(email)
            if disp or addr != email or "@" not in addr or "." not in addr.split("@", 1)[1]:
                errors.append("entity.email: must be a bare RFC 5322 address without display name")
        phone = entity.get("phone", "")
        if phone is not None:
            if not isinstance(phone, str) or len(phone) > 32 or (phone != "" and not PHONE_RE.match(phone)):
                errors.append("entity.phone: invalid format or exceeds 32 chars")
        desc = entity.get("description")
        if not isinstance(desc, str) or not (5 <= len(desc.strip()) <= 2000):
            errors.append("entity.description: must be string of length 5..2000")
        _validate_url_obj(entity.get("webpageUrl"), "entity.webpageUrl", errors, warnings, manifest_url, well_known_lines)

    projects = data.get("projects")
    if not isinstance(projects, list) or not (1 <= len(projects) <= 30):
        errors.append("projects: go-funding-json requires 1..30 project entries")
    else:
        seen_proj_guids: Set[str] = set()
        for idx, proj in enumerate(projects):
            pp = f"projects[{idx}]"
            if not isinstance(proj, dict):
                errors.append(f"{pp}: must be an object")
                continue
            extra_p = set(proj.keys()) - {
                "guid", "name", "description", "webpageUrl", "repositoryUrl", "licenses", "tags"
            }
            if extra_p:
                errors.append(f"{pp}: unexpected properties {sorted(extra_p)}")
            pguid = proj.get("guid", "")
            if not is_valid_id(pguid):
                errors.append(f"{pp}.guid: invalid ID '{pguid}' (3..32 lowercase [a-z0-9-], no '--')")
            elif pguid in seen_proj_guids:
                errors.append(f"{pp}.guid: duplicate project guid '{pguid}'")
            else:
                seen_proj_guids.add(pguid)
            pname = proj.get("name")
            if not isinstance(pname, str) or not (1 <= len(pname.strip()) <= 250):
                errors.append(f"{pp}.name: must be string of length 1..250")
            pdesc = proj.get("description")
            if not isinstance(pdesc, str) or not (5 <= len(pdesc.strip()) <= 2000):
                errors.append(f"{pp}.description: must be string of length 5..2000")
            _validate_url_obj(proj.get("webpageUrl"), f"{pp}.webpageUrl", errors, warnings, manifest_url, well_known_lines)
            _validate_url_obj(proj.get("repositoryUrl"), f"{pp}.repositoryUrl", errors, warnings, manifest_url, well_known_lines)

            lics = proj.get("licenses")
            if not isinstance(lics, list) or not (1 <= len(lics) <= 5):
                errors.append(f"{pp}.licenses: must be list of 1..5 items")
            else:
                for lic in lics:
                    if not isinstance(lic, str) or not (2 <= len(lic) <= 64):
                        errors.append(f"{pp}.licenses: invalid entry '{lic}'")
                    elif lic.startswith("spdx:"):
                        spdx_code = lic.split(":", 1)[1]
                        if spdx_code not in VALID_SPDX_IDS:
                            errors.append(f"{pp}.licenses: unrecognized SPDX identifier '{spdx_code}'")
                    else:
                        warnings.append(f"{pp}.licenses: '{lic}' should use 'spdx:' prefix")

            tags = proj.get("tags")
            if not isinstance(tags, list) or not (1 <= len(tags) <= 10):
                errors.append(f"{pp}.tags: must be list of 1..10 tags")
            else:
                for t in tags:
                    if not is_valid_tag(t):
                        errors.append(f"{pp}.tags: invalid tag '{t}'")

    funding = data.get("funding")
    if not isinstance(funding, dict):
        errors.append("funding: required object")
    else:
        extra_f = set(funding.keys()) - {"channels", "plans"}
        if extra_f:
            errors.append(f"funding: unexpected properties {sorted(extra_f)}")
        channels = funding.get("channels")
        channel_guids: Set[str] = set()
        if not isinstance(channels, list) or not (1 <= len(channels) <= 10):
            errors.append("funding.channels: must be list of 1..10 channels")
        else:
            for idx, ch in enumerate(channels):
                cp = f"funding.channels[{idx}]"
                if not isinstance(ch, dict):
                    errors.append(f"{cp}: must be an object")
                    continue
                extra_c = set(ch.keys()) - {"guid", "type", "address", "description"}
                if extra_c:
                    errors.append(f"{cp}: unexpected properties {sorted(extra_c)}")
                cguid = ch.get("guid", "")
                if not is_valid_id(cguid):
                    errors.append(f"{cp}.guid: invalid ID '{cguid}'")
                elif cguid in channel_guids:
                    errors.append(f"{cp}.guid: duplicate channel guid '{cguid}'")
                else:
                    channel_guids.add(cguid)
                if ch.get("type") not in VALID_CHANNEL_TYPES:
                    errors.append(f"{cp}.type: must be one of {sorted(VALID_CHANNEL_TYPES)}")
                addr = ch.get("address", "")
                if addr is not None and (not isinstance(addr, str) or len(addr) > 250):
                    errors.append(f"{cp}.address: must be string <= 250 chars")
                cdesc = ch.get("description", "")
                if cdesc is not None and (not isinstance(cdesc, str) or len(cdesc) > 500):
                    errors.append(f"{cp}.description: must be string <= 500 chars")

        plans = funding.get("plans")
        if not isinstance(plans, list) or not (1 <= len(plans) <= 10):
            errors.append("funding.plans: must be list of 1..10 plans")
        else:
            plan_guids: Set[str] = set()
            for idx, pl in enumerate(plans):
                plp = f"funding.plans[{idx}]"
                if not isinstance(pl, dict):
                    errors.append(f"{plp}: must be an object")
                    continue
                extra_pl = set(pl.keys()) - {
                    "guid", "status", "name", "description", "amount", "currency", "frequency", "channels"
                }
                if extra_pl:
                    errors.append(f"{plp}: unexpected properties {sorted(extra_pl)}")
                pguid = pl.get("guid", "")
                if not is_valid_id(pguid):
                    errors.append(f"{plp}.guid: invalid ID '{pguid}'")
                elif pguid in plan_guids:
                    errors.append(f"{plp}.guid: duplicate plan guid '{pguid}'")
                else:
                    plan_guids.add(pguid)
                if pl.get("status") not in VALID_PLAN_STATUS:
                    errors.append(f"{plp}.status: must be active or inactive")
                pname = pl.get("name")
                if not isinstance(pname, str) or not (3 <= len(pname.strip()) <= 250):
                    errors.append(f"{plp}.name: must be string of length 3..250")
                pdesc = pl.get("description", "")
                if pdesc is not None and (not isinstance(pdesc, str) or len(pdesc) > 500):
                    errors.append(f"{plp}.description: must be string <= 500 chars")
                amt = pl.get("amount")
                if isinstance(amt, bool) or not isinstance(amt, (int, float)) or amt < 0 or amt > 1_000_000_000:
                    errors.append(f"{plp}.amount: must be non-negative number <= 1000000000")
                curr = pl.get("currency")
                if not isinstance(curr, str) or not CURRENCY_RE.match(curr) or curr not in VALID_CURRENCIES:
                    errors.append(f"{plp}.currency: must be valid 3-letter ISO-4217 code (got '{curr}')")
                if pl.get("frequency") not in VALID_PLAN_FREQUENCIES:
                    errors.append(f"{plp}.frequency: invalid frequency '{pl.get('frequency')}'")
                pch = pl.get("channels")
                if not isinstance(pch, list) or len(pch) == 0:
                    errors.append(f"{plp}.channels: must reference at least one channel guid")
                else:
                    for ref in pch:
                        if ref not in channel_guids:
                            errors.append(f"{plp}.channels: unknown channel guid '{ref}'")

    if manifest_url and len(manifest_url) > 200:
        errors.append("manifest_url: exceeds portal 200-char submission limit")

    return {
        "valid": len(errors) == 0,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
    }


def validate_manifest_file(
    path: pathlib.Path,
    *,
    manifest_url: Optional[str] = None,
    well_known_path: Optional[pathlib.Path] = None,
    strict_warnings: bool = False,
) -> Dict[str, Any]:
    raw = path.read_bytes()
    wk_lines: Optional[List[str]] = None
    if well_known_path is not None and well_known_path.exists():
        wk_raw = well_known_path.read_bytes()
        wk_lines = wk_raw.decode("utf-8").splitlines()
    data = json.loads(raw.decode("utf-8"))
    report = validate_funding_manifest(
        data,
        manifest_url=manifest_url,
        well_known_lines=wk_lines,
        raw_bytes=raw,
    )
    if strict_warnings and report["warning_count"] > 0:
        report["valid"] = False
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Validate FLOSS/fund funding.json manifest.")
    parser.add_argument("manifest", type=pathlib.Path, help="Path to funding.json")
    parser.add_argument("--manifest-url", default=None, help="Canonical submission URL")
    parser.add_argument("--well-known-file", type=pathlib.Path, default=None, help="Optional .well-known/funding-manifest-urls file")
    parser.add_argument("--strict", action="store_true", help="Fail on warnings as well as errors")
    args = parser.parse_args(argv)

    report = validate_manifest_file(
        args.manifest,
        manifest_url=args.manifest_url,
        well_known_path=args.well_known_file,
        strict_warnings=args.strict,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
