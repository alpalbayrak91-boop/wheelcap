# SPDX-License-Identifier: MIT
"""Zero-dependency Referee Calibration, Free-API Inventory Sanitizer & Grant Portal Preflight Guard.

Implements three deterministic, pure-stdlib fail-closed verification engines:
  1. Kural-5v4a vs Kural-5v4d Curator Gate & Exact Fraction Inter-Rater Reliability
     (unweighted, linear-weighted, quadratic-weighted Cohen's kappa and Gwet's AC1),
     remediating three empirically observed `ortak_bulgular` failure modes:
       - Coarse `erdos-N` topic-key collision across distinct ProofGate/WheelCap gates,
       - Ephemeral worker-container local-path regex matches without shared workspace persistence,
       - Conflation of mandatory COI=0 / human-portal external handoffs with truncated own work.
  2. `api_envanteri` vs `kota_durum` Phantom-Free-Tier Sanitizer
     and 24h HTTP-429 spillover-penalized provider routing score (bps).
  3. Primary-source Dec 2026 - Q2 2027 R&D Grant & Fellowship Portal Preflight Validator
     (ARIA Safeguarded AI Cybersecurity Track 1 Blue Teams, Emergent Ventures FormAssembly
     5099527 `.pdf` widget trap & GenAI/consensus rules, O'Shaughnessy 2027 window,
     Foresight AI Nodes RFP pause, UK AISI closed/institutional gate, 1517 Medici NA/Venmo).

All monetary quantities are expressed strictly in USD without forbidden currency symbols.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from fractions import Fraction
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

_ERDOS_RE = re.compile(
    r"erd[o\u00f6\u0151]s\s*(?:problem\s*)?#?\s*(\d+)(?:[^\n]{0,30}?\bk\s*=\s*(\d+))?",
    re.IGNORECASE,
)
_GATE_COMPONENT_RE = re.compile(
    r"\b(g\d+[._-]\d+|op-k\d+|proofgate|wheelcap|drift-watch|muhur|tahta-lab|vaieg)\b",
    re.IGNORECASE,
)
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

RETIRED_CARD_GATED_PROVIDERS: frozenset[str] = frozenset({"cerebras_free", "github_models_free"})
ONE_TIME_STARTER_POOL_PROVIDERS: frozenset[str] = frozenset({"nvidia_nim_free"})
MISTRAL_CODESTRAL_FREE_HOST = "https://codestral.mistral.ai/v1"
MISTRAL_PAID_LA_PLATEFORME_HOST = "https://api.mistral.ai/v1"


@dataclass(frozen=True)
class CuratorRecordInput:
    bulgu_id: str
    baslik: str
    istem_head: str
    kanit: int
    yenilik: int
    kullanilabilirlik: int
    konu_sapmasi: bool = False
    mukerrer_mi: bool = False
    existing_topic_keys: Tuple[str, ...] = ()
    own_scope_truncated: bool = False
    coi0_or_alp_handoff_only: bool = False
    caveat_triggered: bool = False
    salt_taslak: bool = False
    local_receipt_claimed: bool = False
    shared_workspace_persisted: bool = True
    primary_archive_count: int = 0


def _validate_score_0_3(val: int, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 3:
        raise ValueError(f"{name} must be an integer in 0..3")
    return val


def legacy_kanonik_konu_anahtari(baslik: str, istem_head: str = "") -> str:
    """Reproduce legacy curator topic key (`_ERDOS_RE` over baslik + istem[:240])."""
    combined = f"{baslik or ''} {(istem_head or '')[:240]}"
    match = _ERDOS_RE.search(combined)
    if match:
        pno = match.group(1)
        kval = match.group(2)
        return f"erdos-{pno}-k{kval}" if kval else f"erdos-{pno}"
    cleaned = _SLUG_NON_ALNUM_RE.sub("-", (baslik or "").lower()).strip("-")
    return cleaned[:64]


def scoped_kanonik_konu_anahtari(baslik: str, istem_head: str = "") -> str:
    """Hardened Kural-5v4d topic key preventing gate/component submissions from colliding on bare `erdos-N`."""
    title_str = baslik or ""
    gate_matches = [
        _SLUG_NON_ALNUM_RE.sub("-", m.group(1).lower()).strip("-")
        for m in _GATE_COMPONENT_RE.finditer(title_str)
    ]
    unique_gates = list(dict.fromkeys(g for g in gate_matches if g))
    title_erdos = _ERDOS_RE.search(title_str)
    combined_erdos = _ERDOS_RE.search(f"{title_str} {(istem_head or '')[:240]}")

    if title_erdos:
        pno = title_erdos.group(1)
        kval = title_erdos.group(2)
        base = f"erdos-{pno}-k{kval}" if kval else f"erdos-{pno}"
        if unique_gates:
            return f"{base}--{'-'.join(unique_gates)}"[:64]
        return base

    if combined_erdos and not unique_gates:
        title_slug = _SLUG_NON_ALNUM_RE.sub("-", title_str.lower()).strip("-")
        if not title_slug:
            pno = combined_erdos.group(1)
            return f"erdos-{pno}"
        return title_slug[:64]

    cleaned = _SLUG_NON_ALNUM_RE.sub("-", title_str.lower()).strip("-")
    return cleaned[:64]


def evaluate_kural5v4a(rec: CuratorRecordInput) -> Dict[str, object]:
    """Evaluate a record under legacy Kural-5v4a semantics."""
    k = _validate_score_0_3(rec.kanit, "kanit")
    y = _validate_score_0_3(rec.yenilik, "yenilik")
    u = _validate_score_0_3(rec.kullanilabilirlik, "kullanilabilirlik")
    total = k + y + u
    topic_key = legacy_kanonik_konu_anahtari(rec.baslik, rec.istem_head)
    topic_collision = bool(topic_key and topic_key in rec.existing_topic_keys)
    etkin_kesik = bool(rec.own_scope_truncated or rec.coi0_or_alp_handoff_only)
    etkin_makbuz = (
        (not rec.caveat_triggered and not rec.salt_taslak and rec.local_receipt_claimed)
        or (not rec.caveat_triggered and not rec.salt_taslak and rec.primary_archive_count >= 2 and total >= 7)
    )
    admissible = (
        not rec.konu_sapmasi
        and not rec.mukerrer_mi
        and not topic_collision
        and not etkin_kesik
        and etkin_makbuz
        and k >= 2
        and y >= 2
        and u >= 2
        and total >= 6
    )
    return {
        "bulgu_id": rec.bulgu_id,
        "rule": "Kural-5v4a",
        "durum": "ADAY" if admissible else "ZAYIF",
        "total": total,
        "topic_key": topic_key,
        "topic_collision": topic_collision,
        "etkin_kesik": etkin_kesik,
        "etkin_makbuz": etkin_makbuz,
    }


def evaluate_kural5v4d(rec: CuratorRecordInput) -> Dict[str, object]:
    """Evaluate a record under hardened Kural-5v4d semantics."""
    k = _validate_score_0_3(rec.kanit, "kanit")
    y = _validate_score_0_3(rec.yenilik, "yenilik")
    u = _validate_score_0_3(rec.kullanilabilirlik, "kullanilabilirlik")
    total = k + y + u
    topic_key = scoped_kanonik_konu_anahtari(rec.baslik, rec.istem_head)
    topic_collision = bool(topic_key and topic_key in rec.existing_topic_keys)
    etkin_kesik = bool(rec.own_scope_truncated)
    verified_local_receipt = bool(rec.local_receipt_claimed and rec.shared_workspace_persisted)
    etkin_makbuz = (
        (not rec.caveat_triggered and not rec.salt_taslak and verified_local_receipt)
        or (not rec.caveat_triggered and not rec.salt_taslak and rec.primary_archive_count >= 2 and total >= 7)
    )
    admissible = (
        not rec.konu_sapmasi
        and not rec.mukerrer_mi
        and not topic_collision
        and not etkin_kesik
        and etkin_makbuz
        and k >= 2
        and y >= 2
        and u >= 2
        and total >= 6
    )
    return {
        "bulgu_id": rec.bulgu_id,
        "rule": "Kural-5v4d",
        "durum": "ADAY" if admissible else "ZAYIF",
        "total": total,
        "topic_key": topic_key,
        "topic_collision": topic_collision,
        "etkin_kesik": etkin_kesik,
        "etkin_makbuz": etkin_makbuz,
        "coi0_handoff_preserved": bool(rec.coi0_or_alp_handoff_only and not rec.own_scope_truncated),
    }


def compute_exact_cohen_kappa_binary(
    rater_a: Sequence[bool],
    rater_b: Sequence[bool],
) -> Dict[str, Fraction]:
    """Compute exact rational Cohen's kappa and Gwet's AC1 over binary labels."""
    if len(rater_a) != len(rater_b) or len(rater_a) == 0:
        raise ValueError("rater_a and rater_b must be non-empty sequences of equal length")
    n = len(rater_a)
    tp = sum(1 for a, b in zip(rater_a, rater_b) if bool(a) and bool(b))
    tn = sum(1 for a, b in zip(rater_a, rater_b) if (not bool(a)) and (not bool(b)))
    fp = sum(1 for a, b in zip(rater_a, rater_b) if bool(a) and (not bool(b)))
    fn = sum(1 for a, b in zip(rater_a, rater_b) if (not bool(a)) and bool(b))

    po = Fraction(tp + tn, n)
    pa_pos = Fraction(tp + fp, n)
    pb_pos = Fraction(tp + fn, n)
    pe = pa_pos * pb_pos + (Fraction(1, 1) - pa_pos) * (Fraction(1, 1) - pb_pos)
    kappa = Fraction(1, 1) if pe == 1 else (po - pe) / (Fraction(1, 1) - pe)

    pi_pos = (pa_pos + pb_pos) / Fraction(2, 1)
    pe_gwet = Fraction(2, 1) * pi_pos * (Fraction(1, 1) - pi_pos)
    gwet_ac1 = Fraction(1, 1) if pe_gwet == 1 else (po - pe_gwet) / (Fraction(1, 1) - pe_gwet)

    return {
        "n": Fraction(n, 1),
        "tp": Fraction(tp, 1),
        "tn": Fraction(tn, 1),
        "fp": Fraction(fp, 1),
        "fn": Fraction(fn, 1),
        "po": po,
        "pe": pe,
        "kappa": kappa,
        "gwet_ac1": gwet_ac1,
    }


def compute_exact_weighted_kappa_ordinal(
    rater_a: Sequence[int],
    rater_b: Sequence[int],
    *,
    min_val: int = 0,
    max_val: int = 3,
    scheme: str = "quadratic",
) -> Dict[str, Fraction]:
    """Compute exact rational unweighted, linear, or quadratic Cohen's kappa on integer scales."""
    if len(rater_a) != len(rater_b) or len(rater_a) == 0:
        raise ValueError("rater_a and rater_b must be non-empty sequences of equal length")
    if max_val <= min_val:
        raise ValueError("max_val must exceed min_val")
    if scheme not in {"unweighted", "linear", "quadratic"}:
        raise ValueError(f"unsupported weighting scheme: {scheme}")

    span = max_val - min_val
    categories = list(range(min_val, max_val + 1))
    n = len(rater_a)
    counts_a: Dict[int, int] = {c: 0 for c in categories}
    counts_b: Dict[int, int] = {c: 0 for c in categories}
    joint: Dict[Tuple[int, int], int] = {(i, j): 0 for i in categories for j in categories}

    for a, b in zip(rater_a, rater_b):
        if isinstance(a, bool) or isinstance(b, bool) or a < min_val or a > max_val or b < min_val or b > max_val:
            raise ValueError(f"ordinal rating out of [{min_val}, {max_val}] bounds")
        counts_a[a] += 1
        counts_b[b] += 1
        joint[(a, b)] += 1

    def _disagreement_weight(i: int, j: int) -> Fraction:
        if i == j:
            return Fraction(0, 1)
        if scheme == "unweighted":
            return Fraction(1, 1)
        if scheme == "linear":
            return Fraction(abs(i - j), span)
        diff = i - j
        return Fraction(diff * diff, span * span)

    obs_dis = Fraction(0, 1)
    exp_dis = Fraction(0, 1)
    n_sq = n * n
    for i in categories:
        for j in categories:
            w = _disagreement_weight(i, j)
            if w != 0:
                obs_dis += w * Fraction(joint[(i, j)], n)
                exp_dis += w * Fraction(counts_a[i] * counts_b[j], n_sq)

    kappa = Fraction(1, 1) if exp_dis == 0 else Fraction(1, 1) - (obs_dis / exp_dis)
    return {
        "n": Fraction(n, 1),
        "observed_disagreement": obs_dis,
        "expected_disagreement": exp_dis,
        "kappa": kappa,
    }


@dataclass(frozen=True)
class ApiInventoryRow:
    saglayici_kodu: str
    temel_url: str
    model_kodu: str
    marjinal_maliyet_usd: float
    rpm_limiti: int
    rpd_limiti: int
    aktif: bool
    anahtar_var: bool


@dataclass(frozen=True)
class LiveQuotaLedgerRow:
    provider: str
    model_id: str
    rpm_limit: int
    rpd_limit: int
    quality_bps: int
    billing_quarantined: bool
    successes_24h: int
    quota_429_24h: int


def penalized_provider_score_bps(
    quality_bps: int,
    successes_24h: int,
    quota_429_24h: int,
) -> int:
    """Monotone HTTP-429 spillover penalty in basis points (0..10000)."""
    if quality_bps < 0 or successes_24h < 0 or quota_429_24h < 0:
        raise ValueError("quality_bps, successes_24h, and quota_429_24h must be non-negative")
    denom = max(1, successes_24h + quota_429_24h)
    penalty = (quota_429_24h * 4000) // denom
    return max(0, quality_bps - penalty)


def sanitize_api_inventory_row(
    row: ApiInventoryRow,
    live_by_provider: Optional[Mapping[str, LiveQuotaLedgerRow]] = None,
) -> Dict[str, object]:
    """Fail-closed sanitizer reconciling `api_envanteri` against live telemetry and dead-end rules."""
    reasons: List[str] = []
    code = row.saglayici_kodu.strip().lower()
    url = row.temel_url.strip().rstrip("/").lower()

    if not row.aktif:
        reasons.append("INACTIVE_ROW")
    if not row.anahtar_var:
        reasons.append("MISSING_API_KEY")
    if row.marjinal_maliyet_usd > 0.0:
        reasons.append("NON_ZERO_MARGINAL_COST_USD")
    if code in RETIRED_CARD_GATED_PROVIDERS:
        reasons.append("CARD_GATED_TRIAL_RETIRED_FREE_TIER")
    if code in ONE_TIME_STARTER_POOL_PROVIDERS:
        reasons.append("ONE_TIME_STARTER_CREDITS_NOT_DAILY_RPD")
    if "mistral" in code and "codestral" in code and url == MISTRAL_PAID_LA_PLATEFORME_HOST:
        reasons.append("ENDPOINT_HTTP_402_HOST_MISMATCH_REQUIRES_CODESTRAL_HOST")

    live_key_map = {
        "sambanova_rdu_free": "sambanova",
        "groq_lpu_free": "groq",
    }
    live_row: Optional[LiveQuotaLedgerRow] = None
    if live_by_provider is not None:
        mapped = live_key_map.get(code, code)
        live_row = live_by_provider.get(mapped)

    live_cap = row.rpd_limiti
    if live_row is not None:
        if live_row.billing_quarantined:
            reasons.append("LIVE_BILLING_QUARANTINED")
        if row.rpd_limiti > live_row.rpd_limit:
            reasons.append("RPD_OVERSTATED_VS_LIVE_LEDGER")
        live_cap = min(row.rpd_limiti, live_row.rpd_limit)

    admissible = len(reasons) == 0
    effective_rpd = max(0, live_cap) if admissible else 0
    return {
        "saglayici_kodu": row.saglayici_kodu,
        "admissible": admissible,
        "effective_rpd": effective_rpd,
        "claimed_rpd": row.rpd_limiti,
        "live_rpd_cap": live_cap,
        "reasons": tuple(reasons),
    }


@dataclass(frozen=True)
class GrantGateSpec:
    gate_id: str
    program_name: str
    portal_url: str
    portal_open: bool
    not_before_utc: str
    geo_payment_eligible_tr: bool
    requires_org_or_teaming_partner: bool
    forbids_ai_prose: bool
    forbids_pdf_upload: bool
    max_award_usd: int
    notes: str


DEC2026_EXTERNAL_GRANT_GATE_CATALOG: Dict[str, GrantGateSpec] = {
    "ARIA_SAFEGUARDED_AI_CYBER_T1": GrantGateSpec(
        gate_id="ARIA_SAFEGUARDED_AI_CYBER_T1",
        program_name="ARIA Safeguarded AI: Cybersecurity (Track 1 Blue Teams)",
        portal_url="https://aria.org.uk/opportunity-spaces/trust-everything-everywhere/safeguarded-ai/funding",
        portal_open=True,
        not_before_utc="2026-12-05T00:00:00Z",
        geo_payment_eligible_tr=True,
        requires_org_or_teaming_partner=True,
        forbids_ai_prose=False,
        forbids_pdf_upload=False,
        max_award_usd=1000000,
        notes="Rolling quarterly batches; TA1.1/TA1.2+1.3/TA1.4/Track2 archived and TA2 Phase 1 cancelled; solo researchers require org or Join-a-team partner.",
    ),
    "EMERGENT_VENTURES_MERCATUS": GrantGateSpec(
        gate_id="EMERGENT_VENTURES_MERCATUS",
        program_name="Emergent Ventures (Mercatus Center)",
        portal_url="https://mercatus.tfaforms.net/5099527",
        portal_open=True,
        not_before_utc="2026-12-05T00:00:00Z",
        geo_payment_eligible_tr=True,
        requires_org_or_teaming_partner=False,
        forbids_ai_prose=True,
        forbids_pdf_upload=True,
        max_award_usd=50000,
        notes="Rolling worldwide 13+; FormAssembly widget accepts .pdf client-side despite explicit prose ban ('no PDF\'s'); <=1500 words; AI allowed only for proofreading.",
    ),
    "OSHAUGHNESSY_FELLOWSHIP_2027": GrantGateSpec(
        gate_id="OSHAUGHNESSY_FELLOWSHIP_2027",
        program_name="O'Shaughnessy Fellowships and Grants 2027",
        portal_url="https://www.osvfellowship.com/",
        portal_open=True,
        not_before_utc="2027-01-01T00:00:00Z",
        geo_payment_eligible_tr=True,
        requires_org_or_teaming_partner=False,
        forbids_ai_prose=False,
        forbids_pdf_upload=False,
        max_award_usd=100000,
        notes="2026 cohort closed Apr 30 2026 (11,834 applicants); annual Stage 1 window opens Jan 1 - Apr 30 2027; auto-considered for 10,000 USD Grants.",
    ),
    "FORESIGHT_AI_SAFETY_NODES": GrantGateSpec(
        gate_id="FORESIGHT_AI_SAFETY_NODES",
        program_name="Foresight Institute AI for Science and Safety Nodes Grants",
        portal_url="https://foresight.org/grants/grants-ai-for-science-safety",
        portal_open=False,
        not_before_utc="2027-02-01T00:00:00Z",
        geo_payment_eligible_tr=True,
        requires_org_or_teaming_partner=False,
        forbids_ai_prose=False,
        forbids_pdf_upload=False,
        max_award_usd=100000,
        notes="Paused pending focused RFPs ('Until the RFPs are published we are not accepting further submissions'); funding-only outside SF/Berlin Nodes exceptional.",
    ),
    "UK_AISI_GRANTS": GrantGateSpec(
        gate_id="UK_AISI_GRANTS",
        program_name="UK AI Security Institute Grants (Systemic Safety / Challenge Fund)",
        portal_url="https://www.aisi.gov.uk/grants",
        portal_open=False,
        not_before_utc="2027-04-01T00:00:00Z",
        geo_payment_eligible_tr=False,
        requires_org_or_teaming_partner=True,
        forbids_ai_prose=False,
        forbids_pdf_upload=False,
        max_award_usd=254000,
        notes="Closed ('Our programmes are not currently accepting applications'); Challenge Fund restricted to eligible academic institutions and non-profits.",
    ),
    "MEDICI_1517_FUND": GrantGateSpec(
        gate_id="MEDICI_1517_FUND",
        program_name="1517 Fund Medici Project",
        portal_url="https://www.1517fund.com/medici",
        portal_open=True,
        not_before_utc="2026-12-05T00:00:00Z",
        geo_payment_eligible_tr=False,
        requires_org_or_teaming_partner=False,
        forbids_ai_prose=False,
        forbids_pdf_upload=False,
        max_award_usd=1000,
        notes="Restricted to North America (US/Canada) with Venmo/US-check disbursement rail.",
    ),
}


def validate_emergent_ventures_submission(
    *,
    proposal_text: str,
    tweet_pitch: str,
    attachment_filename: str = "",
    multimedia_url: str = "",
    ai_generated_prose: bool = False,
    has_personal_story: bool = True,
    has_consensus_view_answer: bool = True,
    has_project_and_budget: bool = True,
) -> Dict[str, object]:
    """Validate an Emergent Ventures FormAssembly 5099527 submission payload."""
    errors: List[str] = []
    raw_check = f"{proposal_text}\n{tweet_pitch}\n{attachment_filename}\n{multimedia_url}".encode("utf-8")
    if raw_check.count(36) > 0:
        errors.append("FORBIDDEN_ASCII36_CURRENCY_SYMBOL")
    if ai_generated_prose:
        errors.append("GENAI_PROSE_FORBIDDEN_PROOFREADING_ONLY")
    words = [w for w in proposal_text.split() if w.strip()]
    if len(words) == 0 or len(words) > 1500:
        errors.append(f"PROPOSAL_WORD_COUNT_OUT_OF_RANGE:{len(words)}")
    if len(proposal_text) > 32750:
        errors.append("PROPOSAL_EXCEEDS_32750_CHAR_WIDGET_CAP")
    if len(tweet_pitch.strip()) == 0 or len(tweet_pitch) > 295:
        errors.append(f"TWEET_PITCH_CHAR_CAP_VIOLATION:{len(tweet_pitch)}")
    if len(multimedia_url) > 250:
        errors.append("MULTIMEDIA_URL_EXCEEDS_250_CHARS")
    if attachment_filename:
        lower_fn = attachment_filename.strip().lower()
        if lower_fn.endswith(".pdf"):
            errors.append("SILENT_FORMASSEMBLY_PDF_TRAP_PROSE_FORBIDS_PDF")
    if not has_personal_story:
        errors.append("MISSING_PERSONAL_BIOGRAPHY_SECTION")
    if not has_consensus_view_answer:
        errors.append("MISSING_MAINSTREAM_CONSENSUS_TRICK_QUESTION")
    if not has_project_and_budget:
        errors.append("MISSING_PROJECT_AND_BUDGET_SECTION")

    return {
        "admissible": len(errors) == 0,
        "word_count": len(words),
        "tweet_chars": len(tweet_pitch),
        "errors": tuple(errors),
    }


def evaluate_grant_portal_preflight(
    gate_id: str,
    *,
    now_utc: str,
    has_org_or_teaming_partner: bool = False,
    ai_generated_prose: bool = False,
    attachment_filename: str = "",
) -> Dict[str, object]:
    """Evaluate whether a grant track can be dispatched at `now_utc`."""
    if gate_id not in DEC2026_EXTERNAL_GRANT_GATE_CATALOG:
        raise KeyError(f"unknown grant gate_id: {gate_id}")
    spec = DEC2026_EXTERNAL_GRANT_GATE_CATALOG[gate_id]
    blockers: List[str] = []
    if not spec.portal_open:
        blockers.append("PORTAL_CLOSED_OR_PAUSED")
    if now_utc < spec.not_before_utc:
        blockers.append(f"WINDOW_NOT_OPEN_BEFORE_{spec.not_before_utc}")
    if not spec.geo_payment_eligible_tr:
        blockers.append("INELIGIBLE_GEOGRAPHY_OR_PAYMENT_RAIL")
    if spec.requires_org_or_teaming_partner and not has_org_or_teaming_partner:
        blockers.append("REQUIRES_INSTITUTIONAL_OR_TEAMING_PARTNER")
    if spec.forbids_ai_prose and ai_generated_prose:
        blockers.append("FORBIDS_AI_GENERATED_PROSE")
    if spec.forbids_pdf_upload and attachment_filename.strip().lower().endswith(".pdf"):
        blockers.append("FORBIDS_PDF_ATTACHMENT")
    return {
        "gate_id": spec.gate_id,
        "admissible": len(blockers) == 0,
        "blockers": tuple(blockers),
        "portal_url": spec.portal_url,
    }
