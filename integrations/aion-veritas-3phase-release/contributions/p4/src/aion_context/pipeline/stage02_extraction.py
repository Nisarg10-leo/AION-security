"""Stage 2: Entity, slot, temporal, and business-constraint extraction.

Includes an `ExtractorProtocol` interface so an optional language model extractor can be
integrated cleanly in front of deterministic Stages 3-10 without ever bypassing validation.
"""

from __future__ import annotations

import re
from typing import Protocol

from ..models import ExtractedSlots, RawActionSpec


class ExtractorProtocol(Protocol):
    """Optional pluggable slot-extraction interface (Stages 3-10 remain deterministic)."""

    def extract(self, question: str, intent_id: str | None) -> ExtractedSlots: ...


_RE_ASSESSMENT_ID = re.compile(r"\bsynthetic:veritas:assessment-[A-Za-z0-9._:/-]+\b")
_RE_DECISION_ID = re.compile(r"\bsynthetic:veritas:decision-[A-Za-z0-9._:/-]+\b")
_RE_CHANGE_ID = re.compile(r"\bsynthetic:prevent:[A-Za-z0-9._:/-]+\b")
_RE_OPTION_ID = re.compile(r"\bsynthetic:veritas:option-[A-Za-z0-9._:/-]+\b")
_RE_DEPLOYMENT_ID = re.compile(r"\bsynthetic:veritas:deployment-[A-Za-z0-9._:/-]+\b")
_RE_ASSET_ID = re.compile(r"\bsynthetic:veritas:critical-payment-data\b")
_RE_VULN_ID = re.compile(r"\bsynthetic:d001:vulnerability\b")
_RE_GUARDRAIL_ID = re.compile(r"\bguardrail:[0-9a-f]{64}\b", re.I)
_RE_HEX64 = re.compile(r"\b[0-9a-f]{64}\b", re.I)
_RE_D001_VERSION_ID = re.compile(r"\bd001:version:[0-9a-f]{64}\b")
_RE_D001_PACKAGE_ID = re.compile(r"\bd001:package:[0-9a-f]{64}\b")
_RE_PURL = re.compile(r"pkg:[A-Za-z0-9._+-]+/[A-Za-z0-9%._~:/@+-]+")
_RE_REPO_URL = re.compile(r"https?://[^\s,;'\"]+")
_RE_RFC3339 = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\b"
)
_RE_NAIVE_DATETIME = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?!Z|[+-]\d{2}:\d{2})\b")
_RE_DATE_ONLY = re.compile(r"\b\d{4}-\d{2}-\d{2}\b(?![T ]\d{2}:\d{2})")
_RE_EXTERNAL_ID = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,19}|GHSA(?:-[A-Za-z0-9]{4}){3}|CWE-\d+|T\d{4}(?:\.\d{3})?|"
    r"OSV-[A-Za-z0-9._-]+|stix:[a-z0-9-]+--[0-9a-f-]{36})\b",
    re.I,
)
_RE_POLICY = re.compile(r"\bveritas:scoped-decision:[A-Za-z0-9._:-]+\b")
_RE_RULE_VER = re.compile(
    r"\b(?:rule(?:_set)?\s*(?:version|pin)?\s*(?:=|is|:)?\s*v?(\d+)|"
    r"cybersecurity:veritas\s*(?:v|version\s*)?(\d+))\b",
    re.I,
)
_RE_BEFORE_AFTER_SEQ = re.compile(
    r"\b(?:between|from)\s+(?:sequence|seq|cutoff|commit)\s+(-?\d+)\s+"
    r"(?:to|and|vs\.?|through)\s+(?:sequence|seq|cutoff|commit)?\s*(-?\d+)\b",
    re.I,
)
_RE_EXPLICIT_BEFORE = re.compile(
    r"\bbefore_sequence\s*(?:=|:|is)?\s*(-?\d+)\b",
    re.I,
)
_RE_EXPLICIT_THROUGH = re.compile(
    r"\bthrough_sequence\s*(?:=|:|is)?\s*(-?\d+)\b",
    re.I,
)
_RE_SEQ_SINGLE = re.compile(
    r"\b(?:sequence|seq|cutoff|commit)\s*(?:=|:|#)?\s*(-?\d+)\b",
    re.I,
)
_RE_COST_LIMIT_UNIT = re.compile(
    r"\b(?:max(?:imum)?\s+cost(?:\s+limit)?|cost\s+(?:limit|budget|cap|bound)|"
    r"max_cost_units|budget)\s*(?:of|is|=|:|<=|under|at\s+most)?\s*(-?\d+)\s*"
    r"(?:cost\s+units?|units?)\b",
    re.I,
)
_RE_COST_LIMIT_BARE = re.compile(
    r"\b(?:max(?:imum)?\s+cost(?:\s+limit)?|cost\s+(?:limit|budget|cap|bound)|"
    r"max_cost_units|budget)\s*(?:of|is|=|:|<=|under|at\s+most)?\s*(-?\d+)\b(?!\s*(?:cost\s+)?units?)",
    re.I,
)
_RE_DOWNTIME_LIMIT_UNIT = re.compile(
    r"\b(?:max(?:imum)?\s+downtime(?:\s+limit)?|downtime\s+(?:limit|budget|cap|bound)|"
    r"max_downtime_minutes)\s*(?:of|is|=|:|<=|under|at\s+most)?\s*(-?\d+)\s*"
    r"(minutes?|mins?|min|hours?|hrs?|hr)\b",
    re.I,
)
_RE_DOWNTIME_LIMIT_BARE = re.compile(
    r"\b(?:max(?:imum)?\s+downtime(?:\s+limit)?|downtime\s+(?:limit|budget|cap|bound)|"
    r"max_downtime_minutes)\s*(?:of|is|=|:|<=|under|at\s+most)?\s*(-?\d+)\b"
    r"(?!\s*(?:minutes?|mins?|min|hours?|hrs?|hr))",
    re.I,
)
_RE_UNPINNED_TIME = re.compile(
    r"\b(today|currently|right\s+now|at\s+the\s+moment|latest\s+time|as\s+of\s+now|"
    r"yesterday|last\s+week)\b",
    re.I,
)
_RE_UNPINNED_VERSION = re.compile(
    r"\b(latest\s+version|latest\s+release|any\s+version|1\.x|2\.x|unpinned\s+version)\b",
    re.I,
)
_RE_UNMAPPED_CHANGE = re.compile(
    r"\b(disable\s+(?:the\s+)?waf|turn\s+off\s+firewall|skip\s+tls|bypass\s+auth|"
    r"upgrade\s+base\s+image|replace\s+database|open\s+port\s+\d+|"
    r"allow\s+public\s+ssh|rotate\s+kms\s+key|outside[- ]catalog)\b",
    re.I,
)


_RE_UNMAPPED_PROPOSED_CLAUSE = re.compile(
    r"(?:proposed|engineering|catalog)\s+change(?:\s+proposal)?\s*(?:to|:|=|-)\s*"
    r"([^.;\n]+?)(?=\s+(?:at|as\s+of|through|sequence|seq|cutoff|commit|valid_at)\b|[.;\n]|$)",
    re.I,
)
_RE_UNMAPPED_GATE_CLAUSE = re.compile(
    r"(?:evaluate|check|test|gate|validate)\s+(?:whether|if)\s+"
    r"([^.;\n]+?)\s+(?:passes|pass|blocks|block|breaks|break|violates|violate)\b",
    re.I,
)


def _mask_patterns(text: str, *patterns: re.Pattern[str]) -> str:
    """Replace already-extracted canonical ID spans with spaces so secondary aliases remain visible."""
    chars = list(text)
    for pat in patterns:
        for m in pat.finditer(text):
            for idx in range(m.start(), m.end()):
                chars[idx] = " "
    return "".join(chars)


def _extract_option_hints(segment: str) -> list[str]:
    """Return canonical option hints found in a compatibility segment ordered by appearance."""
    option_patterns = (
        ("synthetic:veritas:option-full-remediation", r"(?:synthetic:veritas:option-full-remediation|option-full-remediation|full[- ]remediation)"),
        ("synthetic:veritas:option-restore-checkout", r"(?:synthetic:veritas:option-restore-checkout|option-restore-checkout|restore[- ]checkout(?:\s+control)?)"),
        ("synthetic:veritas:option-restore-processor", r"(?:synthetic:veritas:option-restore-processor|option-restore-processor|restore[- ]processor(?:\s+control)?)"),
        ("synthetic:veritas:option-cheap-unverified", r"(?:synthetic:veritas:option-cheap-unverified|option-cheap-unverified|cheap[- ]unverified(?:\s+option)?)"),
    )
    found: list[tuple[int, str]] = []
    for canonical_hint, pat in option_patterns:
        for m in re.finditer(pat, segment, re.I):
            found.append((m.start(), canonical_hint))
    found.sort(key=lambda pair: pair[0])
    return list(dict.fromkeys(hint for _, hint in found))


def _dedup(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _to_minutes(value: int, unit: str) -> int:
    u = unit.lower()
    if u.startswith("h"):
        return value * 60
    return value


def _extract_actions(text: str) -> list[RawActionSpec]:
    """Extract candidate remediation options with per-option cost and downtime."""
    known_patterns = [
        ("synthetic:veritas:option-full-remediation", r"(?:synthetic:veritas:option-full-remediation|option-full-remediation|full[- ]remediation)"),
        ("synthetic:veritas:option-restore-checkout", r"(?:synthetic:veritas:option-restore-checkout|option-restore-checkout|restore[- ]checkout(?:\s+control)?)"),
        ("synthetic:veritas:option-restore-processor", r"(?:synthetic:veritas:option-restore-processor|option-restore-processor|restore[- ]processor(?:\s+control)?)"),
        ("synthetic:veritas:option-cheap-unverified", r"(?:synthetic:veritas:option-cheap-unverified|option-cheap-unverified|cheap[- ]unverified(?:\s+option)?)"),
    ]
    found: list[tuple[int, str]] = []
    for canonical_hint, pat in known_patterns:
        for m in re.finditer(pat, text, re.I):
            found.append((m.start(), canonical_hint))
            break

    # Also detect unknown option IDs explicitly written as synthetic:veritas:option-...
    for m in _RE_OPTION_ID.finditer(text):
        token = m.group(0)
        if all(hint != token for _, hint in found):
            found.append((m.start(), token))

    found.sort(key=lambda pair: pair[0])
    if not found:
        return []

    actions: list[RawActionSpec] = []
    for idx, (pos, name) in enumerate(found):
        end = found[idx + 1][0] if idx + 1 < len(found) else len(text)
        # Bound local window to avoid bleeding into global budget clauses
        window = text[pos : min(end, pos + 140)]
        cost_match = re.search(
            r"(?:cost(?:_units)?\s*(?:=|:|of)?\s*|with\s+)(-?\d+)\s*(cost\s+units?|units?)?",
            window,
            re.I,
        )
        # Avoid matching "cost limit" inside the option window
        if cost_match and re.search(r"max|limit|budget|cap", window[: cost_match.start()], re.I):
            cost_match = None
        dt_match = re.search(
            r"(?:downtime(?:_minutes)?\s*(?:=|:|of)?\s*|and\s+)(-?\d+)\s*(minutes?|mins?|min|hours?|hrs?|hr)?",
            window,
            re.I,
        )
        if dt_match and re.search(r"max|limit|budget|cap", window[: dt_match.start()], re.I):
            dt_match = None

        cost_val: int | None = None
        cost_unit = False
        if cost_match:
            cost_val = int(cost_match.group(1))
            cost_unit = bool(cost_match.group(2))

        dt_val: int | None = None
        dt_unit = False
        if dt_match:
            raw_num = int(dt_match.group(1))
            unit = dt_match.group(2)
            if unit:
                dt_val = _to_minutes(raw_num, unit)
                dt_unit = True
            else:
                dt_val = raw_num
                dt_unit = False

        actions.append(
            RawActionSpec(
                raw_name=name,
                estimated_cost_units=cost_val,
                estimated_downtime_minutes=dt_val,
                cost_unit_explicit=cost_unit,
                downtime_unit_explicit=dt_unit,
            )
        )
    return actions


def extract_slots(question: str, intent_id: str | None = None) -> ExtractedSlots:
    """Stage 2: Extract raw entity references, temporal markers, and constraints."""
    text = question.strip()
    slots = ExtractedSlots()

    # Exact canonical IDs
    slots.assessment_refs.extend(_RE_ASSESSMENT_ID.findall(text))
    slots.decision_refs.extend(_RE_DECISION_ID.findall(text))
    slots.change_refs.extend(_RE_CHANGE_ID.findall(text))
    slots.deployment_refs.extend(_RE_DEPLOYMENT_ID.findall(text))
    slots.asset_refs.extend(_RE_ASSET_ID.findall(text))
    slots.finding_refs.extend(_RE_VULN_ID.findall(text))
    slots.guardrail_ids.extend(m.lower() for m in _RE_GUARDRAIL_ID.findall(text))
    slots.release_refs.extend(_RE_D001_VERSION_ID.findall(text))
    slots.package_refs.extend(_RE_D001_PACKAGE_ID.findall(text))

    # 64-hex digests that aren't part of guardrail:/d001: prefixes
    for m in _RE_HEX64.finditer(text):
        prefix = text[max(0, m.start() - 12) : m.start()].lower()
        if not prefix.endswith(("guardrail:", "version:", "package:", "claim:")):
            slots.revision_digests.append(m.group(0).lower())

    # PURLs (D-05: handle versioned scoped npm PURLs with '@' or '%40')
    for purl in _RE_PURL.findall(text):
        cleaned = purl.rstrip(".,;:)")
        pkg_prefix, sep, ver_suffix = cleaned.rpartition("@")
        if sep and "/" in pkg_prefix and ver_suffix and "/" not in ver_suffix:
            slots.release_refs.append(cleaned)
        else:
            slots.package_refs.append(cleaned)

    # Repo URLs
    slots.raw_repo_urls.extend(u.rstrip(".,;:)") for u in _RE_REPO_URL.findall(text))

    # External IDs
    for ext in _RE_EXTERNAL_ID.findall(text):
        slots.raw_external_ids.append(ext)

    # Natural-language aliases for deployments, assessments, decisions, assets, findings, configs
    # D-01: mask out exact canonical IDs rather than skipping alias scans so mixed ID+alias inputs are caught.
    lower = text.lower()
    masked_lower = _mask_patterns(
        text,
        _RE_ASSESSMENT_ID,
        _RE_DECISION_ID,
        _RE_CHANGE_ID,
        _RE_DEPLOYMENT_ID,
        _RE_OPTION_ID,
    ).lower()

    for alias, target in (
        ("checkout deployment", "checkout deployment"),
        ("checkout service", "checkout deployment"),
        ("payments deployment", "payments deployment"),
        ("payments service", "payments deployment"),
        ("processor deployment", "processor deployment"),
        ("processor service", "processor deployment"),
        ("internal processor", "processor deployment"),
    ):
        if alias in masked_lower:
            slots.deployment_refs.append(target)
    if re.search(r"\bpayment\s+(?:service|workload)\b", masked_lower):
        slots.deployment_refs.append("payment service")

    for alias in (
        "assessment-checkout",
        "checkout exposure assessment",
        "checkout assessment",
        "assessment-payments",
        "payments exposure assessment",
        "payments assessment",
        "assessment-processor",
        "processor exposure assessment",
        "processor assessment",
    ):
        if alias in masked_lower:
            slots.assessment_refs.append(alias)

    for alias in (
        "decision-checkout",
        "checkout risk decision",
        "checkout decision",
        "checkout risk acceptance",
        "decision-payments",
        "payments risk decision",
        "payments decision",
        "payments risk acceptance",
        "decision-processor",
        "processor risk decision",
        "processor decision",
        "processor risk acceptance",
    ):
        if alias in masked_lower:
            slots.decision_refs.append(alias)
    if re.search(r"\bpayment\s+(?:risk\s+)?decision\b", masked_lower):
        slots.decision_refs.append("payment decision")

    if not slots.asset_refs:
        for alias in ("critical-payment-data", "critical payment data", "payment data asset"):
            if alias in lower:
                slots.asset_refs.append(alias)

    if not slots.finding_refs:
        for alias in ("d001 vulnerability", "modeled vulnerability", "synthetic vulnerability"):
            if alias in lower:
                slots.finding_refs.append(alias)

    # Packages & versions in prose
    if "pypi" in lower:
        slots.ecosystem_hints.append("pypi")
    if "npm" in lower:
        slots.ecosystem_hints.append("npm")
    if re.search(r"\bd001[_-]demo\b", lower) and not slots.package_refs and not slots.release_refs:
        m_pkg = re.search(r"\bd001[_-]demo\b", text, re.I)
        if m_pkg:
            slots.package_refs.append(m_pkg.group(0))
    ver_match = re.search(r"\b(?:version|release|v)\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", lower)
    if ver_match:
        slots.version_refs.append(ver_match.group(1))
    elif re.search(r"\bd001[_-]demo\s+(?:==|@)?\s*([0-9]+\.[0-9]+)\b", lower):
        m_v = re.search(r"\bd001[_-]demo\s+(?:==|@)?\s*([0-9]+\.[0-9]+)\b", lower)
        if m_v:
            slots.version_refs.append(m_v.group(1))

    # Configurations
    for cfg in ("normal-payment-mode", "offline-maintenance"):
        if cfg in lower:
            slots.configurations.append(cfg)
    if "normal payment mode" in lower and "normal-payment-mode" not in slots.configurations:
        slots.configurations.append("normal-payment-mode")

    # Policy & rule version pins
    slots.policy_refs.extend(_RE_POLICY.findall(text))
    for m in _RE_RULE_VER.finditer(text):
        ver = m.group(1) or m.group(2)
        if ver:
            slots.rule_version_refs.append(ver)

    # Proposed change phrases (in-catalog or unmapped)
    for alias in (
        "remove-checkout-primary",
        "remove-payments-monitor",
        "new-checkout-profile",
        "report-label",
        "omit primary checkout boundary control",
        "omit the modeled primary checkout boundary control",
        "omit the modeled payments monitoring control",
        "new checkout profile",
        "rename reporting label",
    ):
        if alias in masked_lower:
            slots.change_refs.append(alias)
    for m in _RE_UNMAPPED_CHANGE.finditer(text):
        slots.unmapped_proposed_change_phrases.append(m.group(0))
    # D-03: detect arbitrary unmapped proposed-change descriptions when no catalog entry matched
    if intent_id == "evaluate_proposed_change" and not slots.change_refs:
        for pat in (_RE_UNMAPPED_PROPOSED_CLAUSE, _RE_UNMAPPED_GATE_CLAUSE):
            for m_clause in pat.finditer(text):
                clause = m_clause.group(1).strip()
                if clause and not re.match(r"^(?:for|on)\s+synthetic:prevent:", clause, re.I):
                    slots.unmapped_proposed_change_phrases.append(clause)
        if not slots.unmapped_proposed_change_phrases:
            m_quoted = re.search(r"['\"`]([A-Za-z0-9._:/ -]{3,80})['\"`]", text)
            if m_quoted:
                slots.unmapped_proposed_change_phrases.append(m_quoted.group(1).strip())

    # Timestamps & unpinned time/version expressions
    slots.timestamps.extend(_RE_RFC3339.findall(text))
    for bad_ts in _RE_NAIVE_DATETIME.findall(text):
        slots.malformed_tokens.append(f"timestamp_missing_timezone:{bad_ts}")
    for date_only in _RE_DATE_ONLY.findall(text):
        slots.malformed_tokens.append(f"date_only_without_time:{date_only}")
    slots.unpinned_time_phrases.extend(_RE_UNPINNED_TIME.findall(text))
    slots.unpinned_version_phrases.extend(_RE_UNPINNED_VERSION.findall(text))

    # Sequence cutoffs
    pair_match = _RE_BEFORE_AFTER_SEQ.search(text)
    if pair_match:
        b_seq = int(pair_match.group(1))
        t_seq = int(pair_match.group(2))
        slots.before_sequence = b_seq
        slots.through_sequence = t_seq
        slots.sequence_cutoffs.extend([b_seq, t_seq])

    exp_before = _RE_EXPLICIT_BEFORE.search(text)
    if exp_before:
        slots.before_sequence = int(exp_before.group(1))
    exp_through = _RE_EXPLICIT_THROUGH.search(text)
    if exp_through:
        slots.through_sequence = int(exp_through.group(1))

    if slots.through_sequence is None:
        all_seqs = [int(x) for x in _RE_SEQ_SINGLE.findall(text)]
        if all_seqs:
            slots.sequence_cutoffs.extend(all_seqs)
            if intent_id == "explain_decision_change" and len(all_seqs) >= 2 and slots.before_sequence is None:
                slots.before_sequence = all_seqs[0]
                slots.through_sequence = all_seqs[1]
            else:
                slots.through_sequence = all_seqs[-1]

    # Options & business constraints
    slots.actions = _extract_actions(text)
    if intent_id == "evaluate_defensive_options":
        # Collect distinct assessment refs targeted by options
        slots.required_assessment_refs = _dedup(slots.assessment_refs)
        if not slots.required_assessment_refs:
            for tag, target in (
                ("checkout", "synthetic:veritas:assessment-checkout"),
                ("processor", "synthetic:veritas:assessment-processor"),
                ("payments", "synthetic:veritas:assessment-payments"),
            ):
                if re.search(rf"\b{tag}\b", lower):
                    slots.required_assessment_refs.append(target)

    m_cost_u = _RE_COST_LIMIT_UNIT.search(text)
    if m_cost_u:
        slots.max_cost_units = int(m_cost_u.group(1))
        slots.cost_limit_unit_explicit = True
    else:
        m_cost_b = _RE_COST_LIMIT_BARE.search(text)
        if m_cost_b:
            slots.max_cost_units = int(m_cost_b.group(1))
            slots.cost_limit_unit_explicit = False

    m_dt_u = _RE_DOWNTIME_LIMIT_UNIT.search(text)
    if m_dt_u:
        slots.max_downtime_minutes = _to_minutes(int(m_dt_u.group(1)), m_dt_u.group(2))
        slots.downtime_limit_unit_explicit = True
    else:
        m_dt_b = _RE_DOWNTIME_LIMIT_BARE.search(text)
        if m_dt_b:
            slots.max_downtime_minutes = int(m_dt_b.group(1))
            slots.downtime_limit_unit_explicit = False

    if re.search(r"\bparallel\b|\bconcurrent\b|\bsimultaneous\b", lower):
        slots.downtime_model = "parallel"
    elif re.search(r"\bserial\b|\bsequential\b", lower):
        slots.downtime_model = "serial"

    if re.search(r"\bno\s+compatible\s+pairs\b|\bcompatible_pairs\s*=\s*\[\s*\]|\bincompatible\b", lower):
        slots.compatibility_explicitly_none = True

    compat_match = re.search(
        r"(?:compatible(?:\s+pairs?)?(?:\s+include|\s+are|\s*:|\s*=))\s*(.+?)(?:\.|$)",
        text,
        re.I,
    )
    if compat_match and not slots.compatibility_explicitly_none:
        seg = compat_match.group(1)
        # D-06: extract multiple compatible pairs (parenthesized/bracketed groups or separated clauses)
        bracket_groups = re.findall(r"[\(\[]([^\)\]]+)[\)\]]", seg)
        seen_pair_sets: set[frozenset[str]] = set()
        if bracket_groups:
            for grp in bracket_groups:
                hints = _extract_option_hints(grp)
                if len(hints) >= 2:
                    pair = (hints[0], hints[1])
                    key = frozenset(pair)
                    if key not in seen_pair_sets:
                        seen_pair_sets.add(key)
                        slots.compatible_pairs_raw.append(pair)
        else:
            for chunk in re.split(r"\s*[;,]\s*", seg):
                hints = _extract_option_hints(chunk)
                if len(hints) >= 2:
                    pair = (hints[0], hints[1])
                    key = frozenset(pair)
                    if key not in seen_pair_sets:
                        seen_pair_sets.add(key)
                        slots.compatible_pairs_raw.append(pair)
            if not slots.compatible_pairs_raw:
                hints = _extract_option_hints(seg)
                if len(hints) >= 2:
                    slots.compatible_pairs_raw.append((hints[0], hints[1]))

    # Deduplicate string lists
    slots.assessment_refs = _dedup(slots.assessment_refs)
    slots.deployment_refs = _dedup(slots.deployment_refs)
    slots.finding_refs = _dedup(slots.finding_refs)
    slots.release_refs = _dedup(slots.release_refs)
    slots.package_refs = _dedup(slots.package_refs)
    slots.ecosystem_hints = _dedup(slots.ecosystem_hints)
    slots.version_refs = _dedup(slots.version_refs)
    slots.asset_refs = _dedup(slots.asset_refs)
    slots.configurations = _dedup(slots.configurations)
    slots.decision_refs = _dedup(slots.decision_refs)
    slots.policy_refs = _dedup(slots.policy_refs)
    slots.rule_version_refs = _dedup(slots.rule_version_refs)
    slots.change_refs = _dedup(slots.change_refs)
    slots.guardrail_ids = _dedup(slots.guardrail_ids)
    slots.revision_digests = _dedup(slots.revision_digests)
    slots.timestamps = _dedup(slots.timestamps)
    slots.raw_external_ids = _dedup(slots.raw_external_ids)
    slots.raw_repo_urls = _dedup(slots.raw_repo_urls)
    slots.malformed_tokens = _dedup(slots.malformed_tokens)
    return slots
