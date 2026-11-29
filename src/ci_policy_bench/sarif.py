"""SARIF 2.1.0 reading and normalization to `Alert` (DESIGN §9.1 normalize).

Field locations per tool were checked against each tool's SARIF writer
(DESIGN §8.2, §14.6). Code snippets in SARIF are never copied.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote, urlparse

from .cwe import parse_cwes
from .model import Alert
from .util import CpbError

FORMATS = ("generic", "semgrep", "codeql", "bandit", "gosec", "grep")

_LEVEL_TO_SEV = {"error": "high", "warning": "medium", "note": "low"}
_CONF_WORDS = {"very-high": "high", "high": "high", "medium": "medium", "low": "low"}


def bucket_security_severity(score) -> str | None:
    """GitHub `security-severity` score -> level.

    GitHub documents >9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
    A score of exactly 9.0 is not covered by that text; we follow the CVSS v3
    convention (9.0-10.0 critical). 0.0 or out of range -> no security severity.
    """
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s <= 0.0 or s > 10.0:
        return None
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    return "low"


def _norm_conf(v) -> str | None:
    if v is None:
        return None
    return _CONF_WORDS.get(str(v).strip().lower())


def _uri_to_path(uri: str, root: Path | None) -> str:
    # SARIF artifact URIs are percent-encoded, relative ones too (Bandit
    # quotes relative paths), so every URI is decoded (review m-02).
    uri = urlparse(uri).path if uri.startswith("file:") else uri
    path = unquote(uri).replace("\\", "/")
    if root is not None:
        r = str(root.resolve()).replace("\\", "/").rstrip("/") + "/"
        if path.startswith(r):
            path = path[len(r):]
        rr = str(root).replace("\\", "/").rstrip("/") + "/"
        if path.startswith(rr):
            path = path[len(rr):]
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/") if root is not None else path


def _rule_for(result: dict, driver_rules: list[dict], ext_rules: list[list[dict]],
              by_id: dict[str, dict]) -> dict:
    """Find the reportingDescriptor of a result.

    Rules can sit in tool.driver.rules or in tool.extensions[i].rules; a result
    then points at them through rule.toolComponent.index and rule.index
    (SARIF 2.1.0 reportingDescriptorReference). Query packs can be reported as
    extensions, so both places are searched (review m-10).
    """
    ref = result.get("rule") or {}
    comp = (ref.get("toolComponent") or {}).get("index")
    idx = ref.get("index", result.get("ruleIndex"))
    rules = ext_rules[comp] if isinstance(comp, int) and 0 <= comp < len(ext_rules) else driver_rules
    if isinstance(idx, int) and 0 <= idx < len(rules):
        return rules[idx]
    rid = result.get("ruleId") or ref.get("id")
    return by_id.get(rid, {})


def original_rule_id(rid: str, known: set[str] | None) -> str:
    """Undo Semgrep's rule-id rewriting ("dir.sub.rule-id" -> "rule-id").

    Semgrep prefixes local rule ids with their directory path unless
    --no-rewrite-rule-ids is given (default rewrite_rule_ids = true in
    Scan_CLI.ml). The adapter passes that flag; this is a fallback so that
    born dates, leak flags and severities share one key (review M-06).
    """
    if not known or rid in known:
        return rid
    hits = [k for k in known if rid.endswith("." + k)]
    return max(hits, key=len) if hits else rid


def _relationship_cwes(rule: dict) -> tuple[int, ...]:
    out = []
    for rel in rule.get("relationships", []) or []:
        tgt = rel.get("target", {})
        comp = (tgt.get("toolComponent") or {}).get("name", "")
        if comp.upper() == "CWE" and str(tgt.get("id", "")).isdigit():
            out.append(int(tgt["id"]))
    return tuple(out)


def normalize_sarif(doc: dict, tool_id: str, fmt: str = "generic", root: Path | None = None,
                    severity_overrides: dict[str, str] | None = None,
                    rule_ids: set[str] | None = None) -> list[Alert]:
    if fmt not in FORMATS:
        raise CpbError(f"unknown SARIF format {fmt!r}; expected one of {FORMATS}")
    if not isinstance(doc, dict) or "runs" not in doc:
        raise CpbError("not a SARIF log (missing 'runs')")
    overrides = {k: v.lower() for k, v in (severity_overrides or {}).items()}
    alerts: list[Alert] = []
    for run in doc.get("runs", []):
        tool = run.get("tool") or {}
        driver = tool.get("driver") or {}
        rules = driver.get("rules", []) or []
        ext_rules = [(e or {}).get("rules", []) or [] for e in tool.get("extensions", []) or []]
        by_id: dict = {}
        for group in [rules] + ext_rules:
            for r in group:
                by_id.setdefault(r.get("id"), r)
        for res in run.get("results", []) or []:
            if res.get("suppressions"):
                # Suppressed in source (e.g. nosemgrep) -> the developer would not
                # see it; kept out of policy alert sets (DESIGN §14.5 open item).
                continue
            rule = _rule_for(res, rules, ext_rules, by_id)
            rid = res.get("ruleId") or rule.get("id") or "unknown"
            if fmt == "semgrep":
                rid = original_rule_id(rid, rule_ids)
            locs = res.get("locations") or []
            if not locs:
                continue
            phys = locs[0].get("physicalLocation") or {}
            uri = (phys.get("artifactLocation") or {}).get("uri")
            region = phys.get("region") or {}
            if not uri or "startLine" not in region:
                continue
            start = int(region["startLine"])
            end = int(region.get("endLine", start))
            rprops = rule.get("properties") or {}
            xprops = res.get("properties") or {}
            tags = list(rprops.get("tags") or []) + list(xprops.get("tags") or [])
            cwes = set(parse_cwes(tags)) | set(parse_cwes(rprops.get("cwe")))
            cwes |= set(_relationship_cwes(rule))
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
            sev, conf = _severity_confidence(fmt, rid, rprops, xprops, level, tags, overrides)
            alerts.append(Alert(tool=tool_id, rule=rid, path=_uri_to_path(uri, root),
                                start=start, end=max(start, end), cwes=tuple(sorted(cwes)),
                                severity=sev, confidence=conf))
    return sorted(set(alerts), key=lambda a: a.key())


def _severity_confidence(fmt, rid, rprops, xprops, level, tags, overrides):
    sec = xprops.get("security-severity", rprops.get("security-severity"))
    if fmt == "codeql":
        # Security queries carry security-severity; quality queries do not and
        # are excluded from security policies by default (DESIGN §8.2).
        return bucket_security_severity(sec), _norm_conf(rprops.get("precision"))
    if fmt == "semgrep":
        # Semgrep SARIF maps CRITICAL and HIGH to the same level, so the
        # four-level severity comes from the pinned rule YAML when available.
        sev = overrides.get(rid) or _suffix_lookup(overrides, rid)
        sev = _SEMGREP_SEV.get(sev) if sev else _LEVEL_TO_SEV.get(level)
        conf = None
        for t in tags:
            t = str(t)
            if t.upper().endswith(" CONFIDENCE"):
                conf = _norm_conf(t.rsplit(" ", 1)[0])
        return sev, conf
    if fmt == "bandit":
        return _norm_sev(xprops.get("issue_severity")), _norm_conf(xprops.get("issue_confidence"))
    if fmt == "gosec":
        sev = None
        for t in tags:
            if str(t).upper() in ("HIGH", "MEDIUM", "LOW"):
                sev = str(t).lower()
        return sev or _LEVEL_TO_SEV.get(level), _norm_conf(rprops.get("precision"))
    # generic / grep
    sev = bucket_security_severity(sec) if sec is not None else None
    if sev is None:
        sev = _norm_sev(xprops.get("severity") or rprops.get("severity")) or _LEVEL_TO_SEV.get(level)
    return sev, _norm_conf(rprops.get("precision") or rprops.get("confidence"))


_SEMGREP_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
                "error": "high", "warning": "medium", "info": "low"}


def _norm_sev(v) -> str | None:
    if v is None:
        return None
    v = str(v).strip().lower()
    return v if v in ("low", "medium", "high", "critical") else None


def _suffix_lookup(overrides: dict[str, str], rid: str) -> str | None:
    # Local Semgrep configs prefix rule IDs with their directory path; match
    # on the last dotted component as a fallback.
    last = rid.rsplit(".", 1)[-1]
    hits = {v for k, v in overrides.items() if k.rsplit(".", 1)[-1] == last}
    return hits.pop() if len(hits) == 1 else None


def load_sarif(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CpbError(f"cannot read SARIF {path}: {exc}") from exc


def to_sarif(alerts: list[Alert], tool_name: str, rules_meta: dict[str, dict]) -> dict:
    """Write alerts as a minimal SARIF 2.1.0 log (used by built-in tools)."""
    rule_ids = sorted({a.rule for a in alerts} | set(rules_meta))
    rules = []
    for rid in rule_ids:
        meta = rules_meta.get(rid, {})
        rules.append({"id": rid, "properties": {
            "tags": [f"CWE-{c}" for c in meta.get("cwes", [])],
            "severity": meta.get("severity"),
        }})
    results = [{
        "ruleId": a.rule,
        "level": {"critical": "error", "high": "error", "medium": "warning", "low": "note"}.get(
            a.severity or "", "warning"),
        "message": {"text": a.rule},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": a.path},
                                            "region": {"startLine": a.start, "endLine": a.end}}}],
    } for a in sorted(alerts, key=lambda x: x.key())]
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": tool_name, "rules": rules}}, "results": results}]}
