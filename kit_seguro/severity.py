"""Severity helpers: CVSS v3.x base score and label fallbacks.

Only the standard library is used, so the tool stays easy to install
and to audit.
"""

from __future__ import annotations

import math
from typing import Iterable, Optional

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

# Approximate scores used when only a text label is available
# (for example GitHub advisories' database_specific.severity).
_LABEL_SCORES = {
    "CRITICAL": 9.0,
    "HIGH": 7.0,
    "MODERATE": 4.0,
    "MEDIUM": 4.0,
    "LOW": 0.1,
}


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: smallest number with one decimal >= value."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    """Return the CVSS v3.0/v3.1 base score for a vector, or None."""
    if not vector or not vector.startswith("CVSS:3"):
        return None
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope_changed = parts["S"] == "C"
        av = _AV[parts["AV"]]
        ac = _AC[parts["AC"]]
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[parts["PR"]]
        ui = _UI[parts["UI"]]
        c, i, a = _CIA[parts["C"]], _CIA[parts["I"]], _CIA[parts["A"]]
    except (KeyError, ValueError):
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def score_from_label(label: Optional[str]) -> Optional[float]:
    if not label:
        return None
    return _LABEL_SCORES.get(str(label).strip().upper())


def score_for_vulnerability(vuln: dict) -> Optional[float]:
    """Best available numeric score for one OSV record."""
    best: Optional[float] = None
    for sev in vuln.get("severity") or []:
        if str(sev.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_base_score(str(sev.get("score", "")))
            if score is not None and (best is None or score > best):
                best = score
    if best is not None:
        return best
    db = vuln.get("database_specific") or {}
    return score_from_label(db.get("severity"))


def max_score(scores: Iterable[Optional[float]]) -> Optional[float]:
    known = [s for s in scores if s is not None]
    return max(known) if known else None


def label_pt(score: Optional[float]) -> str:
    """Portuguese severity label for a numeric score."""
    if score is None:
        return "Desconhecida"
    if score >= 9.0:
        return "Crítica"
    if score >= 7.0:
        return "Alta"
    if score >= 4.0:
        return "Média"
    if score > 0:
        return "Baixa"
    return "Nenhuma"
