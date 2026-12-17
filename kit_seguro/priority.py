"""Plain-language prioritization.

Three levels, designed for organizations without a security team:

* hoje        - act today: known to be exploited (CISA KEV) or critical
* semana      - this week: high severity, or severity unknown
* monitorizar - monitor: medium or low severity

Unknown severity is treated as "semana" on purpose: when in doubt,
look at it soon rather than ignore it.
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Set

from .osv import Finding

HOJE = "hoje"
SEMANA = "semana"
MONITORIZAR = "monitorizar"
ORDER = [HOJE, SEMANA, MONITORIZAR]


def classify(score: Optional[float], exploited: bool) -> str:
    if exploited:
        return HOJE
    if score is None:
        return SEMANA
    if score >= 9.0:
        return HOJE
    if score >= 7.0:
        return SEMANA
    return MONITORIZAR


def prioritize(findings: Iterable[Finding], kev: Optional[Set[str]]) -> List[Finding]:
    kev = kev or set()
    out = []
    for f in findings:
        f.exploited = any(cve in kev for cve in f.cves)
        f.priority = classify(f.score, f.exploited)
        out.append(f)
    out.sort(
        key=lambda f: (
            ORDER.index(f.priority),
            not f.exploited,
            -(f.score if f.score is not None else 5.0),
            f.package,
        )
    )
    return out


def counts(findings: Iterable[Finding]) -> dict:
    c = {level: 0 for level in ORDER}
    for f in findings:
        c[f.priority] += 1
    return c
