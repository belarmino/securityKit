"""Run OSV-Scanner and turn its JSON output into findings.

Kit Seguro does not reimplement vulnerability matching: it relies on
Google's OSV-Scanner and the OSV.dev database, and adds the parts that
small organizations miss (prioritization, plain-language reports).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .severity import max_score, score_for_vulnerability

# OSV-Scanner v2 exit codes: 0 = no vulnerabilities, 1 = vulnerabilities
# found, 128 = no packages found. Anything else is an error.
_OK_EXIT_CODES = {0, 1, 128}


class ScannerError(RuntimeError):
    pass


@dataclass
class Finding:
    package: str
    version: str
    ecosystem: str
    source: str
    ids: List[str]
    aliases: List[str]
    summary: str
    score: Optional[float]
    fixed_versions: List[str] = field(default_factory=list)
    exploited: bool = False
    priority: str = ""

    @property
    def primary_id(self) -> str:
        return self.ids[0] if self.ids else (self.aliases[0] if self.aliases else "?")

    @property
    def cves(self) -> List[str]:
        all_ids = self.ids + self.aliases
        return sorted({i.upper() for i in all_ids if i.upper().startswith("CVE-")})


@dataclass
class ScanResult:
    findings: List[Finding]
    packages_scanned: int
    sources: List[str]


def find_scanner(explicit: Optional[str] = None) -> str:
    path = explicit or shutil.which("osv-scanner")
    if not path:
        raise ScannerError(
            "OSV-Scanner não encontrado. Instale-o a partir de "
            "https://github.com/google/osv-scanner/releases e confirme que "
            "o comando 'osv-scanner' está no PATH (ou use --osv-scanner)."
        )
    return path


def run_osv_scanner(
    target: str,
    *,
    image: bool = False,
    offline: bool = False,
    scanner: Optional[str] = None,
    timeout: int = 900,
) -> dict:
    """Run OSV-Scanner and return its parsed JSON output."""
    binary = find_scanner(scanner)
    cmd = [binary, "scan"]
    if image:
        cmd += ["image"]
    else:
        cmd += ["source", "--recursive"]
    cmd += ["--format", "json"]
    if offline:
        cmd += ["--offline-vulnerabilities", "--download-offline-databases"]
    if target.startswith("-"):
        if image:
            raise ScannerError("Nome de imagem inválido.")
        target = "./" + target  # never let a path be read as a flag
    cmd.append(target)

    # No shell: arguments are passed as a list, never interpolated.
    proc = subprocess.run(  # noqa: S603
        cmd, capture_output=True, text=True, timeout=timeout, check=False
    )
    if proc.returncode not in _OK_EXIT_CODES:
        raise ScannerError(
            f"OSV-Scanner terminou com código {proc.returncode}: "
            f"{proc.stderr.strip()[:2000]}"
        )
    if proc.returncode == 128 or not proc.stdout.strip():
        return {"results": []}
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Saída do OSV-Scanner inválida: {exc}") from exc


def _fixed_versions(vuln: dict, name: str, ecosystem: str) -> List[str]:
    fixed = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("name") != name or pkg.get("ecosystem") != ecosystem:
            continue
        for rng in aff.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    fixed.append(str(event["fixed"]))
    return fixed


def parse_osv_output(data: dict) -> ScanResult:
    """Convert OSV-Scanner JSON (v1 or v2 layout) into findings."""
    findings: List[Finding] = []
    packages_scanned = 0
    sources: List[str] = []

    for result in data.get("results") or []:
        source = (result.get("source") or {}).get("path", "")
        if source:
            sources.append(source)
        for pkg_entry in result.get("packages") or []:
            packages_scanned += 1
            pkg = pkg_entry.get("package") or {}
            name = str(pkg.get("name", ""))
            version = str(pkg.get("version", ""))
            ecosystem = str(pkg.get("ecosystem", ""))
            vulns: Dict[str, dict] = {
                v.get("id", ""): v for v in pkg_entry.get("vulnerabilities") or []
            }

            groups = pkg_entry.get("groups") or [
                {"ids": [vid]} for vid in vulns
            ]
            seen: set = set()
            for group in groups:
                ids = [i for i in group.get("ids") or [] if i]
                if not ids or tuple(ids) in seen:
                    continue
                seen.add(tuple(ids))
                members = [vulns[i] for i in ids if i in vulns]
                aliases: List[str] = list(group.get("aliases") or [])
                for m in members:
                    aliases.extend(m.get("aliases") or [])
                aliases = sorted({a for a in aliases if a and a not in ids})

                score = None
                raw = group.get("max_severity")
                if raw not in (None, ""):
                    try:
                        score = float(raw)
                    except (TypeError, ValueError):
                        score = None
                if score is None:
                    score = max_score(score_for_vulnerability(m) for m in members)

                summary = next(
                    (m.get("summary") for m in members if m.get("summary")),
                    "",
                ) or next((m.get("details", "")[:200] for m in members), "")

                fixed: List[str] = []
                for m in members:
                    fixed.extend(_fixed_versions(m, name, ecosystem))

                findings.append(
                    Finding(
                        package=name,
                        version=version,
                        ecosystem=ecosystem,
                        source=source,
                        ids=ids,
                        aliases=aliases,
                        summary=str(summary),
                        score=score,
                        fixed_versions=_unique(fixed),
                    )
                )

    return ScanResult(findings=findings, packages_scanned=packages_scanned, sources=sources)


def _unique(items: List[str]) -> List[str]:
    out: List[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def load_osv_json(path: str) -> Tuple[dict, str]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh), path
