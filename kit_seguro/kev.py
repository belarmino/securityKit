"""CISA Known Exploited Vulnerabilities (KEV) catalogue.

The catalogue lists vulnerabilities that attackers are already using.
It is downloaded once and cached locally for 24 hours; a local file can
be given instead, for offline use.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
from pathlib import Path
from typing import Optional, Set

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
CACHE_MAX_AGE_SECONDS = 24 * 3600
MAX_BYTES = 50 * 1024 * 1024  # the real catalogue is a few MB


def _cache_path() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(
        os.path.expanduser("~"), ".cache"
    )
    return Path(base) / "kit-seguro" / "kev.json"


def parse_kev(data: dict) -> Set[str]:
    ids = set()
    for item in data.get("vulnerabilities", []):
        cve = str(item.get("cveID", "")).strip().upper()
        if cve.startswith("CVE-"):
            ids.add(cve)
    return ids


def load_kev_file(path: str) -> Set[str]:
    with open(path, "r", encoding="utf-8") as fh:
        return parse_kev(json.load(fh))


def _download(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "kit-seguro"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("KEV catalogue larger than expected")
    return body


def load_kev(kev_file: Optional[str] = None) -> Optional[Set[str]]:
    """Return the set of exploited CVE IDs, or None if unavailable."""
    if kev_file:
        return load_kev_file(kev_file)

    cache = _cache_path()
    try:
        if cache.exists() and time.time() - cache.stat().st_mtime < CACHE_MAX_AGE_SECONDS:
            return load_kev_file(str(cache))
    except (OSError, ValueError):
        pass

    try:
        body = _download(KEV_URL)
        data = json.loads(body.decode("utf-8"))
        ids = parse_kev(data)
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(body)
        return ids
    except Exception as exc:  # network errors, bad JSON, etc.
        print(
            f"[kit-seguro] Aviso: não foi possível obter o catálogo KEV ({exc}).",
            file=sys.stderr,
        )
        if cache.exists():
            try:
                return load_kev_file(str(cache))
            except (OSError, ValueError):
                pass
        return None
