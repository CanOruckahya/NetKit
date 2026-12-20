"""Download Wireshark's automated IEEE OUI manuf file and build compact oui_db.json.gz."""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path

import requests

MANUF_URL = "https://www.wireshark.org/download/automated/data/manuf"
OUT_PATH = Path(__file__).resolve().parents[1] / "netkit" / "core" / "data" / "oui_db.json.gz"


def parse_manuf(text: str) -> dict[str, str]:
    db: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Remove inline comment after '#'
        line = line.split("#", 1)[0].strip()
        parts = re.split(r"\t+", line)
        if len(parts) < 2:
            parts = line.split(None, 2)
        if len(parts) < 2:
            continue

        prefix_raw = parts[0].strip()
        # Handle CIDR masks like 00:55:DA:B0:00:00/28 or 00:55:DA:B0:00:00/36
        if "/" in prefix_raw:
            addr_part, mask_part = prefix_raw.split("/", 1)
            hex_only = re.sub(r"[^0-9A-Fa-f]", "", addr_part).upper()
            try:
                bits = int(mask_part)
            except ValueError:
                continue
            if bits == 24:
                key = hex_only[:6]
            elif bits == 28:
                key = hex_only[:7]
            elif bits == 36:
                key = hex_only[:9]
            else:
                continue
        else:
            hex_only = re.sub(r"[^0-9A-Fa-f]", "", prefix_raw).upper()
            if len(hex_only) != 6:
                continue
            key = hex_only

        # Prefer long full vendor name (column 3) over short abbreviated name (column 2)
        vendor = (parts[2] if len(parts) >= 3 and parts[2].strip() else parts[1]).strip()
        if key and vendor:
            db[key] = vendor
    return db


def main() -> None:
    print(f"Downloading {MANUF_URL} ...")
    resp = requests.get(MANUF_URL, timeout=30, headers={"User-Agent": "NetKit-OUI-Updater/1.1"})
    resp.raise_for_status()
    db = parse_manuf(resp.text)
    if len(db) < 10000:
        raise RuntimeError(f"Unexpectedly small OUI DB parsed: {len(db)} entries")

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(db, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with gzip.open(OUT_PATH, "wb", compresslevel=9) as fh:
        fh.write(payload)

    kb = OUT_PATH.stat().st_size / 1024
    print(f"Wrote {len(db):,} OUI entries to {OUT_PATH} ({kb:.1f} KB gzipped)")


if __name__ == "__main__":
    main()
