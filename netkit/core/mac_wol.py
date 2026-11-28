"""MAC / OUI Vendor Lookup & Wake-on-LAN Magic Packet Engine."""

from __future__ import annotations

import json
import re
import socket
import sys
from pathlib import Path
from typing import Any

import requests


def _oui_data_path() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "netkit" / "core" / "data" / "oui_db.json"  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent / "data" / "oui_db.json"


_DATA_PATH = _oui_data_path()

try:
    with _DATA_PATH.open("r", encoding="utf-8") as fh:
        _OUI_DB: dict[str, str] = json.load(fh)
except Exception:
    _OUI_DB = {}


def normalize_mac(mac: str) -> str:
    clean = re.sub(r"[^0-9a-fA-F]", "", (mac or "").strip())
    if len(clean) != 12:
        raise ValueError("MAC address must contain exactly 12 hexadecimal digits.")
    clean = clean.upper()
    return ":".join(clean[i : i + 2] for i in range(0, 12, 2))


def lookup_oui_local(mac: str) -> str | None:
    try:
        norm = normalize_mac(mac)
    except ValueError:
        return None
    prefix = norm.replace(":", "")[:6]
    return _OUI_DB.get(prefix)


def lookup_mac(mac: str, online: bool = False) -> dict[str, Any]:
    norm = normalize_mac(mac)
    clean = norm.replace(":", "")
    oui_hex = clean[:6]
    oui_colon = f"{clean[0:2]}:{clean[2:4]}:{clean[4:6]}"

    vendor = _OUI_DB.get(oui_hex)
    source = "offline_db" if vendor else "unknown"

    if not vendor and online:
        try:
            resp = requests.get(
                f"https://api.macvendors.com/{norm}",
                timeout=3.0,
                headers={"User-Agent": "NetKit/1.0"},
            )
            if resp.status_code == 200 and resp.text.strip():
                vendor = resp.text.strip()
                source = "macvendors_api"
        except Exception:
            pass

    raw_bytes = bytearray.fromhex(clean)
    first_byte = raw_bytes[0]
    is_multicast = bool(first_byte & 0x01)
    is_local_admin = bool(first_byte & 0x02)

    # EUI-64 link-local IPv6
    eui_bytes = bytearray(raw_bytes)
    eui_bytes[0] ^= 0x02
    eui_full = bytes(eui_bytes[:3]) + b"\xff\xfe" + bytes(eui_bytes[3:])
    groups = [f"{(eui_full[i] << 8) | eui_full[i + 1]:04x}" for i in range(0, 8, 2)]
    eui64_ipv6 = f"fe80::{':'.join(groups)}"

    return {
        "mac": norm,
        "oui": oui_colon,
        "vendor": vendor or "Unknown Vendor",
        "source": source,
        "is_multicast": is_multicast,
        "is_local_admin": is_local_admin,
        "formats": {
            "colon": norm,
            "dash": norm.replace(":", "-"),
            "cisco": f"{clean[0:4].lower()}.{clean[4:8].lower()}.{clean[8:12].lower()}",
            "bare": clean,
            "binary": " ".join(f"{b:08b}" for b in raw_bytes),
        },
        "eui64_ipv6": eui64_ipv6,
    }


def build_magic_packet(mac: str) -> bytes:
    norm = normalize_mac(mac)
    clean = norm.replace(":", "")
    mac_bytes = bytes.fromhex(clean)
    return b"\xff" * 6 + mac_bytes * 16


def send_wol(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> dict[str, Any]:
    norm = normalize_mac(mac)
    bcast = (broadcast or "255.255.255.255").strip()
    try:
        port_num = int(port)
        if not (1 <= port_num <= 65535):
            raise ValueError
    except (TypeError, ValueError) as exc:
        raise ValueError("UDP port must be between 1 and 65535.") from exc

    packet = build_magic_packet(norm)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(2.0)
        sock.sendto(packet, (bcast, port_num))

    return {
        "mac": norm,
        "broadcast": bcast,
        "port": port_num,
        "packet_bytes": len(packet),
        "packet_hex": packet[:18].hex(" ").upper() + " ...",
    }
