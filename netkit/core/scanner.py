"""Concurrent Network Scanners, Game Server Ping, Traceroute & Live Monitor."""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Iterator

from . import mac_wol, win_net


def _servers_data_path() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "netkit" / "core" / "data" / "game_servers.json"  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent / "data" / "game_servers.json"


_SERVERS_PATH = _servers_data_path()

with _SERVERS_PATH.open("r", encoding="utf-8") as _fh:
    DEFAULT_GAME_SERVERS: list[dict[str, Any]] = json.load(_fh)

COMMON_PORTS: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    123: "NTP",
    135: "MSRPC",
    137: "NetBIOS-NS",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    179: "BGP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    500: "IKE/VPN",
    514: "Syslog",
    554: "RTSP",
    587: "SMTP-Sub",
    631: "IPP/CUPS",
    636: "LDAPS",
    873: "rsync",
    990: "FTPS",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1194: "OpenVPN",
    1433: "MSSQL",
    1521: "OracleDB",
    1723: "PPTP",
    1883: "MQTT",
    2049: "NFS",
    2181: "ZooKeeper",
    2375: "Docker",
    2376: "Docker-TLS",
    3000: "Dev-HTTP",
    3306: "MySQL",
    3389: "RDP",
    4000: "HTTP-Alt",
    4443: "HTTPS-Alt",
    5000: "Flask/UPnP",
    5060: "SIP",
    5432: "PostgreSQL",
    5672: "RabbitMQ",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM-S",
    6379: "Redis",
    6443: "Kubernetes",
    7001: "WebLogic",
    8000: "HTTP-8000",
    8008: "HTTP-8008",
    8080: "HTTP-Proxy",
    8081: "HTTP-8081",
    8443: "HTTPS-Alt",
    8888: "Jupyter/Alt",
    9000: "Sonar/PHP",
    9090: "Prometheus",
    9092: "Kafka",
    9200: "Elasticsearch",
    9443: "HTTPS-9443",
    11211: "Memcached",
    25565: "Minecraft",
    27017: "MongoDB",
}

PORT_PRESETS: dict[str, list[int]] = {
    "common": [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587,
        993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
        8443, 8888, 9090, 25565, 27017,
    ],
    "web": [80, 443, 3000, 4000, 5000, 8000, 8080, 8081, 8443, 8888, 9000, 9443],
    "database": [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017],
    "top100": sorted(COMMON_PORTS.keys()),
}


def parse_ports(preset: str, custom_ports: str = "") -> list[int]:
    if preset and preset != "custom" and preset in PORT_PRESETS:
        return list(PORT_PRESETS[preset])

    raw = (custom_ports or "").strip()
    if not raw:
        return list(PORT_PRESETS["common"])

    ports: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            a_s, _, b_s = token.partition("-")
            if not (a_s.isdigit() and b_s.isdigit()):
                raise ValueError(f"Invalid port range: {token}")
            a, b = int(a_s), int(b_s)
            if a > b:
                a, b = b, a
            if a < 1 or b > 65535:
                raise ValueError("Ports must be between 1 and 65535.")
            if b - a > 4096:
                raise ValueError("Port range is too large (max 4096 ports at once).")
            ports.update(range(a, b + 1))
        else:
            if not token.isdigit():
                raise ValueError(f"Invalid port: {token}")
            p = int(token)
            if not (1 <= p <= 65535):
                raise ValueError("Ports must be between 1 and 65535.")
            ports.add(p)

    if not ports:
        raise ValueError("No valid ports specified.")
    if len(ports) > 4096:
        raise ValueError("Maximum 4096 ports per scan.")
    return sorted(ports)


def expand_target_ips(target: str, max_hosts: int = 1024) -> list[str]:
    raw = (target or "").strip()
    if not raw:
        raise ValueError("Target IP, CIDR, or range is required.")

    # Range: e.g., 192.168.1.1-192.168.1.50 or 192.168.1.1-50
    if "-" in raw and "/" not in raw:
        left, _, right = raw.partition("-")
        left, right = left.strip(), right.strip()
        try:
            start_ip = ipaddress.IPv4Address(left)
            if "." not in right and right.isdigit():
                prefix = ".".join(left.split(".")[:3])
                end_ip = ipaddress.IPv4Address(f"{prefix}.{right}")
            else:
                end_ip = ipaddress.IPv4Address(right)
        except Exception as exc:
            raise ValueError(f"Invalid IP range: {raw}") from exc
        if int(start_ip) > int(end_ip):
            start_ip, end_ip = end_ip, start_ip
        count = int(end_ip) - int(start_ip) + 1
        if count > max_hosts:
            raise ValueError(f"Range has {count} hosts; maximum allowed is {max_hosts}.")
        return [str(ipaddress.IPv4Address(i)) for i in range(int(start_ip), int(end_ip) + 1)]

    # CIDR
    if "/" in raw:
        try:
            net = ipaddress.IPv4Network(raw, strict=False)
        except Exception as exc:
            raise ValueError(f"Invalid CIDR: {raw}") from exc
        hosts = list(net.hosts()) if net.prefixlen < 31 else [ipaddress.IPv4Address(ip) for ip in net]
        if len(hosts) > max_hosts:
            raise ValueError(f"Network {net} has {len(hosts)} hosts; maximum allowed is {max_hosts}.")
        return [str(h) for h in hosts]

    # Single IP or hostname
    ip = win_net.resolve_ipv4(raw)
    return [ip]


def _fast_rdns(ip: str) -> str | None:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return None


# Fast TCP signature probes run only on alive hosts during Ping/ARP discovery.
# Tuple format: (port, label, url_scheme_or_none, is_self_hosted_signature)
DEVICE_PROBE_PORTS: tuple[tuple[int, str, str | None, bool], ...] = (
    # Dedicated self-hosted / homelab services
    (8006, "Proxmox VE", "https", True),
    (8123, "Home Assistant", "http", True),
    (32400, "Plex", "http", True),
    (8096, "Jellyfin", "http", True),
    (9000, "Portainer/Web", "http", True),
    (9443, "Portainer", "https", True),
    (3000, "Grafana/Web", "http", True),
    (5000, "Synology/App", "http", True),
    (5001, "Synology DSM", "https", True),
    (2375, "Docker API", None, True),
    (1883, "MQTT", None, True),
    # General / OS / Network services
    (80, "HTTP", "http", False),
    (443, "HTTPS", "https", False),
    (8080, "Web UI", "http", False),
    (8443, "Web UI", "https", False),
    (22, "SSH", None, False),
    (53, "DNS", None, False),
    (445, "SMB", None, False),
    (3389, "RDP", None, False),
    (8291, "MikroTik", None, False),
    (9100, "Printer", None, False),
    (631, "IPP Printer", "http", False),
)

_SELF_HOSTED_VENDORS = (
    "raspberry pi",
    "synology",
    "qnap",
    "asustor",
    "vmware",
    "virtualbox",
    "oracle",
    "proxmox",
    "xensource",
    "hyper-v",
    "qemu",
)


def _build_local_network_context() -> dict[str, Any]:
    self_ips: dict[str, str] = {}
    gateways: set[str] = set()
    try:
        data = win_net.get_local_interfaces_and_routes()
        for iface in data.get("interfaces", []):
            mac = iface.get("mac") or ""
            for v4 in iface.get("ipv4", []):
                ip = v4.get("ip")
                if ip:
                    self_ips[ip] = mac
            for gw in iface.get("gateways", []):
                if gw:
                    gateways.add(gw)
    except Exception:
        pass
    return {"self_ips": self_ips, "gateways": gateways}


def _check_tcp_port(ip: str, port: int, timeout: float = 0.18) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        sock.close()


def _probe_device_services(ip: str, timeout: float = 0.18) -> list[dict[str, Any]]:
    open_services: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=len(DEVICE_PROBE_PORTS)) as pool:
        futs = {
            pool.submit(_check_tcp_port, ip, port, timeout): (port, label, scheme, is_sh)
            for port, label, scheme, is_sh in DEVICE_PROBE_PORTS
        }
        for fut in as_completed(futs):
            port, label, scheme, is_sh = futs[fut]
            try:
                if fut.result():
                    url = f"{scheme}://{ip}:{port}" if scheme else None
                    if scheme == "http" and port == 80:
                        url = f"http://{ip}"
                    elif scheme == "https" and port == 443:
                        url = f"https://{ip}"
                    open_services.append({
                        "port": port,
                        "name": label,
                        "scheme": scheme,
                        "url": url,
                        "self_hosted": is_sh,
                    })
            except Exception:
                pass
    open_services.sort(key=lambda s: (0 if s["self_hosted"] else 1, s["port"]))
    return open_services


def _ttl_to_os_hint(ttl: int | None) -> str | None:
    if ttl is None or ttl <= 0:
        return None
    if ttl <= 64:
        return "Linux / macOS / IoT"
    if ttl <= 128:
        return "Windows"
    return "Network OS"


def classify_device(
    ip: str,
    mac: str | None,
    vendor: str | None,
    hostname: str | None,
    ttl: int | None,
    open_services: list[dict[str, Any]] | None,
    local_ctx: dict[str, Any] | None = None,
) -> dict[str, Any]:
    services = open_services or []
    ports = {int(s["port"]) for s in services}
    ctx = local_ctx or {}
    self_ips = ctx.get("self_ips") or {}
    gateways = ctx.get("gateways") or set()

    vendor_low = (vendor or "").lower()
    randomized = bool(mac and mac_wol.is_randomized_mac(mac))
    os_hint = _ttl_to_os_hint(ttl)

    is_gateway = ip in gateways
    is_self_pc = ip in self_ips or ip == "127.0.0.1"
    is_nas_vendor = any(k in vendor_low for k in ("synology", "qnap", "asustor"))
    is_sh_vendor = any(k in vendor_low for k in _SELF_HOSTED_VENDORS)
    has_dedicated_sh = any(s.get("self_hosted") for s in services)
    has_web = bool(ports & {80, 443, 8080, 8443})

    is_self_hosted = False
    if not is_gateway:
        if has_dedicated_sh:
            is_self_hosted = True
        elif 53 in ports and has_web:
            # Typical Pi-hole / AdGuard Home DNS box
            is_self_hosted = True
        elif 22 in ports and has_web:
            is_self_hosted = True
        elif is_sh_vendor and len(ports) > 0:
            is_self_hosted = True

    if is_self_pc:
        device_type = "This PC"
    elif is_gateway or 8291 in ports:
        device_type = "Router / Gateway"
    elif is_nas_vendor or bool(ports & {5000, 5001}):
        device_type = "NAS / Storage"
    elif bool(ports & {9100, 631}):
        device_type = "Printer"
    elif is_self_hosted:
        device_type = "Self-Hosted"
    elif 3389 in ports or 445 in ports or (ttl is not None and 65 <= ttl <= 128):
        device_type = "Windows PC"
    elif 22 in ports:
        device_type = "Linux / Server"
    elif 1883 in ports or any(k in vendor_low for k in ("espressif", "tuya", "sonos", "signify", "philips")):
        device_type = "IoT / Smart Home"
    elif randomized:
        device_type = "Private / Mobile"
    else:
        device_type = "Host"

    if vendor:
        vendor_display = vendor
    elif randomized:
        vendor_display = "Private / Randomized MAC"
    else:
        vendor_display = None

    return {
        "device_type": device_type,
        "is_self_hosted": is_self_hosted,
        "os_hint": os_hint,
        "vendor_display": vendor_display,
        "is_randomized_mac": randomized,
    }


def _enrich_alive_host(
    ip: str,
    ttl: int | None,
    known_mac: str | None,
    local_ctx: dict[str, Any],
    probe_services: bool = True,
) -> dict[str, Any]:
    mac = known_mac
    if not mac:
        local_mac = local_ctx.get("self_ips", {}).get(ip)
        if local_mac:
            mac = local_mac
        elif ip != "127.0.0.1":
            try:
                arp_res = win_net.send_arp(ip)
                if arp_res.get("alive") and arp_res.get("mac"):
                    mac = arp_res["mac"]
            except Exception:
                pass

    vendor_raw = mac_wol.lookup_oui_local(mac) if mac else None
    hostname = _fast_rdns(ip)
    services = _probe_device_services(ip, timeout=0.18) if probe_services else []
    info = classify_device(ip, mac, vendor_raw, hostname, ttl, services, local_ctx)

    return {
        "mac": mac,
        "vendor": info["vendor_display"],
        "is_randomized_mac": info["is_randomized_mac"],
        "hostname": hostname,
        "device_type": info["device_type"],
        "is_self_hosted": info["is_self_hosted"],
        "os_hint": info["os_hint"],
        "services": services,
    }


def stream_ping_scan(
    target: str,
    threads: int = 50,
    timeout: float = 0.5,
    enrich: bool = True,
    cancel_event: threading.Event | None = None,
) -> Iterator[dict[str, Any]]:
    ips = expand_target_ips(target, max_hosts=1024)
    total = len(ips)
    workers = max(1, min(int(threads), 128, total))
    t_out = max(0.1, min(float(timeout), 5.0))
    local_ctx = _build_local_network_context() if enrich else {"self_ips": {}, "gateways": set()}

    yield {"event": "start", "total": total, "meta": {"target": target, "enrich": enrich}}

    def _probe(ip: str) -> dict[str, Any]:
        res = win_net.icmp_ping(ip, t_out)
        host_ip = res["ip"] or ip
        if res["alive"] and enrich:
            extra = _enrich_alive_host(host_ip, res["ttl"], None, local_ctx, probe_services=True)
            return {**res, **extra, "ip": host_ip}
        return {
            **res,
            "ip": host_ip,
            "mac": None,
            "vendor": None,
            "is_randomized_mac": False,
            "hostname": None,
            "device_type": None,
            "is_self_hosted": False,
            "os_hint": _ttl_to_os_hint(res["ttl"]) if res["alive"] else None,
            "services": [],
        }

    active_count = 0
    self_hosted_count = 0
    done_count = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_probe, ip): ip for ip in ips}
        for fut in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                for f in futures:
                    f.cancel()
                break
            res = fut.result()
            done_count += 1
            if res["alive"]:
                active_count += 1
                if res.get("is_self_hosted"):
                    self_hosted_count += 1
            yield {
                "event": "item",
                "data": {
                    "index": done_count,
                    "total": total,
                    "ip": res["ip"],
                    "alive": res["alive"],
                    "rtt_ms": res["rtt_ms"],
                    "ttl": res["ttl"],
                    "mac": res.get("mac"),
                    "vendor": res.get("vendor"),
                    "is_randomized_mac": res.get("is_randomized_mac", False),
                    "hostname": res.get("hostname"),
                    "device_type": res.get("device_type"),
                    "is_self_hosted": res.get("is_self_hosted", False),
                    "os_hint": res.get("os_hint"),
                    "services": res.get("services") or [],
                },
            }

    yield {
        "event": "done",
        "cancelled": bool(cancel_event and cancel_event.is_set()),
        "summary": {
            "total": total,
            "scanned": done_count,
            "active": active_count,
            "offline": done_count - active_count,
            "self_hosted": self_hosted_count,
        },
    }


def _scan_one_port(ip: str, port: int, timeout: float, banner: bool) -> dict[str, Any]:
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((ip, port))
        rtt = round((time.perf_counter() - t0) * 1000.0, 2)
        if err != 0:
            return {"port": port, "state": "closed", "service": COMMON_PORTS.get(port, ""), "banner": None, "rtt_ms": None}
        banner_txt = None
        if banner:
            try:
                sock.settimeout(min(timeout, 0.8))
                if port in (80, 8000, 8080, 8081, 8888, 3000, 5000):
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                raw = sock.recv(160)
                if raw:
                    banner_txt = raw.decode("utf-8", errors="replace").splitlines()[0][:100].strip()
            except Exception:
                pass
        return {
            "port": port,
            "state": "open",
            "service": COMMON_PORTS.get(port, "unknown"),
            "banner": banner_txt,
            "rtt_ms": rtt,
        }
    except Exception:
        return {"port": port, "state": "closed", "service": COMMON_PORTS.get(port, ""), "banner": None, "rtt_ms": None}
    finally:
        sock.close()


def stream_port_scan(
    target: str,
    preset: str = "common",
    custom_ports: str = "",
    threads: int = 100,
    timeout: float = 0.6,
    banner: bool = False,
    cancel_event: threading.Event | None = None,
) -> Iterator[dict[str, Any]]:
    ip = win_net.resolve_ipv4(target)
    ports = parse_ports(preset, custom_ports)
    total = len(ports)
    workers = max(1, min(int(threads), 200, total))
    t_out = max(0.1, min(float(timeout), 5.0))

    yield {"event": "start", "total": total, "meta": {"target": target, "ip": ip, "ports": total}}

    done_count = 0
    open_count = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_scan_one_port, ip, p, t_out, banner): p for p in ports}
        for fut in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                for f in futures:
                    f.cancel()
                break
            res = fut.result()
            done_count += 1
            if res["state"] == "open":
                open_count += 1
            yield {
                "event": "item",
                "data": {
                    "index": done_count,
                    "total": total,
                    **res,
                },
            }

    yield {
        "event": "done",
        "cancelled": bool(cancel_event and cancel_event.is_set()),
        "summary": {"total": total, "scanned": done_count, "open": open_count, "ip": ip},
    }


def detect_default_lan_cidr() -> str:
    data = win_net.get_local_interfaces_and_routes()
    for iface in data.get("interfaces", []):
        if iface.get("status") != "Up":
            continue
        for v4 in iface.get("ipv4", []):
            ip = v4["ip"]
            if ip.startswith("127.") or ip.startswith("169.254."):
                continue
            prefix = max(22, min(int(v4.get("prefix") or 24), 30))
            net = ipaddress.IPv4Interface(f"{ip}/{prefix}").network
            return str(net)
    return "192.168.1.0/24"


def _arp_probe_host(ip: str, local_ctx: dict[str, Any], enrich: bool = True) -> dict[str, Any]:
    res = win_net.send_arp(ip)
    if res["alive"] and res["mac"]:
        if enrich:
            extra = _enrich_alive_host(ip, None, res["mac"], local_ctx, probe_services=True)
            return {"ip": ip, "alive": True, **extra}
        vendor, randomized = mac_wol.lookup_vendor_display(res["mac"])
        hostname = _fast_rdns(ip)
        return {
            "ip": ip,
            "alive": True,
            "mac": res["mac"],
            "vendor": vendor,
            "is_randomized_mac": randomized,
            "hostname": hostname,
            "device_type": "Private / Mobile" if randomized else "Host",
            "is_self_hosted": False,
            "os_hint": None,
            "services": [],
        }
    return {
        "ip": ip,
        "alive": False,
        "mac": None,
        "vendor": None,
        "is_randomized_mac": False,
        "hostname": None,
        "device_type": None,
        "is_self_hosted": False,
        "os_hint": None,
        "services": [],
    }


def stream_arp_scan(
    target: str = "",
    threads: int = 50,
    enrich: bool = True,
    cancel_event: threading.Event | None = None,
) -> Iterator[dict[str, Any]]:
    cidr = (target or "").strip() or detect_default_lan_cidr()
    ips = expand_target_ips(cidr, max_hosts=1024)
    total = len(ips)
    workers = max(1, min(int(threads), 100, total))
    local_ctx = _build_local_network_context()

    yield {"event": "start", "total": total, "meta": {"cidr": cidr, "enrich": enrich}}

    done_count = 0
    found_count = 0
    self_hosted_count = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_arp_probe_host, ip, local_ctx, enrich): ip for ip in ips}
        for fut in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                for f in futures:
                    f.cancel()
                break
            res = fut.result()
            done_count += 1
            if res["alive"]:
                found_count += 1
                if res.get("is_self_hosted"):
                    self_hosted_count += 1
            yield {
                "event": "item",
                "data": {"index": done_count, "total": total, **res},
            }

    yield {
        "event": "done",
        "cancelled": bool(cancel_event and cancel_event.is_set()),
        "summary": {
            "total": total,
            "scanned": done_count,
            "found": found_count,
            "self_hosted": self_hosted_count,
            "cidr": cidr,
        },
    }


def _tcp_ping_server(server: dict[str, Any], count: int, timeout: float) -> dict[str, Any]:
    host = str(server["host"]).strip()
    port = int(server["port"])
    rtts: list[float] = []
    for _ in range(count):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                rtts.append(round((time.perf_counter() - t0) * 1000.0, 2))
        except Exception:
            pass
    if rtts:
        return {
            "category": server.get("category", "Custom"),
            "name": server.get("name", host),
            "host": host,
            "port": port,
            "min_ms": round(min(rtts), 2),
            "avg_ms": round(sum(rtts) / len(rtts), 2),
            "max_ms": round(max(rtts), 2),
            "loss_pct": round(((count - len(rtts)) / count) * 100.0, 1),
            "status": "online",
        }
    return {
        "category": server.get("category", "Custom"),
        "name": server.get("name", host),
        "host": host,
        "port": port,
        "min_ms": None,
        "avg_ms": None,
        "max_ms": None,
        "loss_pct": 100.0,
        "status": "offline",
    }


def stream_game_ping(
    category: str = "all",
    count: int = 4,
    timeout: float = 2.0,
    custom_servers: list[dict[str, Any]] | None = None,
    cancel_event: threading.Event | None = None,
) -> Iterator[dict[str, Any]]:
    servers = list(DEFAULT_GAME_SERVERS)
    if custom_servers:
        for cs in custom_servers:
            if cs.get("host") and cs.get("port"):
                servers.append({
                    "category": cs.get("category") or "Custom",
                    "name": cs.get("name") or cs["host"],
                    "host": str(cs["host"]).strip(),
                    "port": int(cs["port"]),
                })

    if category and category.lower() != "all":
        servers = [s for s in servers if s["category"].lower() == category.lower()]

    total = len(servers)
    pings = max(1, min(int(count), 10))
    t_out = max(0.3, min(float(timeout), 5.0))

    yield {"event": "start", "total": total, "meta": {"category": category, "count": pings}}

    done_count = 0
    online_count = 0
    with ThreadPoolExecutor(max_workers=min(12, max(1, total))) as pool:
        futures = {pool.submit(_tcp_ping_server, srv, pings, t_out): srv for srv in servers}
        for fut in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                for f in futures:
                    f.cancel()
                break
            res = fut.result()
            done_count += 1
            if res["status"] == "online":
                online_count += 1
            yield {"event": "item", "data": {"index": done_count, "total": total, **res}}

    yield {
        "event": "done",
        "cancelled": bool(cancel_event and cancel_event.is_set()),
        "summary": {"total": total, "scanned": done_count, "online": online_count},
    }


def _parse_traceroute_line(line: str) -> dict[str, Any] | None:
    # Matches both Windows `tracert -d` and Unix `traceroute -n` hop lines
    m = re.match(r"^\s*(\d+)\s+(.*)$", line)
    if not m:
        return None
    hop_num = int(m.group(1))
    rest = m.group(2).strip()
    if not rest:
        return None

    # Find IPv4 or IPv6 in remainder
    ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)", rest)
    ip = ip_match.group(1) if ip_match else None

    # Find RTT tokens: `<1 ms` or `12 ms` or `12.3 ms` or `*`
    rtts: list[float | None] = []
    for tok in re.finditer(r"(<1|\d+(?:\.\d+)?)\s*ms|(\*)", rest, re.I):
        if tok.group(2):
            rtts.append(None)
        else:
            val = tok.group(1)
            rtts.append(0.5 if val == "<1" else float(val))

    if not ip and not rtts:
        return None

    valid_rtts = [r for r in rtts if r is not None]
    avg_ms = round(sum(valid_rtts) / len(valid_rtts), 2) if valid_rtts else None
    hostname = _fast_rdns(ip) if ip else None
    return {
        "hop": hop_num,
        "ip": ip,
        "hostname": hostname,
        "rtts": rtts[:3],
        "avg_ms": avg_ms,
        "timeout": ip is None,
    }


def stream_traceroute(
    target: str,
    max_hops: int = 30,
    timeout: float = 1.0,
    cancel_event: threading.Event | None = None,
) -> Iterator[dict[str, Any]]:
    raw_target = (target or "").strip()
    if not raw_target:
        raise ValueError("Target hostname or IP is required.")
    # Basic sanitization before passing to OS traceroute
    if not re.fullmatch(r"[A-Za-z0-9.\-:]+", raw_target):
        raise ValueError("Invalid target hostname or IP.")

    hops_limit = max(1, min(int(max_hops), 64))
    t_ms = max(200, min(int(float(timeout) * 1000), 5000))

    if platform.system() == "Windows":
        cmd = ["tracert", "-d", "-h", str(hops_limit), "-w", str(t_ms), raw_target]
    else:
        cmd = ["traceroute", "-n", "-m", str(hops_limit), "-w", str(max(1, int(round(timeout)))), raw_target]

    yield {"event": "start", "total": hops_limit, "meta": {"target": raw_target}}

    env = dict(os.environ, LC_ALL="C")
    cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        env=env,
        bufsize=1,
        creationflags=cflags,
    )
    hops_seen = 0
    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if cancel_event and cancel_event.is_set():
                proc.terminate()
                break
            parsed = _parse_traceroute_line(raw_line)
            if parsed:
                hops_seen += 1
                yield {"event": "item", "data": parsed}
        proc.wait(timeout=2)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    finally:
        if proc.poll() is None:
            proc.kill()

    yield {
        "event": "done",
        "cancelled": bool(cancel_event and cancel_event.is_set()),
        "summary": {"target": raw_target, "hops": hops_seen},
    }


def ping_once_batch(hosts: list[str], timeout: float = 1.0) -> list[dict[str, Any]]:
    clean = [h.strip() for h in (hosts or []) if h and h.strip()][:8]
    if not clean:
        raise ValueError("Provide at least one host.")
    t_out = max(0.2, min(float(timeout), 5.0))
    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=len(clean)) as pool:
        futs = {pool.submit(win_net.icmp_ping, h, t_out): h for h in clean}
        for fut in as_completed(futs):
            h = futs[fut]
            results[h] = fut.result()
    return [results[h] for h in clean]
