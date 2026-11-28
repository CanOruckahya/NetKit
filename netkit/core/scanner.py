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


def stream_ping_scan(
    target: str,
    threads: int = 50,
    timeout: float = 0.5,
    cancel_event: threading.Event | None = None,
) -> Iterator[dict[str, Any]]:
    ips = expand_target_ips(target, max_hosts=1024)
    total = len(ips)
    workers = max(1, min(int(threads), 128, total))
    t_out = max(0.1, min(float(timeout), 5.0))

    yield {"event": "start", "total": total, "meta": {"target": target}}

    active_count = 0
    done_count = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(win_net.icmp_ping, ip, t_out): ip for ip in ips}
        for fut in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                for f in futures:
                    f.cancel()
                break
            res = fut.result()
            done_count += 1
            if res["alive"]:
                active_count += 1
            yield {
                "event": "item",
                "data": {
                    "index": done_count,
                    "total": total,
                    "ip": res["ip"] or futures[fut],
                    "alive": res["alive"],
                    "rtt_ms": res["rtt_ms"],
                    "ttl": res["ttl"],
                    "hostname": None,
                },
            }

    yield {
        "event": "done",
        "cancelled": bool(cancel_event and cancel_event.is_set()),
        "summary": {"total": total, "scanned": done_count, "active": active_count, "offline": done_count - active_count},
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


def _arp_probe_host(ip: str) -> dict[str, Any]:
    res = win_net.send_arp(ip)
    if res["alive"] and res["mac"]:
        vendor = mac_wol.lookup_oui_local(res["mac"]) or "Unknown"
        hostname = _fast_rdns(ip)
        return {
            "ip": ip,
            "alive": True,
            "mac": res["mac"],
            "vendor": vendor,
            "hostname": hostname,
        }
    return {"ip": ip, "alive": False, "mac": None, "vendor": None, "hostname": None}


def stream_arp_scan(
    target: str = "",
    threads: int = 50,
    cancel_event: threading.Event | None = None,
) -> Iterator[dict[str, Any]]:
    cidr = (target or "").strip() or detect_default_lan_cidr()
    ips = expand_target_ips(cidr, max_hosts=1024)
    total = len(ips)
    workers = max(1, min(int(threads), 100, total))

    yield {"event": "start", "total": total, "meta": {"cidr": cidr}}

    done_count = 0
    found_count = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_arp_probe_host, ip): ip for ip in ips}
        for fut in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                for f in futures:
                    f.cancel()
                break
            res = fut.result()
            done_count += 1
            if res["alive"]:
                found_count += 1
            yield {
                "event": "item",
                "data": {"index": done_count, "total": total, **res},
            }

    yield {
        "event": "done",
        "cancelled": bool(cancel_event and cancel_event.is_set()),
        "summary": {"total": total, "scanned": done_count, "found": found_count, "cidr": cidr},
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
