"""SSL/TLS Inspector, HTTP Security Header Audit, WHOIS/RDAP & GeoIP Engine."""

from __future__ import annotations

import datetime
import hashlib
import os
import re
import socket
import ssl
import tempfile
import time
from typing import Any

import requests


def _flatten_x509_name(tuples: tuple[Any, ...]) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in tuples or ():
        for k, v in rdn:
            out[k] = v
    return out


def _decode_der_with_stdlib(der_bytes: bytes) -> dict[str, Any]:
    """Decode any X.509 DER certificate (even untrusted/expired) using CPython's built-in OpenSSL decoder."""
    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(pem)
        return ssl._ssl._test_decode_cert(tmp_path)  # type: ignore[attr-defined]
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _parse_cert_time(date_str: str | None) -> datetime.datetime | None:
    if not date_str:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            dt = datetime.datetime.strptime(date_str.strip(), fmt)
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def inspect_ssl(hostname: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    host = re.sub(r"^https?://", "", (hostname or "").strip(), flags=re.I).split("/")[0]
    if ":" in host and not host.startswith("["):
        host, _, p = host.partition(":")
        if p.isdigit():
            port = int(p)
    if not host:
        raise ValueError("Hostname is required.")

    try:
        port_num = int(port)
        if not (1 <= port_num <= 65535):
            raise ValueError
    except (TypeError, ValueError) as exc:
        raise ValueError("Port must be between 1 and 65535.") from exc

    verified = False
    verify_error: str | None = None
    tls_version: str | None = None
    cipher_info: tuple[str, str, int] | None = None
    cert_dict: dict[str, Any] = {}
    der_bytes: bytes = b""

    # 1. Verified handshake
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port_num), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                verified = True
                tls_version = ssock.version()
                cipher_info = ssock.cipher()
                cert_dict = ssock.getpeercert() or {}
                der_bytes = ssock.getpeercert(binary_form=True) or b""
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
    except Exception as exc:
        verify_error = str(exc)

    # 2. If unverified or missing DER, fetch raw cert with CERT_NONE
    if not der_bytes:
        try:
            ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx2.check_hostname = False
            ctx2.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port_num), timeout=timeout) as sock:
                with ctx2.wrap_socket(sock, server_hostname=host) as ssock:
                    tls_version = tls_version or ssock.version()
                    cipher_info = cipher_info or ssock.cipher()
                    der_bytes = ssock.getpeercert(binary_form=True) or b""
                    if not cert_dict and der_bytes:
                        cert_dict = _decode_der_with_stdlib(der_bytes)
        except Exception as exc:
            raise ValueError(f"TLS connection to {host}:{port_num} failed: {exc}") from exc

    if not cert_dict and der_bytes:
        cert_dict = _decode_der_with_stdlib(der_bytes)

    subj = _flatten_x509_name(cert_dict.get("subject", ()))
    iss = _flatten_x509_name(cert_dict.get("issuer", ()))
    sans = [val for kind, val in cert_dict.get("subjectAltName", ()) if kind in ("DNS", "IP Address")]

    nb_str = cert_dict.get("notBefore")
    na_str = cert_dict.get("notAfter")
    na_dt = _parse_cert_time(na_str)
    days_remaining = None
    if na_dt is not None:
        now = datetime.datetime.now(datetime.timezone.utc)
        days_remaining = (na_dt - now).days

    if days_remaining is not None and days_remaining < 0:
        status = "expired"
    elif not verified:
        status = "untrusted"
    elif days_remaining is not None and days_remaining <= 30:
        status = "expiring_soon"
    else:
        status = "valid"

    sha256 = hashlib.sha256(der_bytes).hexdigest().upper() if der_bytes else ""
    sha1 = hashlib.sha1(der_bytes).hexdigest().upper() if der_bytes else ""
    sha256_fmt = ":".join(sha256[i : i + 2] for i in range(0, len(sha256), 2)) if sha256 else ""
    sha1_fmt = ":".join(sha1[i : i + 2] for i in range(0, len(sha1), 2)) if sha1 else ""

    return {
        "hostname": host,
        "port": port_num,
        "verified": verified,
        "verify_error": verify_error,
        "status": status,
        "days_remaining": days_remaining,
        "tls_version": tls_version,
        "cipher": f"{cipher_info[0]} ({cipher_info[2]} bit)" if cipher_info else None,
        "subject": subj.get("commonName") or subj.get("organizationName") or host,
        "subject_org": subj.get("organizationName"),
        "issuer": iss.get("commonName") or iss.get("organizationName") or "Unknown",
        "issuer_org": iss.get("organizationName"),
        "serial_number": cert_dict.get("serialNumber"),
        "not_before": nb_str,
        "not_after": na_str,
        "sans": sans[:50],
        "sha256": sha256_fmt,
        "sha1": sha1_fmt,
    }


def evaluate_security_headers(headers: dict[str, str], is_https: bool) -> tuple[str, int, list[dict[str, Any]]]:
    lower = {k.lower(): v for k, v in headers.items()}
    audit: list[dict[str, Any]] = []
    score = 0

    checks = [
        ("Strict-Transport-Security", 25, "Enforces HTTPS connections (HSTS).", is_https),
        ("Content-Security-Policy", 25, "Mitigates XSS and data injection attacks.", True),
        ("X-Content-Type-Options", 15, "Prevents MIME-type sniffing (nosniff).", True),
        ("X-Frame-Options", 15, "Protects against clickjacking.", True),
        ("Referrer-Policy", 10, "Controls referrer header leakage.", True),
        ("Permissions-Policy", 10, "Restricts browser APIs (camera, mic, geo).", True),
    ]

    for hname, pts, desc, applicable in checks:
        val = lower.get(hname.lower())
        if not applicable:
            audit.append({"header": hname, "status": "warn", "value": val or "N/A (HTTP)", "note": desc})
        elif val:
            score += pts
            audit.append({"header": hname, "status": "pass", "value": val, "note": desc})
        else:
            audit.append({"header": hname, "status": "fail", "value": "Missing", "note": desc})

    for leak in ("Server", "X-Powered-By"):
        val = lower.get(leak.lower())
        if val:
            score = max(0, score - 5)
            audit.append({
                "header": leak,
                "status": "warn",
                "value": val,
                "note": "Reveals server/runtime version information.",
            })

    if score >= 95:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 65:
        grade = "B"
    elif score >= 45:
        grade = "C"
    elif score >= 25:
        grade = "D"
    else:
        grade = "F"
    return grade, score, audit


def inspect_http(
    url: str,
    method: str = "GET",
    follow_redirects: bool = True,
    timeout: float = 8.0,
) -> dict[str, Any]:
    raw_url = (url or "").strip()
    if not raw_url:
        raise ValueError("URL is required.")
    if not re.match(r"^https?://", raw_url, re.I):
        raw_url = f"https://{raw_url}"

    meth = (method or "GET").strip().upper()
    if meth not in ("GET", "HEAD"):
        raise ValueError("Method must be GET or HEAD.")

    t0 = time.perf_counter()
    try:
        resp = requests.request(
            meth,
            raw_url,
            allow_redirects=bool(follow_redirects),
            timeout=timeout,
            headers={"User-Agent": "NetKit/1.0"},
        )
    except Exception as exc:
        raise ValueError(f"HTTP request failed: {exc}") from exc

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    redirects = [
        {
            "url": r.url,
            "status_code": r.status_code,
            "location": r.headers.get("Location", ""),
        }
        for r in resp.history
    ]

    headers_dict = dict(resp.headers)
    is_https = resp.url.lower().startswith("https://")
    grade, score, sec_audit = evaluate_security_headers(headers_dict, is_https)

    content_len = resp.headers.get("Content-Length")
    size_bytes = int(content_len) if (content_len and content_len.isdigit()) else len(resp.content or b"")

    return {
        "url": raw_url,
        "final_url": resp.url,
        "method": meth,
        "status_code": resp.status_code,
        "status_text": resp.reason or "",
        "elapsed_ms": elapsed_ms,
        "content_length": size_bytes,
        "content_type": resp.headers.get("Content-Type", "-"),
        "redirects": redirects,
        "headers": headers_dict,
        "grade": grade,
        "score": score,
        "security_audit": sec_audit,
    }


def get_public_ip(timeout: float = 4.0) -> dict[str, Any]:
    try:
        r = requests.get("https://ipwho.is/", timeout=timeout, headers={"User-Agent": "NetKit/1.0"})
        d = r.json()
        if d.get("success", True) and d.get("ip"):
            conn = d.get("connection") or {}
            return {
                "ip": d.get("ip"),
                "country": d.get("country"),
                "city": d.get("city"),
                "region": d.get("region"),
                "isp": conn.get("isp") or d.get("isp"),
                "org": conn.get("org") or d.get("org"),
                "asn": f"AS{conn['asn']}" if conn.get("asn") else None,
                "timezone": (d.get("timezone") or {}).get("id"),
            }
    except Exception:
        pass
    try:
        r = requests.get("https://api.ipify.org?format=json", timeout=timeout)
        return {"ip": r.json().get("ip"), "country": None, "city": None, "region": None, "isp": None, "org": None, "asn": None, "timezone": None}
    except Exception as exc:
        raise ValueError(f"Could not determine public IP: {exc}") from exc


def _geoip_lookup(ip: str, timeout: float = 4.0) -> dict[str, Any] | None:
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,regionName,city,isp,org,as,timezone,lat,lon,query"},
            timeout=timeout,
        )
        d = r.json()
        if d.get("status") == "success":
            return {
                "ip": d.get("query", ip),
                "country": d.get("country"),
                "region": d.get("regionName"),
                "city": d.get("city"),
                "isp": d.get("isp"),
                "org": d.get("org"),
                "asn": d.get("as"),
                "timezone": d.get("timezone"),
                "lat": d.get("lat"),
                "lon": d.get("lon"),
            }
    except Exception:
        pass
    try:
        r = requests.get(f"https://ipwho.is/{ip}", timeout=timeout)
        d = r.json()
        if d.get("success"):
            conn = d.get("connection") or {}
            return {
                "ip": d.get("ip", ip),
                "country": d.get("country"),
                "region": d.get("region"),
                "city": d.get("city"),
                "isp": conn.get("isp"),
                "org": conn.get("org"),
                "asn": f"AS{conn['asn']}" if conn.get("asn") else None,
                "timezone": (d.get("timezone") or {}).get("id"),
                "lat": d.get("latitude"),
                "lon": d.get("longitude"),
            }
    except Exception:
        pass
    return None


def _raw_whois_query(query: str, server: str = "whois.iana.org", timeout: float = 5.0, depth: int = 0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query + "\r\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    if depth < 2:
        m = re.search(r"^(?:refer|whois|Registrar WHOIS Server):\s*(\S+)", text, re.I | re.M)
        if m:
            next_srv = m.group(1).strip()
            if next_srv and next_srv.lower() != server.lower():
                try:
                    sub = _raw_whois_query(query, next_srv, timeout, depth + 1)
                    if sub.strip():
                        return sub
                except Exception:
                    pass
    return text


def _rdap_lookup(query: str, is_ip: bool, timeout: float = 5.0) -> dict[str, Any] | None:
    kind = "ip" if is_ip else "domain"
    try:
        r = requests.get(
            f"https://rdap.org/{kind}/{query}",
            timeout=timeout,
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "NetKit/1.0"},
        )
        if r.status_code != 200:
            return None
        d = r.json()
    except Exception:
        return None

    events = {ev.get("eventAction"): ev.get("eventDate") for ev in d.get("events") or []}
    nameservers = [ns.get("ldhName") for ns in d.get("nameservers") or [] if ns.get("ldhName")]

    registrar = None
    for ent in d.get("entities") or []:
        roles = ent.get("roles") or []
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for prop in vcard[1]:
                    if isinstance(prop, list) and prop and prop[0] == "fn":
                        registrar = prop[3]
                        break
            if not registrar:
                registrar = ent.get("handle")
            break

    return {
        "name": d.get("ldhName") or d.get("name") or query,
        "handle": d.get("handle"),
        "registrar": registrar,
        "status": d.get("status") or [],
        "created": events.get("registration"),
        "updated": events.get("last changed"),
        "expires": events.get("expiration"),
        "nameservers": nameservers,
    }


def whois_and_geo(query: str, timeout: float = 6.0) -> dict[str, Any]:
    raw = re.sub(r"^https?://", "", (query or "").strip(), flags=re.I).split("/")[0].split(":")[0]
    if not raw:
        raise ValueError("Domain or IP address is required.")

    is_ip = False
    resolved_ip: str | None = None
    try:
        socket.inet_aton(raw)
        is_ip = True
        resolved_ip = raw
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, raw)
            is_ip = True
            resolved_ip = raw
        except OSError:
            pass

    if not is_ip:
        try:
            resolved_ip = socket.gethostbyname(raw)
        except Exception:
            resolved_ip = None

    rdap = _rdap_lookup(raw, is_ip, timeout=timeout)
    geo = _geoip_lookup(resolved_ip, timeout=4.0) if resolved_ip else None

    raw_whois = ""
    try:
        raw_whois = _raw_whois_query(raw, timeout=5.0)
    except Exception as exc:
        if not rdap and not geo:
            raise ValueError(f"WHOIS/RDAP lookup failed: {exc}") from exc

    return {
        "query": raw,
        "query_type": "ip" if is_ip else "domain",
        "resolved_ip": resolved_ip,
        "geo": geo,
        "rdap": rdap,
        "raw_whois": raw_whois,
    }
