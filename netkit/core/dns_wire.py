"""Pure-Python RFC 1035 DNS Wire Client (UDP + DoH fallback), Propagation & Email Security Audit."""

from __future__ import annotations

import ipaddress
import random
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import requests

RECORD_TYPES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "CAA": 257,
}
TYPE_NAMES: dict[int, str] = {v: k for k, v in RECORD_TYPES.items()}

PUBLIC_RESOLVERS: list[dict[str, str]] = [
    {"name": "Cloudflare", "ip": "1.1.1.1", "location": "Global Anycast"},
    {"name": "Google", "ip": "8.8.8.8", "location": "Global Anycast"},
    {"name": "Quad9", "ip": "9.9.9.9", "location": "Switzerland / Global"},
    {"name": "OpenDNS", "ip": "208.67.222.222", "location": "USA / Global"},
    {"name": "AdGuard", "ip": "94.140.14.14", "location": "Cyprus / Global"},
    {"name": "Level3", "ip": "4.2.2.1", "location": "North America"},
    {"name": "CleanBrowsing", "ip": "185.228.168.9", "location": "Global Anycast"},
    {"name": "Comodo", "ip": "8.26.56.26", "location": "USA"},
]


def _encode_qname(name: str) -> bytes:
    clean = name.strip().rstrip(".")
    if not clean:
        return b"\x00"
    out = bytearray()
    for label in clean.split("."):
        enc = label.encode("idna")
        if len(enc) > 63:
            raise ValueError(f"DNS label too long: {label}")
        out.append(len(enc))
        out.extend(enc)
    out.append(0)
    return bytes(out)


def build_dns_query(name: str, qtype: int, tx_id: int | None = None) -> tuple[int, bytes]:
    tid = tx_id if tx_id is not None else random.randint(1, 65535)
    # Standard recursive query (RD = 1 -> 0x0100), QDCOUNT = 1
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _encode_qname(name) + struct.pack("!HH", qtype, 1)  # QCLASS IN = 1
    return tid, header + question


def _read_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    orig_end = offset
    jumped = False
    seen_offsets: set[int] = set()

    while offset < len(packet):
        if offset in seen_offsets:
            raise ValueError("DNS name compression pointer loop.")
        seen_offsets.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                orig_end = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS pointer.")
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_end = offset + 2
            jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(packet[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length

    return ".".join(labels) or ".", orig_end


def parse_dns_response(packet: bytes) -> list[dict[str, Any]]:
    if len(packet) < 12:
        raise ValueError("Truncated DNS response header.")
    _tid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    rcode = flags & 0x0F
    if rcode == 3:
        return []  # NXDOMAIN
    if rcode != 0 and ancount == 0:
        raise ValueError(f"DNS server returned RCODE {rcode}.")

    off = 12
    for _ in range(qdcount):
        _, off = _read_name(packet, off)
        off += 4  # QTYPE + QCLASS

    records: list[dict[str, Any]] = []
    for _ in range(ancount):
        if off >= len(packet):
            break
        rname, off = _read_name(packet, off)
        if off + 10 > len(packet):
            break
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", packet[off : off + 10])
        off += 10
        rdata_start = off
        rdata_end = off + rdlength
        if rdata_end > len(packet):
            break
        rdata = packet[rdata_start:rdata_end]
        tname = TYPE_NAMES.get(rtype, f"TYPE{rtype}")

        if rtype == 1 and rdlength == 4:
            val = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == 28 and rdlength == 16:
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (2, 5, 12):  # NS, CNAME, PTR
            val, _ = _read_name(packet, rdata_start)
        elif rtype == 15 and rdlength >= 3:  # MX
            pref = struct.unpack("!H", rdata[:2])[0]
            exch, _ = _read_name(packet, rdata_start + 2)
            val = f"{pref} {exch}"
        elif rtype == 16:  # TXT
            parts: list[str] = []
            idx = 0
            while idx < len(rdata):
                slen = rdata[idx]
                idx += 1
                parts.append(rdata[idx : idx + slen].decode("utf-8", errors="replace"))
                idx += slen
            val = "".join(parts)
        elif rtype == 6:  # SOA
            mname, p2 = _read_name(packet, rdata_start)
            rname_soa, p3 = _read_name(packet, p2)
            if p3 + 20 <= rdata_end:
                serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", packet[p3 : p3 + 20])
                val = f"{mname} {rname_soa} (serial={serial}, refresh={refresh}, retry={retry}, expire={expire}, min={minimum})"
            else:
                val = f"{mname} {rname_soa}"
        elif rtype == 33 and rdlength >= 7:  # SRV
            prio, weight, port = struct.unpack("!HHH", rdata[:6])
            target, _ = _read_name(packet, rdata_start + 6)
            val = f"{prio} {weight} {port} {target}"
        elif rtype == 257 and rdlength >= 2:  # CAA
            c_flags = rdata[0]
            tag_len = rdata[1]
            tag = rdata[2 : 2 + tag_len].decode("ascii", errors="replace")
            c_val = rdata[2 + tag_len :].decode("utf-8", errors="replace")
            val = f'{c_flags} {tag} "{c_val}"'
        else:
            val = rdata.hex()

        records.append({
            "type": tname,
            "name": rname,
            "ttl": ttl,
            "value": val,
        })
        off = rdata_end

    return records


def _query_udp(name: str, rtype: str, server: str, timeout: float) -> list[dict[str, Any]]:
    qtype = RECORD_TYPES.get(rtype.upper())
    if not qtype:
        raise ValueError(f"Unsupported DNS record type: {rtype}")
    tid, payload = build_dns_query(name, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(payload, (server, 53))
        resp, _ = sock.recvfrom(4096)
    if len(resp) >= 2 and struct.unpack("!H", resp[:2])[0] != tid:
        raise ValueError("Mismatched DNS transaction ID.")
    return parse_dns_response(resp)


def _query_doh(name: str, rtype: str, timeout: float) -> list[dict[str, Any]]:
    resp = requests.get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": name, "type": rtype},
        headers={"Accept": "application/dns-json", "User-Agent": "NetKit/1.0"},
        timeout=timeout,
    )
    resp.raise_for_status()
    data = resp.json()
    records: list[dict[str, Any]] = []
    for ans in data.get("Answer") or []:
        tcode = ans.get("type")
        val = str(ans.get("data", ""))
        if TYPE_NAMES.get(tcode) == "TXT" and val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        records.append({
            "type": TYPE_NAMES.get(tcode, rtype),
            "name": str(ans.get("name", name)).rstrip("."),
            "ttl": int(ans.get("TTL", 0)),
            "value": val,
        })
    return records


def _normalize_query_target(domain: str, rtype: str) -> str:
    target = (domain or "").strip()
    if not target:
        raise ValueError("Domain or IP address is required.")
    # Strip URL scheme/path if pasted
    target = re.sub(r"^https?://", "", target, flags=re.I).split("/")[0].split(":")[0]
    if rtype.upper() == "PTR":
        try:
            ip = ipaddress.ip_address(target)
            return ip.reverse_pointer
        except ValueError:
            pass
    return target


def dns_lookup(
    domain: str,
    record_type: str = "A",
    server: str = "1.1.1.1",
    timeout: float = 3.0,
) -> dict[str, Any]:
    rtype = (record_type or "A").strip().upper()
    srv = (server or "1.1.1.1").strip()
    target = _normalize_query_target(domain, rtype)

    t0 = time.perf_counter()
    transport = "UDP"
    all_records: list[dict[str, Any]] = []

    if rtype == "ALL":
        types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
        with ThreadPoolExecutor(max_workers=len(types)) as pool:
            futs = {pool.submit(dns_lookup, target, t, srv, timeout): t for t in types}
            for fut in as_completed(futs):
                try:
                    res = fut.result()
                    all_records.extend(res["records"])
                    if res["transport"] == "DoH":
                        transport = "DoH"
                except Exception:
                    pass
        order = {k: i for i, k in enumerate(types)}
        all_records.sort(key=lambda r: (order.get(r["type"], 99), r["value"]))
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "domain": target,
            "record_type": "ALL",
            "server": srv,
            "transport": transport,
            "rtt_ms": rtt_ms,
            "records": all_records,
        }

    if rtype not in RECORD_TYPES:
        raise ValueError(f"Unsupported record type: {rtype}")

    try:
        all_records = _query_udp(target, rtype, srv, timeout)
    except Exception:
        all_records = _query_doh(target, rtype, timeout)
        transport = "DoH"

    rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "domain": target,
        "record_type": rtype,
        "server": srv,
        "transport": transport,
        "rtt_ms": rtt_ms,
        "records": all_records,
    }


def dns_propagation(domain: str, record_type: str = "A") -> dict[str, Any]:
    rtype = (record_type or "A").strip().upper()
    if rtype == "ALL":
        rtype = "A"
    target = _normalize_query_target(domain, rtype)

    def _check_one(res_info: dict[str, str]) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            recs = _query_udp(target, rtype, res_info["ip"], timeout=2.5)
            answers = sorted(r["value"] for r in recs)
            return {
                "name": res_info["name"],
                "ip": res_info["ip"],
                "location": res_info["location"],
                "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "status": "ok" if answers else "empty",
                "answers": answers,
                "error": None,
            }
        except Exception as exc:
            return {
                "name": res_info["name"],
                "ip": res_info["ip"],
                "location": res_info["location"],
                "rtt_ms": None,
                "status": "error",
                "answers": [],
                "error": str(exc),
            }

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=len(PUBLIC_RESOLVERS)) as pool:
        futs = [pool.submit(_check_one, r) for r in PUBLIC_RESOLVERS]
        for fut in futs:
            results.append(fut.result())

    # Calculate consensus among successful responses
    sigs: dict[tuple[str, ...], int] = {}
    ok_count = 0
    for item in results:
        if item["status"] != "error":
            ok_count += 1
            sig = tuple(item["answers"])
            sigs[sig] = sigs.get(sig, 0) + 1

    consensus_sig = max(sigs.items(), key=lambda kv: kv[1])[0] if sigs else ()
    top_count = sigs.get(consensus_sig, 0)
    consistency = round((top_count / len(results)) * 100.0, 1) if results else 0.0

    return {
        "domain": target,
        "record_type": rtype,
        "consistency_pct": consistency,
        "consensus": list(consensus_sig),
        "resolvers": results,
    }


def parse_spf_record(record: str) -> dict[str, Any]:
    tokens = record.strip().split()
    mechanisms = [t for t in tokens[1:] if t]
    lookup_count = 0
    for tok in mechanisms:
        clean = tok.lstrip("+-~?").lower()
        if clean == "a" or clean.startswith("a:") or clean.startswith("a/") or \
           clean == "mx" or clean.startswith("mx:") or clean.startswith("mx/") or \
           clean.startswith("include:") or clean.startswith("ptr") or \
           clean.startswith("exists:") or clean.startswith("redirect="):
            lookup_count += 1

    all_policy = "none"
    for tok in mechanisms:
        if tok.lower().endswith("all") and len(tok) <= 4:
            all_policy = tok

    return {
        "found": True,
        "record": record,
        "all_policy": all_policy,
        "lookup_count": lookup_count,
        "lookup_warning": lookup_count > 10,
        "mechanisms": mechanisms,
    }


def parse_dmarc_record(record: str) -> dict[str, Any]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            tags[k.strip().lower()] = v.strip()
    return {
        "found": True,
        "record": record,
        "policy": tags.get("p", "none"),
        "subdomain_policy": tags.get("sp", tags.get("p", "none")),
        "pct": int(tags["pct"]) if tags.get("pct", "").isdigit() else 100,
        "rua": tags.get("rua", ""),
        "ruf": tags.get("ruf", ""),
    }


def audit_email_security(domain: str, dkim_selector: str = "default") -> dict[str, Any]:
    clean_dom = _normalize_query_target(domain, "TXT")
    sel = (dkim_selector or "default").strip() or "default"

    txt_res = dns_lookup(clean_dom, "TXT")
    dmarc_res = dns_lookup(f"_dmarc.{clean_dom}", "TXT")
    dkim_res = dns_lookup(f"{sel}._domainkey.{clean_dom}", "TXT")
    mx_res = dns_lookup(clean_dom, "MX")
    caa_res = dns_lookup(clean_dom, "CAA")

    spf_records = [r["value"] for r in txt_res["records"] if r["value"].lower().startswith("v=spf1")]
    dmarc_records = [r["value"] for r in dmarc_res["records"] if r["value"].lower().startswith("v=dmarc1")]
    dkim_records = [r["value"] for r in dkim_res["records"] if "v=dkim1" in r["value"].lower() or "p=" in r["value"].lower()]
    mx_list = [r["value"] for r in mx_res["records"]]
    caa_list = [r["value"] for r in caa_res["records"]]

    findings: list[dict[str, str]] = []
    score = 0

    # SPF evaluation (35 pts)
    if len(spf_records) == 1:
        spf = parse_spf_record(spf_records[0])
        score += 20
        if spf["all_policy"] in ("-all", "~all"):
            score += 15
            findings.append({"level": "pass", "title": "SPF configured", "detail": f"Valid SPF with {spf['all_policy']} enforcement."})
        else:
            score += 5
            findings.append({"level": "warn", "title": "Weak SPF policy", "detail": f"SPF uses '{spf['all_policy']}'; prefer '-all' or '~all'."})
        if spf["lookup_warning"]:
            score -= 10
            findings.append({"level": "fail", "title": "SPF >10 DNS lookups", "detail": f"Found {spf['lookup_count']} DNS lookups (RFC 7208 max is 10)."})
    elif len(spf_records) > 1:
        spf = parse_spf_record(spf_records[0])
        score += 10
        findings.append({"level": "fail", "title": "Multiple SPF records", "detail": "RFC 7208 allows only one v=spf1 TXT record per domain."})
    else:
        spf = {"found": False, "record": None, "all_policy": None, "lookup_count": 0, "lookup_warning": False, "mechanisms": []}
        findings.append({"level": "fail", "title": "Missing SPF record", "detail": "No v=spf1 TXT record found."})

    # DMARC evaluation (35 pts)
    if dmarc_records:
        dmarc = parse_dmarc_record(dmarc_records[0])
        score += 15
        if dmarc["policy"] == "reject":
            score += 20
            findings.append({"level": "pass", "title": "Strong DMARC (p=reject)", "detail": "Unauthorized spoofed emails are rejected."})
        elif dmarc["policy"] == "quarantine":
            score += 15
            findings.append({"level": "pass", "title": "DMARC (p=quarantine)", "detail": "Suspicious emails are quarantined."})
        else:
            score += 5
            findings.append({"level": "warn", "title": "DMARC in monitor mode (p=none)", "detail": "Upgrade to p=quarantine or p=reject after reviewing reports."})
    else:
        dmarc = {"found": False, "record": None, "policy": None, "subdomain_policy": None, "pct": None, "rua": None, "ruf": None}
        findings.append({"level": "fail", "title": "Missing DMARC record", "detail": f"No TXT record found at _dmarc.{clean_dom}."})

    # DKIM (15 pts)
    if dkim_records:
        dkim = {"found": True, "selector": sel, "record": dkim_records[0]}
        score += 15
        findings.append({"level": "pass", "title": f"DKIM key found ({sel})", "detail": "DKIM public key is published."})
    else:
        dkim = {"found": False, "selector": sel, "record": None}
        findings.append({"level": "warn", "title": f"DKIM not found for '{sel}'", "detail": "Try provider selector (e.g., google, selector1, k1, s1)."})

    # MX & CAA (15 pts)
    if mx_list:
        score += 10
        findings.append({"level": "pass", "title": f"{len(mx_list)} MX record(s) found", "detail": ", ".join(mx_list[:3])})
    else:
        findings.append({"level": "warn", "title": "No MX records", "detail": "Domain does not publish mail exchangers."})

    if caa_list:
        score += 5
        findings.append({"level": "pass", "title": "CAA record present", "detail": "Certificate Authority Authorization restricts TLS issuance."})

    score = max(0, min(100, score))
    return {
        "domain": clean_dom,
        "score": score,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "mx": mx_list,
        "caa": caa_list,
        "findings": findings,
    }
