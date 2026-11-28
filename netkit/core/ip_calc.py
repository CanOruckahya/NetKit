"""IPv4/IPv6 Subnetting, VLSM, Supernet, Splitter, Range, Converter & Bandwidth Engine."""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Any


def _dotted_bin(ip_int: int) -> str:
    b = f"{ip_int:032b}"
    return ".".join(b[i : i + 8] for i in range(0, 32, 8))


def _ip_class(first_octet: int) -> str:
    if first_octet < 128:
        return "A"
    if first_octet < 192:
        return "B"
    if first_octet < 224:
        return "C"
    if first_octet < 240:
        return "D (Multicast)"
    return "E (Experimental)"


def _ipv4_scope(net: ipaddress.IPv4Network) -> tuple[bool, str]:
    addr = net.network_address
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    if net.subnet_of(ipaddress.IPv4Network("10.0.0.0/8")) or \
       net.subnet_of(ipaddress.IPv4Network("172.16.0.0/12")) or \
       net.subnet_of(ipaddress.IPv4Network("192.168.0.0/16")):
        return True, "RFC 1918"
    if net.subnet_of(cgnat):
        return True, "RFC 6598 (CGNAT)"
    if addr.is_loopback:
        return True, "RFC 1122 (Loopback)"
    if addr.is_link_local:
        return True, "RFC 3927 (Link-Local)"
    if addr.is_multicast:
        return False, "Multicast"
    if addr.is_private:
        return True, "Private"
    return False, "Public"


def calc_ipv4_subnet(cidr: str, mask: str | None = None) -> dict[str, Any]:
    raw = (cidr or "").strip()
    if not raw:
        raise ValueError("CIDR or IP address is required.")

    if mask and mask.strip() and "/" not in raw:
        raw = f"{raw}/{mask.strip()}"
    elif "/" not in raw:
        raw = f"{raw}/24"

    try:
        iface = ipaddress.IPv4Interface(raw)
        net = iface.network
    except Exception as exc:
        raise ValueError(f"Invalid IPv4 network or mask: {raw}") from exc

    total = net.num_addresses
    if net.prefixlen == 32:
        first_usable = str(net.network_address)
        last_usable = str(net.network_address)
        usable_hosts = 1
    elif net.prefixlen == 31:
        # RFC 3021 point-to-point link
        first_usable = str(net.network_address)
        last_usable = str(net.broadcast_address)
        usable_hosts = 2
    else:
        first_usable = str(ipaddress.IPv4Address(int(net.network_address) + 1))
        last_usable = str(ipaddress.IPv4Address(int(net.broadcast_address) - 1))
        usable_hosts = total - 2

    first_octet = int(net.network_address) >> 24
    is_priv, priv_type = _ipv4_scope(net)

    return {
        "input": raw,
        "ip_input": str(iface.ip),
        "cidr": str(net),
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "wildcard": str(net.hostmask),
        "prefixlen": net.prefixlen,
        "host_bits": 32 - net.prefixlen,
        "first_usable": first_usable,
        "last_usable": last_usable,
        "total_ips": total,
        "usable_hosts": usable_hosts,
        "ip_class": _ip_class(first_octet),
        "is_private": is_priv,
        "private_type": priv_type,
        "network_bin": _dotted_bin(int(net.network_address)),
        "netmask_bin": _dotted_bin(int(net.netmask)),
        "broadcast_bin": _dotted_bin(int(net.broadcast_address)),
        "network_hex": f"0x{int(net.network_address):08X}",
        "netmask_hex": f"0x{int(net.netmask):08X}",
    }


def _ipv6_scope(net: ipaddress.IPv6Network) -> str:
    addr = net.network_address
    if addr.is_loopback:
        return "Loopback (::1/128)"
    if addr.is_link_local:
        return "Link-Local (fe80::/10)"
    if addr.is_multicast:
        return "Multicast (ff00::/8)"
    if net.subnet_of(ipaddress.IPv6Network("fc00::/7")):
        return "Unique Local Address (ULA fc00::/7)"
    if net.subnet_of(ipaddress.IPv6Network("2001:db8::/32")):
        return "Documentation (RFC 3849)"
    if net.subnet_of(ipaddress.IPv6Network("2000::/3")):
        return "Global Unicast (GUA 2000::/3)"
    if addr.is_unspecified:
        return "Unspecified (::/128)"
    return "Reserved / Special"


def _mac_to_eui64_iid(mac: str) -> str:
    clean = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(clean) != 12:
        raise ValueError("MAC address for EUI-64 must have 12 hex digits.")
    raw = bytearray.fromhex(clean)
    # Flip U/L bit (7th bit of first byte)
    raw[0] ^= 0x02
    eui = bytes(raw[:3]) + b"\xff\xfe" + bytes(raw[3:])
    groups = [f"{(eui[i] << 8) | eui[i + 1]:04x}" for i in range(0, 8, 2)]
    return ":".join(groups)


def calc_ipv6_subnet(
    cidr: str,
    new_prefix: int | None = None,
    mac_for_eui64: str | None = None,
) -> dict[str, Any]:
    raw = (cidr or "").strip()
    if not raw:
        raise ValueError("IPv6 address or CIDR is required.")
    if "/" not in raw:
        raw = f"{raw}/64"

    try:
        iface = ipaddress.IPv6Interface(raw)
        net = iface.network
    except Exception as exc:
        raise ValueError(f"Invalid IPv6 CIDR: {raw}") from exc

    host_bits = 128 - net.prefixlen
    total = net.num_addresses
    last_addr = ipaddress.IPv6Address(int(net.network_address) + total - 1)

    subnets: list[dict[str, str]] = []
    total_subnets = 0
    truncated = False
    if new_prefix is not None and str(new_prefix) != "":
        np = int(new_prefix)
        if np < net.prefixlen or np > 128:
            raise ValueError(f"New prefix /{np} must be between /{net.prefixlen} and /128.")
        total_subnets = 1 << (np - net.prefixlen)
        for idx, sub in enumerate(net.subnets(new_prefix=np)):
            if idx >= 64:
                truncated = True
                break
            subnets.append({
                "index": idx + 1,
                "cidr": str(sub),
                "network": str(sub.network_address),
                "last": str(sub.broadcast_address),
            })

    eui64_iid = None
    eui64_addr = None
    if mac_for_eui64 and mac_for_eui64.strip():
        eui64_iid = _mac_to_eui64_iid(mac_for_eui64)
        if net.prefixlen <= 64:
            net_int = int(net.network_address) & (((1 << 64) - 1) << 64)
            iid_int = int(ipaddress.IPv6Address(f"::{eui64_iid}"))
            eui64_addr = str(ipaddress.IPv6Address(net_int | iid_int))

    return {
        "input": raw,
        "cidr": str(net),
        "compressed": net.compressed,
        "exploded": net.exploded,
        "network": str(net.network_address),
        "last_address": str(last_addr),
        "prefixlen": net.prefixlen,
        "host_bits": host_bits,
        "total_addresses": f"{total:,}",
        "power_of_2": f"2^{host_bits}",
        "scope": _ipv6_scope(net),
        "total_subnets": f"{total_subnets:,}" if total_subnets else None,
        "subnets_truncated": truncated,
        "subnets": subnets,
        "eui64_interface_id": eui64_iid,
        "eui64_address": eui64_addr,
    }


def calc_vlsm(cidr: str, requirements: list[dict[str, Any]]) -> dict[str, Any]:
    raw = (cidr or "").strip()
    if not raw:
        raise ValueError("Parent network CIDR is required.")
    try:
        parent = ipaddress.IPv4Network(raw, strict=False)
    except Exception as exc:
        raise ValueError(f"Invalid parent IPv4 CIDR: {raw}") from exc

    parsed_reqs: list[tuple[str, int]] = []
    for item in requirements or []:
        name = str(item.get("name") or "Subnet").strip() or "Subnet"
        try:
            hosts = int(item.get("hosts", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid host count for '{name}'.") from exc
        if hosts <= 0:
            raise ValueError(f"Host count for '{name}' must be greater than 0.")
        parsed_reqs.append((name, hosts))

    if not parsed_reqs:
        raise ValueError("At least one subnet requirement is needed.")

    # Largest requirement first
    parsed_reqs.sort(key=lambda x: x[1], reverse=True)

    cursor = int(parent.network_address)
    parent_end = int(parent.broadcast_address)

    allocations: list[dict[str, Any]] = []
    used_space = 0

    for name, req_hosts in parsed_reqs:
        needed_total = req_hosts + 2
        host_bits = max(2, math.ceil(math.log2(needed_total)))
        block_size = 1 << host_bits
        prefix = 32 - host_bits
        if prefix < parent.prefixlen:
            raise ValueError(
                f"Requirement '{name}' ({req_hosts} hosts -> /{prefix}) exceeds parent network {parent}."
            )

        # Align cursor to block_size boundary
        if cursor % block_size != 0:
            cursor = ((cursor // block_size) + 1) * block_size

        if cursor + block_size - 1 > parent_end:
            raise ValueError(
                f"Insufficient address space in {parent} while allocating '{name}' ({req_hosts} hosts)."
            )

        sub = ipaddress.IPv4Network((cursor, prefix))
        usable = block_size - 2
        allocations.append({
            "name": name,
            "requested_hosts": req_hosts,
            "allocated_hosts": usable,
            "wasted_hosts": usable - req_hosts,
            "cidr": str(sub),
            "network": str(sub.network_address),
            "mask": str(sub.netmask),
            "wildcard": str(sub.hostmask),
            "first_usable": str(ipaddress.IPv4Address(int(sub.network_address) + 1)),
            "last_usable": str(ipaddress.IPv4Address(int(sub.broadcast_address) - 1)),
            "broadcast": str(sub.broadcast_address),
        })
        used_space += block_size
        cursor += block_size

    unallocated_blocks: list[str] = []
    if cursor <= parent_end:
        rem = ipaddress.summarize_address_range(
            ipaddress.IPv4Address(cursor),
            ipaddress.IPv4Address(parent_end),
        )
        unallocated_blocks = [str(n) for n in rem]

    total_space = parent.num_addresses
    return {
        "cidr": str(parent),
        "total_space": total_space,
        "used_space": used_space,
        "remaining_space": total_space - used_space,
        "utilization_pct": round((used_space / total_space) * 100, 2),
        "allocations": allocations,
        "unallocated_blocks": unallocated_blocks,
    }


def calc_supernet(cidrs: list[str]) -> dict[str, Any]:
    if not cidrs:
        raise ValueError("Provide at least two CIDR networks to summarize.")
    nets: list[ipaddress.IPv4Network] = []
    for item in cidrs:
        s = item.strip()
        if not s:
            continue
        try:
            nets.append(ipaddress.IPv4Network(s, strict=False))
        except Exception as exc:
            raise ValueError(f"Invalid CIDR '{s}': {exc}") from exc

    if not nets:
        raise ValueError("No valid CIDRs provided.")

    collapsed = [str(n) for n in ipaddress.collapse_addresses(nets)]
    min_ip = min(int(n.network_address) for n in nets)
    max_ip = max(int(n.broadcast_address) for n in nets)

    # Minimal enclosing single CIDR block
    xor = min_ip ^ max_ip
    prefix = 32 - xor.bit_length()
    mask = ((1 << prefix) - 1) << (32 - prefix) if prefix > 0 else 0
    spanning = ipaddress.IPv4Network((min_ip & mask, prefix))

    return {
        "inputs": [str(n) for n in nets],
        "collapsed": collapsed,
        "spanning_supernet": str(spanning),
        "spanning_netmask": str(spanning.netmask),
        "spanning_range": f"{spanning.network_address} - {spanning.broadcast_address}",
        "total_ips": spanning.num_addresses,
    }


def split_subnet(cidr: str, mode: str, value: int) -> dict[str, Any]:
    raw = (cidr or "").strip()
    try:
        net = ipaddress.IPv4Network(raw, strict=False)
    except Exception as exc:
        raise ValueError(f"Invalid IPv4 CIDR: {raw}") from exc

    try:
        val = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Split value must be an integer.") from exc

    if mode == "count":
        if val < 2 or val > 65536:
            raise ValueError("Subnet count must be between 2 and 65536.")
        extra_bits = math.ceil(math.log2(val))
        new_prefix = net.prefixlen + extra_bits
    elif mode == "prefix":
        new_prefix = val
    else:
        raise ValueError("Mode must be 'count' or 'prefix'.")

    if new_prefix <= net.prefixlen or new_prefix > 32:
        raise ValueError(
            f"Target prefix /{new_prefix} must be larger than /{net.prefixlen} and at most /32."
        )

    total_subnets = 1 << (new_prefix - net.prefixlen)
    block_size = 1 << (32 - new_prefix)
    hosts_per_subnet = block_size if new_prefix >= 31 else block_size - 2

    preview: list[dict[str, Any]] = []
    truncated = False
    for idx, sub in enumerate(net.subnets(new_prefix=new_prefix)):
        if idx >= 256:
            truncated = True
            break
        if new_prefix == 32:
            first_u = str(sub.network_address)
            last_u = str(sub.network_address)
        elif new_prefix == 31:
            first_u = str(sub.network_address)
            last_u = str(sub.broadcast_address)
        else:
            first_u = str(ipaddress.IPv4Address(int(sub.network_address) + 1))
            last_u = str(ipaddress.IPv4Address(int(sub.broadcast_address) - 1))

        preview.append({
            "index": idx + 1,
            "cidr": str(sub),
            "network": str(sub.network_address),
            "netmask": str(sub.netmask),
            "first_usable": first_u,
            "last_usable": last_u,
            "broadcast": str(sub.broadcast_address),
            "usable_hosts": hosts_per_subnet,
        })

    return {
        "cidr": str(net),
        "new_prefix": new_prefix,
        "total_subnets": total_subnets,
        "hosts_per_subnet": hosts_per_subnet,
        "truncated": truncated,
        "subnets": preview,
    }


def calc_ip_range(
    mode: str,
    start_ip: str = "",
    end_ip: str = "",
    ip: str = "",
    cidr: str = "",
) -> dict[str, Any]:
    if mode == "range_to_cidr":
        try:
            a = ipaddress.IPv4Address(start_ip.strip())
            b = ipaddress.IPv4Address(end_ip.strip())
        except Exception as exc:
            raise ValueError("Enter valid start and end IPv4 addresses.") from exc
        if int(a) > int(b):
            a, b = b, a
        blocks = [str(n) for n in ipaddress.summarize_address_range(a, b)]
        return {
            "mode": "range_to_cidr",
            "start_ip": str(a),
            "end_ip": str(b),
            "total_ips": int(b) - int(a) + 1,
            "cidrs": blocks,
            "cidr_count": len(blocks),
        }
    if mode == "check_ip":
        try:
            addr = ipaddress.IPv4Address(ip.strip())
            net = ipaddress.IPv4Network(cidr.strip(), strict=False)
        except Exception as exc:
            raise ValueError("Enter a valid IPv4 address and CIDR.") from exc
        in_subnet = addr in net
        role = "Outside"
        if in_subnet:
            if net.prefixlen < 31 and addr == net.network_address:
                role = "Network Address"
            elif net.prefixlen < 31 and addr == net.broadcast_address:
                role = "Broadcast Address"
            else:
                role = "Usable Host"
        return {
            "mode": "check_ip",
            "ip": str(addr),
            "cidr": str(net),
            "in_subnet": in_subnet,
            "role": role,
            "offset": (int(addr) - int(net.network_address)) if in_subnet else None,
            "network": str(net.network_address),
            "broadcast": str(net.broadcast_address),
        }
    raise ValueError("Mode must be 'range_to_cidr' or 'check_ip'.")


def convert_ip(value: str) -> dict[str, Any]:
    raw = (value or "").strip()
    if not raw:
        raise ValueError("Input IP, binary, hex, or integer is required.")

    addr_v4: ipaddress.IPv4Address | None = None
    addr_v6: ipaddress.IPv6Address | None = None
    detected = "ipv4"

    # 1. Try IPv4 dotted
    try:
        addr_v4 = ipaddress.IPv4Address(raw)
        detected = "ipv4"
    except ValueError:
        pass

    # 2. Try binary (32 bits with or without dots/spaces)
    if addr_v4 is None:
        bin_clean = re.sub(r"[.\s_]", "", raw)
        if re.fullmatch(r"[01]{32}", bin_clean):
            addr_v4 = ipaddress.IPv4Address(int(bin_clean, 2))
            detected = "binary"

    # 3. Try integer (0 .. 2^32 - 1)
    if addr_v4 is None and re.fullmatch(r"\d+", raw):
        num = int(raw)
        if 0 <= num <= 0xFFFFFFFF:
            addr_v4 = ipaddress.IPv4Address(num)
            detected = "integer"

    # 4. Try hex (0x... or 8 hex digits without colons)
    if addr_v4 is None:
        hex_clean = raw.lower().removeprefix("0x").replace(".", "")
        if ":" not in raw and re.fullmatch(r"[0-9a-f]{8}", hex_clean):
            addr_v4 = ipaddress.IPv4Address(int(hex_clean, 16))
            detected = "hex"

    # 5. Try IPv6
    if addr_v4 is None:
        try:
            addr_v6 = ipaddress.IPv6Address(raw)
            detected = "ipv6"
        except ValueError as exc:
            raise ValueError(f"Could not parse '{raw}' as IPv4, binary, hex, integer, or IPv6.") from exc

    if addr_v4 is not None:
        val = int(addr_v4)
        octets = addr_v4.packed
        hex_dotted = ".".join(f"{b:02X}" for b in octets)
        rev_octets = ".".join(reversed(str(addr_v4).split(".")))
        hi = (val >> 16) & 0xFFFF
        lo = val & 0xFFFF
        return {
            "detected_type": detected,
            "ipv4": str(addr_v4),
            "integer": str(val),
            "hex": f"0x{val:08X}",
            "hex_dotted": hex_dotted,
            "binary": f"{val:032b}",
            "binary_dotted": _dotted_bin(val),
            "ipv6_mapped": f"::ffff:{addr_v4}",
            "ipv6_6to4": f"2002:{hi:04x}:{lo:04x}::",
            "reverse_ptr": f"{rev_octets}.in-addr.arpa",
            "ipv6_compressed": None,
            "ipv6_exploded": None,
        }

    assert addr_v6 is not None
    v6_int = int(addr_v6)
    mapped_v4 = addr_v6.ipv4_mapped
    return {
        "detected_type": detected,
        "ipv4": str(mapped_v4) if mapped_v4 else None,
        "integer": str(v6_int),
        "hex": f"0x{v6_int:032X}",
        "hex_dotted": None,
        "binary": f"{v6_int:0128b}",
        "binary_dotted": None,
        "ipv6_mapped": f"::ffff:{mapped_v4}" if mapped_v4 else None,
        "ipv6_6to4": None,
        "reverse_ptr": addr_v6.reverse_pointer,
        "ipv6_compressed": addr_v6.compressed,
        "ipv6_exploded": addr_v6.exploded,
    }


def get_cidr_table() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for prefix in range(0, 33):
        net = ipaddress.IPv4Network(f"0.0.0.0/{prefix}")
        total = net.num_addresses
        usable = 1 if prefix == 32 else (2 if prefix == 31 else max(0, total - 2))
        note = ""
        if prefix == 8:
            note = "Class A"
        elif prefix == 16:
            note = "Class B"
        elif prefix == 24:
            note = "Class C"
        elif prefix == 30:
            note = "Point-to-Point (WAN)"
        elif prefix == 31:
            note = "RFC 3021 P2P"
        elif prefix == 32:
            note = "Single Host"
        rows.append({
            "prefix": f"/{prefix}",
            "prefix_num": prefix,
            "netmask": str(net.netmask),
            "wildcard": str(net.hostmask),
            "total_ips": total,
            "usable_hosts": usable,
            "class_note": note,
        })
    return rows


_BW_TO_BPS = {
    "bps": 1.0,
    "Kbps": 1e3,
    "Mbps": 1e6,
    "Gbps": 1e9,
    "Tbps": 1e12,
    "B/s": 8.0,
    "KB/s": 8.0 * 1024,
    "MB/s": 8.0 * 1024 ** 2,
    "GB/s": 8.0 * 1024 ** 3,
}

_SIZE_TO_BYTES = {
    "B": 1.0,
    "KB": 1024.0,
    "MB": 1024.0 ** 2,
    "GB": 1024.0 ** 3,
    "TB": 1024.0 ** 4,
}


def _fmt_duration(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.1f} ms"
    secs = int(round(seconds))
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if mins:
        parts.append(f"{mins}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


def calc_bandwidth(mode: str, params: dict[str, Any]) -> dict[str, Any]:
    if mode == "convert":
        val = float(params.get("value", 0))
        unit = str(params.get("unit", "Mbps"))
        if val < 0 or unit not in _BW_TO_BPS:
            raise ValueError("Invalid bandwidth value or unit.")
        bps = val * _BW_TO_BPS[unit]
        converted = {k: round(bps / factor, 6) for k, factor in _BW_TO_BPS.items()}
        return {"mode": "convert", "input_value": val, "input_unit": unit, "values": converted}

    if mode == "transfer":
        size = float(params.get("size", 0))
        size_unit = str(params.get("size_unit", "GB"))
        speed = float(params.get("speed", 0))
        speed_unit = str(params.get("speed_unit", "Mbps"))
        overhead = float(params.get("overhead_pct", 5.0))
        if size <= 0 or speed <= 0 or size_unit not in _SIZE_TO_BYTES or speed_unit not in _BW_TO_BPS:
            raise ValueError("Invalid file size or link speed.")
        if not (0 <= overhead < 95):
            raise ValueError("Overhead must be between 0% and 95%.")

        total_bits = size * _SIZE_TO_BYTES[size_unit] * 8.0
        raw_bps = speed * _BW_TO_BPS[speed_unit]
        effective_bps = raw_bps * (1.0 - overhead / 100.0)
        seconds = total_bits / effective_bps
        return {
            "mode": "transfer",
            "seconds": round(seconds, 3),
            "duration_human": _fmt_duration(seconds),
            "effective_mbps": round(effective_bps / 1e6, 3),
            "effective_mbs": round(effective_bps / (8.0 * 1024 ** 2), 3),
            "overhead_pct": overhead,
        }

    if mode == "bdp":
        bw_mbps = float(params.get("bandwidth_mbps", 0))
        rtt_ms = float(params.get("rtt_ms", 0))
        if bw_mbps <= 0 or rtt_ms <= 0:
            raise ValueError("Bandwidth (Mbps) and RTT (ms) must be positive.")
        bdp_bits = (bw_mbps * 1e6) * (rtt_ms / 1000.0)
        bdp_bytes = bdp_bits / 8.0
        # Max single TCP stream throughput with standard 64 KiB window
        win_64k_mbps = ((65535 * 8) / (rtt_ms / 1000.0)) / 1e6
        return {
            "mode": "bdp",
            "bdp_bits": round(bdp_bits),
            "bdp_bytes": round(bdp_bytes),
            "bdp_kb": round(bdp_bytes / 1024.0, 2),
            "bdp_mb": round(bdp_bytes / (1024.0 ** 2), 4),
            "recommended_window_kb": round(bdp_bytes / 1024.0, 1),
            "max_64k_window_mbps": round(win_64k_mbps, 2),
        }

    raise ValueError("Mode must be 'convert', 'transfer', or 'bdp'.")
