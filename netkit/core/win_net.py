"""OS-level Windows (iphlpapi.dll / kernel32.dll) & Cross-Platform Local Networking."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import platform
import re
import socket
import struct
import subprocess
import time
from typing import Any

IS_WINDOWS = platform.system() == "Windows"


def _ip_to_ulong(ip: str) -> int:
    """Convert dotted IPv4 string to Windows IPAddr ULONG (little-endian host view of network bytes)."""
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def _ulong_to_ip(val: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", val & 0xFFFFFFFF))


def resolve_ipv4(host: str) -> str:
    host = (host or "").strip()
    if not host:
        raise ValueError("Host is required.")
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        return infos[0][4][0]
    except Exception as exc:
        raise ValueError(f"Could not resolve IPv4 address for '{host}'.") from exc


# ---------------------------------------------------------------------------
# Windows ctypes structures & bindings
# ---------------------------------------------------------------------------
if IS_WINDOWS:
    _iphlpapi = ctypes.WinDLL("iphlpapi")
    _kernel32 = ctypes.WinDLL("kernel32")

    class _IP_OPTION_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("Ttl", ctypes.c_ubyte),
            ("Tos", ctypes.c_ubyte),
            ("Flags", ctypes.c_ubyte),
            ("OptionsSize", ctypes.c_ubyte),
            ("OptionsData", ctypes.c_void_p),
        ]

    class _ICMP_ECHO_REPLY(ctypes.Structure):
        _fields_ = [
            ("Address", ctypes.c_uint32),
            ("Status", ctypes.c_uint32),
            ("RoundTripTime", ctypes.c_uint32),
            ("DataSize", ctypes.c_uint16),
            ("Reserved", ctypes.c_uint16),
            ("Data", ctypes.c_void_p),
            ("Options", _IP_OPTION_INFORMATION),
        ]

    _iphlpapi.IcmpCreateFile.argtypes = []
    _iphlpapi.IcmpCreateFile.restype = ctypes.c_void_p

    _iphlpapi.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    _iphlpapi.IcmpCloseHandle.restype = wintypes.BOOL

    _iphlpapi.IcmpSendEcho.argtypes = [
        ctypes.c_void_p,   # IcmpHandle
        ctypes.c_uint32,   # DestinationAddress
        ctypes.c_void_p,   # RequestData
        ctypes.c_uint16,   # RequestSize
        ctypes.c_void_p,   # RequestOptions
        ctypes.c_void_p,   # ReplyBuffer
        ctypes.c_uint32,   # ReplySize
        ctypes.c_uint32,   # Timeout (ms)
    ]
    _iphlpapi.IcmpSendEcho.restype = ctypes.c_uint32

    _iphlpapi.SendARP.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    _iphlpapi.SendARP.restype = ctypes.c_uint32

    class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("dwState", ctypes.c_uint32),
            ("dwLocalAddr", ctypes.c_uint32),
            ("dwLocalPort", ctypes.c_uint32),
            ("dwRemoteAddr", ctypes.c_uint32),
            ("dwRemotePort", ctypes.c_uint32),
            ("dwOwningPid", ctypes.c_uint32),
        ]

    class _MIB_UDPROW_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("dwLocalAddr", ctypes.c_uint32),
            ("dwLocalPort", ctypes.c_uint32),
            ("dwOwningPid", ctypes.c_uint32),
        ]

    class _MIB_IPFORWARDROW(ctypes.Structure):
        _fields_ = [
            ("dwForwardDest", ctypes.c_uint32),
            ("dwForwardMask", ctypes.c_uint32),
            ("dwForwardPolicy", ctypes.c_uint32),
            ("dwForwardNextHop", ctypes.c_uint32),
            ("dwForwardIfIndex", ctypes.c_uint32),
            ("dwForwardType", ctypes.c_uint32),
            ("dwForwardProto", ctypes.c_uint32),
            ("dwForwardAge", ctypes.c_uint32),
            ("dwForwardNextHopAS", ctypes.c_uint32),
            ("dwForwardMetric1", ctypes.c_uint32),
            ("dwForwardMetric2", ctypes.c_uint32),
            ("dwForwardMetric3", ctypes.c_uint32),
            ("dwForwardMetric4", ctypes.c_uint32),
            ("dwForwardMetric5", ctypes.c_uint32),
        ]

    _iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
        wintypes.BOOL,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    _iphlpapi.GetExtendedTcpTable.restype = ctypes.c_uint32

    _iphlpapi.GetExtendedUdpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
        wintypes.BOOL,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    _iphlpapi.GetExtendedUdpTable.restype = ctypes.c_uint32

    _iphlpapi.GetIpForwardTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
        wintypes.BOOL,
    ]
    _iphlpapi.GetIpForwardTable.restype = ctypes.c_uint32

    _iphlpapi.GetAdaptersAddresses.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    _iphlpapi.GetAdaptersAddresses.restype = ctypes.c_uint32

    _kernel32.OpenProcess.argtypes = [ctypes.c_uint32, wintypes.BOOL, ctypes.c_uint32]
    _kernel32.OpenProcess.restype = ctypes.c_void_p
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    _kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL


def icmp_ping(host: str, timeout_s: float = 1.0) -> dict[str, Any]:
    """Unprivileged ICMP Echo ping returning {host, ip, alive, rtt_ms, ttl, error}."""
    try:
        ip = resolve_ipv4(host)
    except ValueError as exc:
        return {"host": host, "ip": None, "alive": False, "rtt_ms": None, "ttl": None, "error": str(exc)}

    timeout_ms = max(100, int(timeout_s * 1000))

    if IS_WINDOWS:
        handle = _iphlpapi.IcmpCreateFile()
        if not handle or handle == ctypes.c_void_p(-1).value:
            return {"host": host, "ip": ip, "alive": False, "rtt_ms": None, "ttl": None, "error": "IcmpCreateFile failed"}
        try:
            payload = b"NetKitPing1234567890abcdef"
            req_buf = ctypes.create_string_buffer(payload)
            reply_size = ctypes.sizeof(_ICMP_ECHO_REPLY) + len(payload) + 32
            reply_buf = ctypes.create_string_buffer(reply_size)
            t0 = time.perf_counter()
            count = _iphlpapi.IcmpSendEcho(
                handle,
                _ip_to_ulong(ip),
                req_buf,
                len(payload),
                None,
                reply_buf,
                reply_size,
                timeout_ms,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if count > 0:
                reply = _ICMP_ECHO_REPLY.from_buffer_copy(reply_buf)
                if reply.Status == 0:
                    rtt = float(reply.RoundTripTime)
                    if rtt == 0.0 and elapsed_ms > 0.0:
                        rtt = round(elapsed_ms, 2)
                    return {
                        "host": host,
                        "ip": ip,
                        "alive": True,
                        "rtt_ms": round(rtt, 2),
                        "ttl": int(reply.Options.Ttl),
                        "error": None,
                    }
            return {"host": host, "ip": ip, "alive": False, "rtt_ms": None, "ttl": None, "error": "Timeout"}
        finally:
            _iphlpapi.IcmpCloseHandle(handle)

    # Linux / macOS fallback
    wait_sec = max(1, int(round(timeout_s)))
    flag = "-W" if platform.system() != "Darwin" else "-t"
    env = dict(os.environ, LC_ALL="C")
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["ping", "-c", "1", flag, str(wait_sec), ip],
        capture_output=True,
        text=True,
        errors="replace",
        env=env,
        timeout=wait_sec + 2,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode == 0:
        m_rtt = re.search(r"time[=<]\s*([\d.]+)\s*ms", proc.stdout, re.I)
        m_ttl = re.search(r"ttl=(\d+)", proc.stdout, re.I)
        return {
            "host": host,
            "ip": ip,
            "alive": True,
            "rtt_ms": round(float(m_rtt.group(1)) if m_rtt else elapsed_ms, 2),
            "ttl": int(m_ttl.group(1)) if m_ttl else None,
            "error": None,
        }
    return {"host": host, "ip": ip, "alive": False, "rtt_ms": None, "ttl": None, "error": "Timeout"}


def send_arp(ip: str) -> dict[str, Any]:
    """Send an active ARP request for IPv4 address without admin privileges on Windows."""
    if IS_WINDOWS:
        mac_buf = (ctypes.c_ubyte * 8)()
        mac_len = ctypes.c_uint32(6)
        rc = _iphlpapi.SendARP(_ip_to_ulong(ip), 0, ctypes.byref(mac_buf), ctypes.byref(mac_len))
        if rc == 0 and mac_len.value == 6:
            mac = ":".join(f"{mac_buf[i]:02X}" for i in range(6))
            return {"ip": ip, "alive": True, "mac": mac}
        return {"ip": ip, "alive": False, "mac": None}

    # Unix fallback: fast ICMP probe then read /proc/net/arp or arp -an
    icmp_ping(ip, timeout_s=0.5)
    try:
        with open("/proc/net/arp", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == ip and parts[3] != "00:00:00:00:00:00":
                    return {"ip": ip, "alive": True, "mac": parts[3].upper()}
    except OSError:
        pass
    return {"ip": ip, "alive": False, "mac": None}


def _pid_to_name(pid: int, cache: dict[int, str]) -> str:
    if pid in cache:
        return cache[pid]
    if pid == 0:
        cache[pid] = "System Idle"
        return cache[pid]
    if pid == 4:
        cache[pid] = "System"
        return cache[pid]
    if IS_WINDOWS:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        h = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            cache[pid] = "System / Restricted"
            return cache[pid]
        try:
            buf = ctypes.create_unicode_buffer(512)
            size = ctypes.c_uint32(512)
            if _kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                name = os.path.basename(buf.value)
                cache[pid] = name or f"PID {pid}"
                return cache[pid]
        finally:
            _kernel32.CloseHandle(h)
        cache[pid] = "System / Restricted"
        return cache[pid]
    cache[pid] = f"PID {pid}"
    return cache[pid]


_TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}


def get_active_connections() -> list[dict[str, Any]]:
    """Return active TCP & UDP sockets with owning PID and process name."""
    results: list[dict[str, Any]] = []
    pid_cache: dict[int, str] = {}

    if IS_WINDOWS:
        # TCP (IPv4)
        size = ctypes.c_uint32(0)
        _iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), True, socket.AF_INET, 5, 0)
        if size.value > 0:
            buf = ctypes.create_string_buffer(size.value)
            rc = _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), True, socket.AF_INET, 5, 0)
            if rc == 0:
                num_entries = ctypes.c_uint32.from_buffer_copy(buf, 0).value
                row_size = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
                for i in range(num_entries):
                    offset = 4 + i * row_size
                    if offset + row_size > len(buf):
                        break
                    row = _MIB_TCPROW_OWNER_PID.from_buffer_copy(buf, offset)
                    lport = socket.ntohs(row.dwLocalPort & 0xFFFF)
                    rport = socket.ntohs(row.dwRemotePort & 0xFFFF)
                    results.append({
                        "proto": "TCP",
                        "local_ip": _ulong_to_ip(row.dwLocalAddr),
                        "local_port": lport,
                        "remote_ip": _ulong_to_ip(row.dwRemoteAddr),
                        "remote_port": rport,
                        "state": _TCP_STATES.get(row.dwState, str(row.dwState)),
                        "pid": int(row.dwOwningPid),
                        "process": _pid_to_name(int(row.dwOwningPid), pid_cache),
                    })

        # UDP (IPv4)
        size = ctypes.c_uint32(0)
        _iphlpapi.GetExtendedUdpTable(None, ctypes.byref(size), True, socket.AF_INET, 1, 0)
        if size.value > 0:
            buf = ctypes.create_string_buffer(size.value)
            rc = _iphlpapi.GetExtendedUdpTable(buf, ctypes.byref(size), True, socket.AF_INET, 1, 0)
            if rc == 0:
                num_entries = ctypes.c_uint32.from_buffer_copy(buf, 0).value
                row_size = ctypes.sizeof(_MIB_UDPROW_OWNER_PID)
                for i in range(num_entries):
                    offset = 4 + i * row_size
                    if offset + row_size > len(buf):
                        break
                    row = _MIB_UDPROW_OWNER_PID.from_buffer_copy(buf, offset)
                    lport = socket.ntohs(row.dwLocalPort & 0xFFFF)
                    results.append({
                        "proto": "UDP",
                        "local_ip": _ulong_to_ip(row.dwLocalAddr),
                        "local_port": lport,
                        "remote_ip": "*",
                        "remote_port": 0,
                        "state": "LISTEN",
                        "pid": int(row.dwOwningPid),
                        "process": _pid_to_name(int(row.dwOwningPid), pid_cache),
                    })
        return results

    # Unix fallback (`ss -tunap` or `netstat -an`)
    try:
        proc = subprocess.run(["ss", "-tunap"], capture_output=True, text=True, errors="replace", timeout=4)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 5:
                    proto = parts[0].upper()
                    state = parts[1]
                    laddr, _, lport = parts[4].rpartition(":")
                    raddr, _, rport = (parts[5].rpartition(":") if len(parts) > 5 else ("*", "", "0"))
                    results.append({
                        "proto": proto,
                        "local_ip": laddr.strip("[]") or "*",
                        "local_port": int(lport) if lport.isdigit() else 0,
                        "remote_ip": raddr.strip("[]") or "*",
                        "remote_port": int(rport) if rport.isdigit() else 0,
                        "state": state,
                        "pid": 0,
                        "process": parts[-1] if "users:" in parts[-1] else "-",
                    })
    except Exception:
        pass
    return results


# ---------------------------------------------------------------------------
# Windows GetAdaptersAddresses & Routing Table
# ---------------------------------------------------------------------------
if IS_WINDOWS:
    class _SOCKET_ADDRESS(ctypes.Structure):
        _fields_ = [
            ("lpSockaddr", ctypes.c_void_p),
            ("iSockaddrLength", ctypes.c_int32),
        ]

    class _IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("Next", ctypes.c_void_p),
            ("Address", _SOCKET_ADDRESS),
            ("PrefixOrigin", ctypes.c_int32),
            ("SuffixOrigin", ctypes.c_int32),
            ("DadState", ctypes.c_int32),
            ("ValidLifetime", ctypes.c_uint32),
            ("PreferredLifetime", ctypes.c_uint32),
            ("LeaseLifetime", ctypes.c_uint32),
            ("OnLinkPrefixLength", ctypes.c_ubyte),
        ]

    class _IP_ADAPTER_SIMPLE_ADDRESS(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("Reserved", ctypes.c_uint32),
            ("Next", ctypes.c_void_p),
            ("Address", _SOCKET_ADDRESS),
        ]

    class _IP_ADAPTER_ADDRESSES(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("IfIndex", ctypes.c_uint32),
            ("Next", ctypes.c_void_p),
            ("AdapterName", ctypes.c_char_p),
            ("FirstUnicastAddress", ctypes.c_void_p),
            ("FirstAnycastAddress", ctypes.c_void_p),
            ("FirstMulticastAddress", ctypes.c_void_p),
            ("FirstDnsServerAddress", ctypes.c_void_p),
            ("DnsSuffix", ctypes.c_wchar_p),
            ("Description", ctypes.c_wchar_p),
            ("FriendlyName", ctypes.c_wchar_p),
            ("PhysicalAddress", ctypes.c_ubyte * 8),
            ("PhysicalAddressLength", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("Mtu", ctypes.c_uint32),
            ("IfType", ctypes.c_uint32),
            ("OperStatus", ctypes.c_int32),
            ("Ipv6IfIndex", ctypes.c_uint32),
            ("ZoneIndices", ctypes.c_uint32 * 16),
            ("FirstPrefix", ctypes.c_void_p),
            ("TransmitLinkSpeed", ctypes.c_uint64),
            ("ReceiveLinkSpeed", ctypes.c_uint64),
            ("FirstWinsServerAddress", ctypes.c_void_p),
            ("FirstGatewayAddress", ctypes.c_void_p),
        ]

    def _extract_sockaddr(sa_ptr: int, sa_len: int) -> tuple[int, str] | None:
        if not sa_ptr or sa_len < 8:
            return None
        raw = ctypes.string_at(sa_ptr, sa_len)
        family = struct.unpack("<H", raw[:2])[0]
        if family == socket.AF_INET and len(raw) >= 8:
            return socket.AF_INET, socket.inet_ntop(socket.AF_INET, raw[4:8])
        if family == socket.AF_INET6 and len(raw) >= 24:
            return socket.AF_INET6, socket.inet_ntop(socket.AF_INET6, raw[8:24])
        return None


_OPER_STATUS = {
    1: "Up",
    2: "Down",
    3: "Testing",
    4: "Unknown",
    5: "Dormant",
    6: "NotPresent",
    7: "LowerLayerDown",
}

_ROUTE_PROTOS = {
    2: "Local",
    3: "NetMgmt (Static)",
    4: "ICMP",
    5: "EGP",
    8: "RIP",
    13: "OSPF",
    14: "BGP",
}


def get_local_interfaces_and_routes() -> dict[str, Any]:
    """Return local network adapters (IPv4/IPv6/MAC/GW/DNS) and routing table."""
    interfaces: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []

    if IS_WINDOWS:
        GAA_FLAG_INCLUDE_PREFIX = 0x0010
        GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
        size = ctypes.c_uint32(32768)
        buf = ctypes.create_string_buffer(size.value)
        rc = _iphlpapi.GetAdaptersAddresses(
            socket.AF_UNSPEC,
            GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS,
            None,
            buf,
            ctypes.byref(size),
        )
        if rc == 111:  # ERROR_BUFFER_OVERFLOW
            buf = ctypes.create_string_buffer(size.value)
            rc = _iphlpapi.GetAdaptersAddresses(
                socket.AF_UNSPEC,
                GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS,
                None,
                buf,
                ctypes.byref(size),
            )
        if rc == 0:
            ptr = ctypes.addressof(buf)
            while ptr:
                ad = _IP_ADAPTER_ADDRESSES.from_address(ptr)
                # Skip software loopback clutter? Keep loopback too, just label nicely
                ipv4_list: list[dict[str, Any]] = []
                ipv6_list: list[str] = []
                u_ptr = ad.FirstUnicastAddress
                while u_ptr:
                    ua = _IP_ADAPTER_UNICAST_ADDRESS.from_address(u_ptr)
                    parsed = _extract_sockaddr(ua.Address.lpSockaddr, ua.Address.iSockaddrLength)
                    if parsed:
                        fam, ip_str = parsed
                        if fam == socket.AF_INET:
                            ipv4_list.append({"ip": ip_str, "prefix": int(ua.OnLinkPrefixLength)})
                        elif fam == socket.AF_INET6:
                            ipv6_list.append(f"{ip_str}/{ua.OnLinkPrefixLength}")
                    u_ptr = ua.Next

                dns_list: list[str] = []
                d_ptr = ad.FirstDnsServerAddress
                while d_ptr:
                    da = _IP_ADAPTER_SIMPLE_ADDRESS.from_address(d_ptr)
                    parsed = _extract_sockaddr(da.Address.lpSockaddr, da.Address.iSockaddrLength)
                    if parsed:
                        dns_list.append(parsed[1])
                    d_ptr = da.Next

                gw_list: list[str] = []
                g_ptr = ad.FirstGatewayAddress
                while g_ptr:
                    ga = _IP_ADAPTER_SIMPLE_ADDRESS.from_address(g_ptr)
                    parsed = _extract_sockaddr(ga.Address.lpSockaddr, ga.Address.iSockaddrLength)
                    if parsed:
                        gw_list.append(parsed[1])
                    g_ptr = ga.Next

                mac_len = min(int(ad.PhysicalAddressLength), 8)
                mac_str = ":".join(f"{ad.PhysicalAddress[i]:02X}" for i in range(mac_len)) if mac_len == 6 else ""

                speed_mbps = None
                if 0 < ad.TransmitLinkSpeed < (1 << 60):
                    speed_mbps = round(ad.TransmitLinkSpeed / 1_000_000)

                interfaces.append({
                    "index": int(ad.IfIndex),
                    "name": ad.FriendlyName or ad.AdapterName.decode("utf-8", "replace"),
                    "description": ad.Description or "",
                    "status": _OPER_STATUS.get(ad.OperStatus, "Unknown"),
                    "mac": mac_str,
                    "mtu": int(ad.Mtu),
                    "speed_mbps": speed_mbps,
                    "ipv4": ipv4_list,
                    "ipv6": ipv6_list,
                    "gateways": gw_list,
                    "dns_servers": dns_list,
                })
                ptr = ad.Next

        # IPv4 Routing table
        r_size = ctypes.c_uint32(0)
        _iphlpapi.GetIpForwardTable(None, ctypes.byref(r_size), True)
        if r_size.value > 0:
            r_buf = ctypes.create_string_buffer(r_size.value)
            if _iphlpapi.GetIpForwardTable(r_buf, ctypes.byref(r_size), True) == 0:
                num_routes = ctypes.c_uint32.from_buffer_copy(r_buf, 0).value
                row_size = ctypes.sizeof(_MIB_IPFORWARDROW)
                for i in range(num_routes):
                    off = 4 + i * row_size
                    if off + row_size > len(r_buf):
                        break
                    row = _MIB_IPFORWARDROW.from_buffer_copy(r_buf, off)
                    routes.append({
                        "destination": _ulong_to_ip(row.dwForwardDest),
                        "netmask": _ulong_to_ip(row.dwForwardMask),
                        "gateway": _ulong_to_ip(row.dwForwardNextHop),
                        "interface_index": int(row.dwForwardIfIndex),
                        "metric": int(row.dwForwardMetric1),
                        "proto": _ROUTE_PROTOS.get(row.dwForwardProto, f"Proto {row.dwForwardProto}"),
                    })

        # Sort Up interfaces first
        interfaces.sort(key=lambda x: (0 if x["status"] == "Up" else 1, x["index"]))
        return {"interfaces": interfaces, "routes": routes}

    # Unix fallback
    try:
        hostname = socket.gethostname()
        ip_guess = socket.gethostbyname(hostname)
        interfaces.append({
            "index": 1,
            "name": "primary",
            "description": hostname,
            "status": "Up",
            "mac": "",
            "mtu": 1500,
            "speed_mbps": None,
            "ipv4": [{"ip": ip_guess, "prefix": 24}],
            "ipv6": [],
            "gateways": [],
            "dns_servers": [],
        })
    except Exception:
        pass
    return {"interfaces": interfaces, "routes": routes}
