<div align="center">
  <img src="docs/assets/banner.svg" alt="NetKit Banner" width="100%" />

  <p>
    <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" /></a>
    <a href="https://flask.palletsprojects.com/"><img src="https://img.shields.io/badge/Flask-3.0%2B-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" /></a>
    <img src="https://img.shields.io/badge/Tools-25%20Built--in-4F46E5?style=for-the-badge" alt="25 Tools" />
    <img src="https://img.shields.io/badge/Zero%20Admin-Unprivileged%20APIs-10B981?style=for-the-badge" alt="Zero Admin" />
    <a href="https://github.com/CanOruckahya/NetKit/releases/latest"><img src="https://img.shields.io/badge/Download-NetKit.exe-6366F1?style=for-the-badge&logo=windows&logoColor=white" alt="Download Windows EXE" /></a>
    <a href="https://canoruckahya.github.io/NetKit/"><img src="https://img.shields.io/badge/Website-Live%20Page-0F172A?style=for-the-badge" alt="Live Landing Page" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=for-the-badge" alt="MIT License" /></a>
  </p>

  <p>
    <strong>🇬🇧 English</strong> &nbsp;|&nbsp; <a href="README_TR.md"><strong>🇹🇷 Türkçe</strong></a>
  </p>

  <p>
    <a href="https://canoruckahya.github.io/NetKit/">Website</a> •
    <a href="#screenshots">Screenshots</a> •
    <a href="#25-built-in-tools">Features</a> •
    <a href="#architecture">Architecture</a> •
    <a href="#windows-download-no-python-needed">Download EXE</a> •
    <a href="#quick-start">Quick Start</a> •
    <a href="#running-tests">Testing</a>
  </p>
</div>

---

**NetKit** is a minimalist, all-in-one **Network Engineering & Diagnostics Toolkit** built with Python, Flask, native Windows `iphlpapi.dll` APIs, and a zero-CDN Light/Dark desktop & web UI.

Designed for speed and visual clarity—combining IPv4/IPv6 subnetting, VLSM planning, live Ping/Port/ARP discovery, latency monitoring, DNS/Email security auditing, TLS inspection, and OS socket diagnostics in a single lightweight workspace.

---

## Windows Download (No Python Needed)

> [!TIP]
> Want to run it right away on Windows? Download the standalone **`NetKit.exe`** (`12.7 MB`, single-file, no console window, no Python installation required) from the [**Latest GitHub Release**](https://github.com/CanOruckahya/NetKit/releases/latest) or visit the [**Project Landing Page**](https://canoruckahya.github.io/NetKit/).

---

## Screenshots

### IPv4 Subnet Calculator (Dark Theme)
![NetKit Subnet Calculator Dark](docs/assets/preview-subnet-dark.png)

### VLSM / Supernet Planner (Light Theme)
![NetKit VLSM Light](docs/assets/preview-vlsm-light.png)

### Game Server Ping Tester (Dark Theme)
![NetKit Game Server Ping Dark](docs/assets/preview-game-dark.png)

---

## 25 Built-in Tools

| Category | Tools |
| :--- | :--- |
| **Overview** | **Network Overview** (Public IP/ASN, primary NIC, default gateway & DNS health) |
| **IP & Subnetting** | **IPv4 Subnet Calculator**, **IPv6 Subnet & EUI-64 Planner**, **VLSM & Supernet Summarizer**, **Subnet Splitter**, **IP Range & Match**, **IP Converter**, **CIDR Reference Table** (`/0–/32`) |
| **Discovery & Local** | **Ping Scanner** (SSE live stream), **Port Scanner** (presets + banner grab), **ARP Scanner** (LAN + OUI vendor), **Local Interfaces & Routes**, **Active Ports & Connections** (PID/process), **Wake-on-LAN** |
| **Diagnostics & Perf** | **Live Ping Monitor** (multi-host SVG chart + jitter/loss), **Traceroute** (streaming hops), **Game Server Ping** (26+ servers + custom), **Bandwidth & TCP BDP Calculator** |
| **DNS, Web & Security** | **DNS Lookup** (wire UDP + DoH fallback), **DNS Propagation** (8 global resolvers), **Email Security Audit** (SPF/DMARC/DKIM/MX/CAA), **SSL/TLS Inspector**, **HTTP Security Header Audit** (`A+–F`), **WHOIS / RDAP & GeoIP**, **MAC / OUI Lookup** |

---

## Key Highlights

- **Unprivileged & Locale-Safe on Windows**: Calls `iphlpapi.dll` (`IcmpSendEcho`, `SendARP`, `GetAdaptersAddresses`, `GetIpForwardTable`, `GetExtendedTcpTable`, `GetExtendedUdpTable`) directly via `ctypes`—no Admin elevation required and immune to localized `ping.exe` / `arp -a` output.
- **Command Palette (`Ctrl+K`)**: Fuzzy jump to any tool and smart input detection (paste a CIDR, IP, MAC, URL, or domain to jump straight to the matching tool).
- **Zero External Frontend CDNs**: 100% self-hosted CSS, vanilla JS, and inline monochrome SVGs—loads instantaneously offline.
- **Bilingual (`TR / EN`) & Dual Theme (`Light / Dark`)**: Instant switching with `localStorage` persistence, pinned favorites, and one-click Copy / JSON / CSV exports.

---

## Architecture

```mermaid
flowchart LR
    L["Launcher (launch.py / NetKit.exe)"] --> F["Flask API & SSE Server (netkit/app.py)"]
    F --> C1["IP & Bandwidth Math (ip_calc.py)"]
    F --> C2["Windows ctypes Engine (win_net.py / iphlpapi.dll)"]
    F --> C3["Concurrent SSE Scanners (scanner.py)"]
    F --> C4["RFC 1035 DNS Wire + DoH (dns_wire.py)"]
    F --> C5["SSL / HTTP / RDAP / GeoIP (web_sec.py)"]
    F --> C6["OUI & Wake-on-LAN (mac_wol.py)"]
    F --> UI["Zero-CDN Minimalist Web / Desktop UI (TR / EN)"]
```

---

## Quick Start

```bash
git clone https://github.com/CanOruckahya/NetKit.git
cd NetKit
pip install -r requirements.txt
python launch.py
```

### Launch Options

```bash
python launch.py --browser       # Open in default web browser
python launch.py --no-browser    # Headless server only (http://127.0.0.1:5050)
python launch.py --port 8080     # Use custom preferred port
```

---

## Building Windows `.exe`

```bash
pip install pyinstaller pillow
python build_exe.py
```

The standalone executable is generated at `dist/NetKit.exe`.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
