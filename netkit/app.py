"""Flask Web & SSE Streaming Server for NetKit."""

from __future__ import annotations

import json
import platform
import sys
import threading
import uuid
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Iterator

from flask import Flask, Response, jsonify, render_template, request, send_from_directory, stream_with_context

from . import __version__
from .core import dns_wire, ip_calc, mac_wol, scanner, web_sec, win_net

_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, threading.Event] = {}


def _register_job() -> tuple[str, threading.Event]:
    job_id = uuid.uuid4().hex[:12]
    ev = threading.Event()
    with _JOBS_LOCK:
        _JOBS[job_id] = ev
    return job_id, ev


def _cleanup_job(job_id: str) -> None:
    with _JOBS_LOCK:
        _JOBS.pop(job_id, None)


def _api_handler(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            payload = fn(*args, **kwargs)
            if isinstance(payload, Response):
                return payload
            if isinstance(payload, dict) and "ok" in payload:
                return jsonify(payload)
            return jsonify({"ok": True, "result": payload})
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"ok": False, "error": f"Internal error: {exc}"}), 500

    return wrapper


def _sse_response(generator_fn: Callable[[threading.Event], Iterator[dict[str, Any]]]) -> Response:
    job_id, cancel_event = _register_job()

    def _generate() -> Iterator[str]:
        try:
            for msg in generator_fn(cancel_event):
                ev_name = msg.get("event", "message")
                if ev_name == "start":
                    data = {"job_id": job_id, "total": msg.get("total", 0), "meta": msg.get("meta", {})}
                elif ev_name == "item":
                    data = msg.get("data", {})
                elif ev_name == "done":
                    data = {
                        "job_id": job_id,
                        "cancelled": msg.get("cancelled", False),
                        "summary": msg.get("summary", {}),
                    }
                else:
                    data = msg
                yield f"event: {ev_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
        except ValueError as exc:
            yield f"event: error\ndata: {json.dumps({'error': str(exc)})}\n\n"
        except Exception as exc:
            yield f"event: error\ndata: {json.dumps({'error': str(exc)})}\n\n"
        finally:
            cancel_event.set()
            _cleanup_job(job_id)

    return Response(
        stream_with_context(_generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


def _base_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "netkit"  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent


def create_app() -> Flask:
    base = _base_dir()
    app = Flask(
        __name__,
        template_folder=str(base / "templates"),
        static_folder=str(base / "static"),
    )

    @app.route("/favicon.ico")
    def favicon() -> Any:
        return send_from_directory(app.static_folder or str(base / "static"), "favicon.ico")

    @app.route("/")
    def index() -> str:
        return render_template("index.html", version=__version__)

    @app.route("/api/health", methods=["GET"])
    def health() -> Any:
        return jsonify({
            "ok": True,
            "version": __version__,
            "platform": platform.system(),
        })

    @app.route("/api/public-ip", methods=["GET"])
    @_api_handler
    def public_ip() -> Any:
        data = web_sec.get_public_ip()
        return {"ok": True, **data}

    @app.route("/api/overview", methods=["GET"])
    @_api_handler
    def overview() -> Any:
        local = win_net.get_local_interfaces_and_routes()
        ifaces = local.get("interfaces", [])
        primary_gw = None
        for iface in ifaces:
            if iface.get("status") == "Up" and iface.get("gateways"):
                primary_gw = iface["gateways"][0]
                break

        pub_ip: dict[str, Any] = {}
        try:
            pub_ip = web_sec.get_public_ip(timeout=3.0)
        except Exception as exc:
            pub_ip = {"ip": None, "error": str(exc)}

        gw_ping = win_net.icmp_ping(primary_gw, timeout_s=1.0) if primary_gw else {"ip": None, "alive": False, "rtt_ms": None}
        dns_ping = win_net.icmp_ping("1.1.1.1", timeout_s=1.0)

        return {
            "ok": True,
            "public_ip": pub_ip,
            "interfaces": ifaces,
            "gateway_ping": gw_ping,
            "dns_ping": dns_ping,
        }

    # --- IP & Subnetting Calculators ---
    @app.route("/api/calc/subnet", methods=["POST"])
    @_api_handler
    def calc_subnet() -> Any:
        body = request.get_json(silent=True) or {}
        return ip_calc.calc_ipv4_subnet(body.get("cidr", ""), body.get("mask"))

    @app.route("/api/calc/ipv6", methods=["POST"])
    @_api_handler
    def calc_ipv6() -> Any:
        body = request.get_json(silent=True) or {}
        return ip_calc.calc_ipv6_subnet(body.get("cidr", ""), body.get("new_prefix"), body.get("mac"))

    @app.route("/api/calc/vlsm", methods=["POST"])
    @_api_handler
    def calc_vlsm() -> Any:
        body = request.get_json(silent=True) or {}
        return ip_calc.calc_vlsm(body.get("cidr", ""), body.get("requirements", []))

    @app.route("/api/calc/supernet", methods=["POST"])
    @_api_handler
    def calc_supernet() -> Any:
        body = request.get_json(silent=True) or {}
        return ip_calc.calc_supernet(body.get("cidrs", []))

    @app.route("/api/calc/split", methods=["POST"])
    @_api_handler
    def calc_split() -> Any:
        body = request.get_json(silent=True) or {}
        return ip_calc.split_subnet(body.get("cidr", ""), body.get("mode", "count"), body.get("value", 4))

    @app.route("/api/calc/range", methods=["POST"])
    @_api_handler
    def calc_range() -> Any:
        body = request.get_json(silent=True) or {}
        return ip_calc.calc_ip_range(
            mode=body.get("mode", "range_to_cidr"),
            start_ip=body.get("start_ip", ""),
            end_ip=body.get("end_ip", ""),
            ip=body.get("ip", ""),
            cidr=body.get("cidr", ""),
        )

    @app.route("/api/calc/convert", methods=["POST"])
    @_api_handler
    def calc_convert() -> Any:
        body = request.get_json(silent=True) or {}
        return ip_calc.convert_ip(body.get("value", ""))

    @app.route("/api/calc/cidr-table", methods=["GET"])
    @_api_handler
    def cidr_table() -> Any:
        return {"ok": True, "rows": ip_calc.get_cidr_table()}

    @app.route("/api/calc/bandwidth", methods=["POST"])
    @_api_handler
    def calc_bw() -> Any:
        body = request.get_json(silent=True) or {}
        mode = body.get("mode", "convert")
        return ip_calc.calc_bandwidth(mode, body)

    # --- SSE Streaming Scanners & Diagnostics ---
    @app.route("/api/jobs/<job_id>/cancel", methods=["POST"])
    def cancel_job(job_id: str) -> Any:
        with _JOBS_LOCK:
            ev = _JOBS.get(job_id)
        if ev:
            ev.set()
            return jsonify({"ok": True, "cancelled": True})
        return jsonify({"ok": True, "cancelled": False})

    @app.route("/api/stream/ping-scan", methods=["GET"])
    def stream_ping() -> Response:
        target = request.args.get("target", "")
        threads = int(request.args.get("threads", 50))
        timeout = float(request.args.get("timeout", 0.5))
        enrich = request.args.get("enrich", "1") not in ("0", "false", "False")
        return _sse_response(lambda ev: scanner.stream_ping_scan(target, threads, timeout, enrich, ev))

    @app.route("/api/stream/port-scan", methods=["GET"])
    def stream_ports() -> Response:
        target = request.args.get("target", "")
        preset = request.args.get("preset", "common")
        ports = request.args.get("ports", "")
        threads = int(request.args.get("threads", 100))
        timeout = float(request.args.get("timeout", 0.6))
        banner = request.args.get("banner", "0") in ("1", "true", "True")
        return _sse_response(lambda ev: scanner.stream_port_scan(target, preset, ports, threads, timeout, banner, ev))

    @app.route("/api/stream/arp-scan", methods=["GET"])
    def stream_arp() -> Response:
        target = request.args.get("target", "")
        threads = int(request.args.get("threads", 50))
        enrich = request.args.get("enrich", "1") not in ("0", "false", "False")
        return _sse_response(lambda ev: scanner.stream_arp_scan(target, threads, enrich, ev))

    @app.route("/api/stream/game-ping", methods=["GET"])
    def stream_games() -> Response:
        category = request.args.get("category", "all")
        count = int(request.args.get("count", 4))
        timeout = float(request.args.get("timeout", 2.0))
        custom_raw = request.args.get("custom", "[]")
        try:
            custom = json.loads(custom_raw) if custom_raw else []
        except Exception:
            custom = []
        return _sse_response(lambda ev: scanner.stream_game_ping(category, count, timeout, custom, ev))

    @app.route("/api/stream/traceroute", methods=["GET"])
    def stream_trace() -> Response:
        target = request.args.get("target", "")
        max_hops = int(request.args.get("max_hops", 30))
        timeout = float(request.args.get("timeout", 1.0))
        return _sse_response(lambda ev: scanner.stream_traceroute(target, max_hops, timeout, ev))

    @app.route("/api/game-servers", methods=["GET"])
    @_api_handler
    def game_servers() -> Any:
        cats: list[str] = []
        for s in scanner.DEFAULT_GAME_SERVERS:
            if s["category"] not in cats:
                cats.append(s["category"])
        return {"ok": True, "servers": scanner.DEFAULT_GAME_SERVERS, "categories": cats}

    @app.route("/api/diag/ping-once", methods=["POST"])
    @_api_handler
    def diag_ping_once() -> Any:
        body = request.get_json(silent=True) or {}
        hosts = body.get("hosts", [])
        timeout = float(body.get("timeout", 1.0))
        return {"ok": True, "results": scanner.ping_once_batch(hosts, timeout)}

    # --- Local OS & Tools ---
    @app.route("/api/local/interfaces", methods=["GET"])
    @_api_handler
    def local_interfaces() -> Any:
        data = win_net.get_local_interfaces_and_routes()
        return {"ok": True, **data}

    @app.route("/api/local/connections", methods=["GET"])
    @_api_handler
    def local_connections() -> Any:
        conns = win_net.get_active_connections()
        return {"ok": True, "connections": conns}

    @app.route("/api/tools/wol", methods=["POST"])
    @_api_handler
    def tools_wol() -> Any:
        body = request.get_json(silent=True) or {}
        return mac_wol.send_wol(
            body.get("mac", ""),
            body.get("broadcast", "255.255.255.255"),
            body.get("port", 9),
        )

    # --- DNS, Web & Security Queries ---
    @app.route("/api/query/dns", methods=["POST"])
    @_api_handler
    def query_dns() -> Any:
        body = request.get_json(silent=True) or {}
        return dns_wire.dns_lookup(
            body.get("domain", ""),
            body.get("record_type", "A"),
            body.get("server", "1.1.1.1"),
            float(body.get("timeout", 3.0)),
        )

    @app.route("/api/query/dns-propagation", methods=["POST"])
    @_api_handler
    def query_dns_prop() -> Any:
        body = request.get_json(silent=True) or {}
        return dns_wire.dns_propagation(body.get("domain", ""), body.get("record_type", "A"))

    @app.route("/api/query/email-security", methods=["POST"])
    @_api_handler
    def query_email_sec() -> Any:
        body = request.get_json(silent=True) or {}
        return dns_wire.audit_email_security(body.get("domain", ""), body.get("dkim_selector", "default"))

    @app.route("/api/query/ssl", methods=["POST"])
    @_api_handler
    def query_ssl() -> Any:
        body = request.get_json(silent=True) or {}
        return web_sec.inspect_ssl(body.get("hostname", ""), int(body.get("port", 443)))

    @app.route("/api/query/http", methods=["POST"])
    @_api_handler
    def query_http() -> Any:
        body = request.get_json(silent=True) or {}
        return web_sec.inspect_http(
            body.get("url", ""),
            body.get("method", "GET"),
            bool(body.get("follow_redirects", True)),
        )

    @app.route("/api/query/whois", methods=["POST"])
    @_api_handler
    def query_whois() -> Any:
        body = request.get_json(silent=True) or {}
        return web_sec.whois_and_geo(body.get("query", ""))

    @app.route("/api/query/mac", methods=["POST"])
    @_api_handler
    def query_mac() -> Any:
        body = request.get_json(silent=True) or {}
        return mac_wol.lookup_mac(body.get("mac", ""), bool(body.get("online", False)))

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5050, threaded=True)
