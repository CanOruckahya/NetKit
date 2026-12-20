/* NetKit Overview, Scanners, Local & Diagnostics Tools */
(function () {
  'use strict';

  var U = window.NetKitUtils;
  var esc = U.escapeHtml;
  var t = function (k, p) { return window.I18N.t(k, p); };

  /* 1. Network Overview Dashboard */
  function renderDashboard(container, ctx) {
    container.innerHTML =
      '<div class="toolbar-row" style="justify-content:space-between">' +
        '<span class="muted" style="font-size:12.5px">' + esc(t('s_dashboard')) + '</span>' +
        '<button id="dash-refresh" class="btn btn-sm" type="button">' + esc(t('refresh')) + '</button>' +
      '</div>' +
      '<div id="dash-kpis" class="kpi-strip"><div class="kpi-card"><span class="spinner"></span> ' + esc(t('loading')) + '</div></div>' +
      '<div class="card">' +
        '<div class="card-header"><h3 class="card-title">' + esc(t('quick_jumps')) + '</h3></div>' +
        '<div class="grid-4" id="dash-jumps"></div>' +
      '</div>';

    var jumps = [
      { id: 'subnet', title: t('t_subnet'), desc: 'CIDR & 32-bit map' },
      { id: 'ping-scan', title: t('t_ping_scan'), desc: 'LAN ICMP sweep' },
      { id: 'port-scan', title: t('t_port_scan'), desc: 'TCP ports & banners' },
      { id: 'ping-monitor', title: t('t_ping_monitor'), desc: 'Live RTT chart' },
      { id: 'dns', title: t('t_dns'), desc: 'Direct UDP/TCP DNS' },
      { id: 'ssl', title: t('t_ssl'), desc: 'Cert & TLS audit' },
      { id: 'http', title: t('t_http'), desc: 'Security headers A+..F' },
      { id: 'whois', title: t('t_whois'), desc: 'GeoIP & RDAP/WHOIS' }
    ];

    var jumpsEl = document.getElementById('dash-jumps');
    jumpsEl.innerHTML = jumps.map(function (j) {
      return '<button type="button" class="jump-card" data-jump="' + esc(j.id) + '">' +
        '<span class="jump-card-title">' + esc(j.title) + '</span>' +
        '<span class="jump-card-desc">' + esc(j.desc) + '</span>' +
      '</button>';
    }).join('');

    jumpsEl.querySelectorAll('[data-jump]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        if (ctx && ctx.navigate) ctx.navigate(btn.dataset.jump);
      });
    });

    async function load() {
      var kpisEl = document.getElementById('dash-kpis');
      try {
        var res = await U.apiJson('/api/overview');
        var pub = res.public_ip || {};
        var ifaces = res.interfaces || [];
        var primary = ifaces.find(function (i) { return (i.ipv4 || []).length > 0; }) || ifaces[0];
        var gw = res.gateway_ping || {};
        var dns = res.dns_ping || {};

        var primaryIp = primary && primary.ipv4 && primary.ipv4[0] ? (primary.ipv4[0].ip + '/' + primary.ipv4[0].prefix) : '—';
        var gwPill = gw.alive ? '<span class="pill pill-emerald">' + esc(gw.rtt_ms) + ' ms</span>' : '<span class="pill pill-rose">' + esc(t('offline')) + '</span>';
        var dnsPill = dns.alive ? '<span class="pill pill-emerald">' + esc(dns.rtt_ms) + ' ms</span>' : '<span class="pill pill-rose">' + esc(t('offline')) + '</span>';

        kpisEl.innerHTML =
          '<div class="kpi-card">' +
            '<div class="kpi-label">' + esc(t('public_ip')) + '</div>' +
            '<div class="kpi-value mono" style="font-size:17px">' + esc(pub.ip || '—') + '</div>' +
            '<div class="kpi-sub">' + esc([pub.isp || pub.org, pub.asn, pub.city, pub.country].filter(Boolean).join(' · ') || '—') + '</div>' +
          '</div>' +
          '<div class="kpi-card">' +
            '<div class="kpi-label">' + esc(t('local_nic')) + '</div>' +
            '<div class="kpi-value mono" style="font-size:17px">' + esc(primaryIp) + '</div>' +
            '<div class="kpi-sub">' + esc(primary ? (primary.name + (primary.mac ? ' · ' + primary.mac : '')) : t('no_nic')) + '</div>' +
          '</div>' +
          '<div class="kpi-card">' +
            '<div class="kpi-label">' + esc(t('gateway_ping')) + '</div>' +
            '<div class="kpi-value mono" style="font-size:16px">' + esc(gw.ip || '—') + '</div>' +
            '<div class="kpi-sub" style="margin-top:5px">' + gwPill + '</div>' +
          '</div>' +
          '<div class="kpi-card">' +
            '<div class="kpi-label">' + esc(t('dns_ping')) + '</div>' +
            '<div class="kpi-value mono" style="font-size:16px">' + esc(dns.ip || '1.1.1.1') + '</div>' +
            '<div class="kpi-sub" style="margin-top:5px">' + dnsPill + '</div>' +
          '</div>';
      } catch (err) {
        kpisEl.innerHTML = '<div class="kpi-card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('dash-refresh').addEventListener('click', load);
    load();
  }

  function renderVendorCell(r) {
    if (!r.vendor && !r.is_randomized_mac) return '<span class="muted">—</span>';
    if (r.is_randomized_mac) {
      return '<span class="pill pill-neutral" title="' + esc(r.vendor || '') + '">' + esc(t('private_mac')) + '</span>';
    }
    return '<span>' + esc(r.vendor) + '</span>';
  }

  function renderDeviceCell(r) {
    var parts = [];
    if (r.device_type) {
      var cls = 'pill-neutral';
      if (r.is_self_hosted || r.device_type === 'Self-Hosted') cls = 'pill-emerald';
      else if (r.device_type === 'Router / Gateway' || r.device_type === 'NAS / Storage') cls = 'pill-indigo';
      else if (r.device_type === 'This PC' || r.device_type === 'Printer') cls = 'pill-amber';
      parts.push('<span class="pill ' + cls + '">' + esc(r.device_type) + '</span>');
    }
    if (r.os_hint && r.device_type !== 'This PC') {
      parts.push('<span class="muted" style="font-size:11px;margin-left:4px">' + esc(r.os_hint) + '</span>');
    }
    var services = r.services || [];
    if (services.length) {
      var svcHtml = services.slice(0, 6).map(function (s) {
        var label = esc(s.name + ' :' + s.port);
        var scls = s.self_hosted ? 'pill-emerald' : 'pill-neutral';
        if (s.url) {
          return '<a href="' + esc(s.url) + '" target="_blank" rel="noopener noreferrer" class="pill ' + scls + '" style="text-decoration:none;font-size:10.5px">' + label + ' ↗</a>';
        }
        return '<span class="pill ' + scls + '" style="font-size:10.5px">' + label + '</span>';
      }).join(' ');
      parts.push('<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:4px">' + svcHtml + '</div>');
    }
    return parts.length ? parts.join('') : '<span class="muted">—</span>';
  }

  function matchesHostQuery(r, q) {
    if (!q) return true;
    var svcs = (r.services || []).map(function (s) { return s.name + ' ' + s.port; }).join(' ');
    var hay = [r.ip, r.mac, r.vendor, r.hostname, r.device_type, r.os_hint, svcs].filter(Boolean).join(' ').toLowerCase();
    return hay.indexOf(q) !== -1;
  }

  /* 2. Ping Scanner (SSE) */
  function renderPingScan(container, ctx) {
    var initVal = (ctx && ctx.prefill) || '192.168.1.0/24';
    var stream = null;
    var results = [];
    var totalCount = 0;
    var activeCount = 0;
    var selfHostedCount = 0;

    function stopStream() {
      if (stream) { stream.cancel(); stream = null; }
      var startBtn = document.getElementById('ps-start');
      var stopBtn = document.getElementById('ps-stop');
      if (startBtn) startBtn.disabled = false;
      if (stopBtn) stopBtn.disabled = true;
    }
    if (ctx && ctx.registerCleanup) ctx.registerCleanup(stopStream);

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="ps-target" class="input mono input-grow" value="' + esc(initVal) + '" placeholder="' + esc(t('target_cidr')) + '">' +
          '<button id="ps-start" class="btn btn-primary" type="button">' + esc(t('start')) + '</button>' +
          '<button id="ps-stop" class="btn btn-danger" type="button" disabled>' + esc(t('stop')) + '</button>' +
          '<button id="ps-opts-btn" class="btn" type="button">' + U.svgIcon('sliders', 14) + ' ' + esc(t('options')) + '</button>' +
        '</div>' +
        '<div id="ps-opts" class="options-bar hidden">' +
          '<div class="field"><label class="field-label">' + esc(t('threads')) + ': <span id="ps-th-val" class="mono">50</span></label>' +
            '<input id="ps-threads" type="range" min="10" max="128" value="50"></div>' +
          '<div class="field"><label class="field-label">' + esc(t('timeout_s')) + ': <span id="ps-to-val" class="mono">0.5</span></label>' +
            '<input id="ps-timeout" type="range" min="0.2" max="3.0" step="0.1" value="0.5"></div>' +
          '<label class="checkbox-label"><input id="ps-enrich" type="checkbox" checked> ' + esc(t('detect_devices')) + '</label>' +
          '<label class="checkbox-label"><input id="ps-active-only" type="checkbox" checked> ' + esc(t('active_only')) + '</label>' +
          '<label class="checkbox-label"><input id="ps-self-only" type="checkbox"> ' + esc(t('self_hosted_only')) + '</label>' +
        '</div>' +
      '</div>' +
      '<div class="kpi-strip">' +
        '<div class="kpi-card"><div class="kpi-label">' + esc(t('total')) + '</div><div id="ps-k-total" class="kpi-value mono">0</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">' + esc(t('active')) + '</div><div id="ps-k-active" class="kpi-value mono" style="color:var(--emerald)">0</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">' + esc(t('self_hosted')) + '</div><div id="ps-k-sh" class="kpi-value mono" style="color:var(--accent)">0</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">' + esc(t('offline')) + '</div><div id="ps-k-off" class="kpi-value mono">0</div></div>' +
      '</div>' +
      '<div class="progress-track"><div id="ps-prog" class="progress-fill"></div></div>' +
      '<div class="card">' +
        '<div class="card-header" style="flex-wrap:wrap;gap:8px">' +
          '<h3 class="card-title" id="ps-status-label">' + esc(t('no_data')) + '</h3>' +
          '<div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">' +
            '<input id="ps-filter" class="input input-sm" style="width:210px" placeholder="' + esc(t('filter_hosts')) + '">' +
            '<button id="ps-copy-ips" class="btn btn-sm" type="button">' + esc(t('copy_all')) + '</button>' +
            '<button id="ps-csv" class="btn btn-sm" type="button">' + esc(t('export_csv')) + '</button>' +
            '<button id="ps-json" class="btn btn-sm" type="button">' + esc(t('export_json')) + '</button>' +
          '</div>' +
        '</div>' +
        '<div class="table-wrap"><table><thead><tr><th>IP</th><th>' + esc(t('status')) + '</th><th>RTT / TTL</th><th>MAC</th><th>' + esc(t('vendor')) + '</th><th>' + esc(t('device_services')) + '</th><th>Hostname</th></tr></thead>' +
        '<tbody id="ps-tbody"></tbody></table></div>' +
      '</div>';

    var thEl = document.getElementById('ps-threads');
    var toEl = document.getElementById('ps-timeout');
    var enrichEl = document.getElementById('ps-enrich');
    var activeOnlyEl = document.getElementById('ps-active-only');
    var selfOnlyEl = document.getElementById('ps-self-only');
    var filterEl = document.getElementById('ps-filter');
    var tbody = document.getElementById('ps-tbody');

    thEl.addEventListener('input', function () { document.getElementById('ps-th-val').textContent = thEl.value; });
    toEl.addEventListener('input', function () { document.getElementById('ps-to-val').textContent = toEl.value; });
    document.getElementById('ps-opts-btn').addEventListener('click', function () {
      document.getElementById('ps-opts').classList.toggle('hidden');
    });

    function redrawTable() {
      var only = activeOnlyEl.checked;
      var shOnly = selfOnlyEl.checked;
      var q = filterEl.value.trim().toLowerCase();
      var filtered = results.filter(function (r) {
        if (only && !r.alive) return false;
        if (shOnly && !r.is_self_hosted) return false;
        return matchesHostQuery(r, q);
      });
      tbody.innerHTML = filtered.map(function (r) {
        var pill = r.alive ? '<span class="pill pill-emerald">' + esc(t('active')) + '</span>' : '<span class="pill pill-neutral">' + esc(t('offline')) + '</span>';
        var rttText = r.rtt_ms !== null && r.rtt_ms !== undefined ? esc(r.rtt_ms) + ' ms' : '—';
        var ttlText = r.ttl !== null && r.ttl !== undefined ? ' <span class="muted">(' + esc(r.ttl) + ')</span>' : '';
        return '<tr>' +
          '<td class="mono"><strong>' + esc(r.ip) + '</strong></td>' +
          '<td>' + pill + '</td>' +
          '<td class="mono">' + rttText + ttlText + '</td>' +
          '<td class="mono" style="white-space:nowrap">' + esc(r.mac || '—') + '</td>' +
          '<td>' + renderVendorCell(r) + '</td>' +
          '<td style="min-width:170px">' + renderDeviceCell(r) + '</td>' +
          '<td class="mono">' + esc(r.hostname || '—') + '</td>' +
        '</tr>';
      }).join('');
    }
    activeOnlyEl.addEventListener('change', redrawTable);
    selfOnlyEl.addEventListener('change', redrawTable);
    filterEl.addEventListener('input', redrawTable);

    function start() {
      stopStream();
      var target = document.getElementById('ps-target').value.trim();
      if (!target) return;
      results = [];
      totalCount = 0;
      activeCount = 0;
      selfHostedCount = 0;
      tbody.innerHTML = '';
      document.getElementById('ps-k-total').textContent = '0';
      document.getElementById('ps-k-active').textContent = '0';
      document.getElementById('ps-k-sh').textContent = '0';
      document.getElementById('ps-k-off').textContent = '0';
      document.getElementById('ps-prog').style.width = '0%';
      document.getElementById('ps-start').disabled = true;
      document.getElementById('ps-stop').disabled = false;
      document.getElementById('ps-status-label').textContent = t('running');

      var url = '/api/stream/ping-scan?target=' + encodeURIComponent(target) +
        '&threads=' + encodeURIComponent(thEl.value) +
        '&timeout=' + encodeURIComponent(toEl.value) +
        '&enrich=' + (enrichEl.checked ? '1' : '0');

      stream = U.createStreamJob(url, {
        onStart: function (p) {
          totalCount = p.total || 0;
          document.getElementById('ps-k-total').textContent = String(totalCount);
        },
        onItem: function (item) {
          results.push(item);
          if (item.alive) {
            activeCount++;
            if (item.is_self_hosted) selfHostedCount++;
          }
          var done = results.length;
          var tot = item.total || totalCount || done;
          document.getElementById('ps-k-total').textContent = String(tot);
          document.getElementById('ps-k-active').textContent = String(activeCount);
          document.getElementById('ps-k-sh').textContent = String(selfHostedCount);
          document.getElementById('ps-k-off').textContent = String(done - activeCount);
          document.getElementById('ps-prog').style.width = Math.min(100, Math.round((done / Math.max(1, tot)) * 100)) + '%';
          redrawTable();
        },
        onDone: function () {
          stopStream();
          document.getElementById('ps-prog').style.width = '100%';
          document.getElementById('ps-status-label').textContent = t('done') + ' (' + activeCount + '/' + results.length + ')';
        },
        onError: function (msg) {
          stopStream();
          document.getElementById('ps-status-label').textContent = t('error_prefix') + msg;
          U.showToast(msg, 'error');
        }
      });
    }

    document.getElementById('ps-start').addEventListener('click', start);
    document.getElementById('ps-stop').addEventListener('click', function () {
      stopStream();
      document.getElementById('ps-status-label').textContent = t('cancelled');
    });
    document.getElementById('ps-target').addEventListener('keydown', function (e) { if (e.key === 'Enter') start(); });
    document.getElementById('ps-copy-ips').addEventListener('click', function () {
      U.copyText(results.filter(function (r) { return r.alive; }).map(function (r) {
        return [r.ip, r.mac || '', r.vendor || '', r.device_type || '', r.hostname || ''].join('\t');
      }).join('\n'));
    });
    document.getElementById('ps-csv').addEventListener('click', function () {
      U.exportCsv('ping_scan.csv', ['IP', 'Alive', 'RTT_ms', 'TTL', 'MAC', 'Vendor', 'DeviceType', 'SelfHosted', 'Services', 'Hostname'],
        results.map(function (r) {
          var svcs = (r.services || []).map(function (s) { return s.name + ':' + s.port; }).join('; ');
          return [r.ip, r.alive, r.rtt_ms, r.ttl, r.mac || '', r.vendor || '', r.device_type || '', r.is_self_hosted ? 'true' : 'false', svcs, r.hostname || ''];
        }));
    });
    document.getElementById('ps-json').addEventListener('click', function () {
      U.exportJson('ping_scan.json', results);
    });
  }

  /* 3. Port Scanner (SSE) */
  function renderPortScan(container, ctx) {
    var initVal = (ctx && ctx.prefill) || '127.0.0.1';
    var preset = 'common';
    var stream = null;
    var items = [];

    function stopStream() {
      if (stream) { stream.cancel(); stream = null; }
      var sb = document.getElementById('pt-start');
      var st = document.getElementById('pt-stop');
      if (sb) sb.disabled = false;
      if (st) st.disabled = true;
    }
    if (ctx && ctx.registerCleanup) ctx.registerCleanup(stopStream);

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="pt-target" class="input mono input-grow" value="' + esc(initVal) + '" placeholder="' + esc(t('target_host')) + '">' +
          '<button id="pt-start" class="btn btn-primary" type="button">' + esc(t('start')) + '</button>' +
          '<button id="pt-stop" class="btn btn-danger" type="button" disabled>' + esc(t('stop')) + '</button>' +
          '<button id="pt-opts-btn" class="btn" type="button">' + U.svgIcon('sliders', 14) + ' ' + esc(t('options')) + '</button>' +
        '</div>' +
        '<div class="chips-row">' +
          '<span class="muted" style="font-size:11.5px">' + esc(t('preset')) + ':</span>' +
          ['common', 'web', 'database', 'top100', 'custom'].map(function (p) {
            return '<button type="button" class="chip pt-preset' + (p === preset ? ' active' : '') + '" data-preset="' + p + '">' + p + '</button>';
          }).join('') +
        '</div>' +
        '<div id="pt-opts" class="options-bar hidden">' +
          '<div class="field" style="flex:1;min-width:200px"><label class="field-label">' + esc(t('custom_ports')) + '</label>' +
            '<input id="pt-custom" class="input mono input-sm" value="22,80,443,3389,8080"></div>' +
          '<div class="field"><label class="field-label">' + esc(t('threads')) + '</label>' +
            '<input id="pt-threads" class="input mono input-sm" type="number" min="1" max="200" value="100" style="width:85px"></div>' +
          '<div class="field"><label class="field-label">' + esc(t('timeout_s')) + '</label>' +
            '<input id="pt-timeout" class="input mono input-sm" type="number" step="0.1" min="0.1" max="5" value="0.6" style="width:85px"></div>' +
          '<label class="checkbox-label"><input id="pt-banner" type="checkbox"> ' + esc(t('banner_grab')) + '</label>' +
        '</div>' +
      '</div>' +
      '<div class="progress-track"><div id="pt-prog" class="progress-fill"></div></div>' +
      '<div class="card">' +
        '<div class="card-header">' +
          '<h3 class="card-title" id="pt-status">' + esc(t('no_data')) + '</h3>' +
          '<div style="display:flex;gap:6px">' +
            '<button id="pt-csv" class="btn btn-sm" type="button">' + esc(t('export_csv')) + '</button>' +
            '<button id="pt-json" class="btn btn-sm" type="button">' + esc(t('export_json')) + '</button>' +
          '</div>' +
        '</div>' +
        '<div class="table-wrap"><table><thead><tr><th>Port</th><th>State</th><th>Service</th><th>RTT</th><th>Banner</th></tr></thead>' +
        '<tbody id="pt-tbody"></tbody></table></div>' +
      '</div>';

    document.getElementById('pt-opts-btn').addEventListener('click', function () {
      document.getElementById('pt-opts').classList.toggle('hidden');
    });

    container.querySelectorAll('.pt-preset').forEach(function (btn) {
      btn.addEventListener('click', function () {
        container.querySelectorAll('.pt-preset').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        preset = btn.dataset.preset;
        if (preset === 'custom') document.getElementById('pt-opts').classList.remove('hidden');
      });
    });

    function start() {
      stopStream();
      var target = document.getElementById('pt-target').value.trim();
      if (!target) return;
      items = [];
      var tbody = document.getElementById('pt-tbody');
      tbody.innerHTML = '';
      document.getElementById('pt-prog').style.width = '0%';
      document.getElementById('pt-start').disabled = true;
      document.getElementById('pt-stop').disabled = false;
      document.getElementById('pt-status').textContent = t('running');

      var url = '/api/stream/port-scan?target=' + encodeURIComponent(target) +
        '&preset=' + encodeURIComponent(preset) +
        '&ports=' + encodeURIComponent(document.getElementById('pt-custom').value.trim()) +
        '&threads=' + encodeURIComponent(document.getElementById('pt-threads').value) +
        '&timeout=' + encodeURIComponent(document.getElementById('pt-timeout').value) +
        '&banner=' + (document.getElementById('pt-banner').checked ? '1' : '0');

      stream = U.createStreamJob(url, {
        onItem: function (it) {
          var pct = it.total ? Math.round((it.index / it.total) * 100) : 0;
          document.getElementById('pt-prog').style.width = Math.min(100, pct) + '%';
          if (it.state === 'open') {
            items.push(it);
            var tr = document.createElement('tr');
            tr.innerHTML =
              '<td class="mono"><strong>' + esc(it.port) + '</strong></td>' +
              '<td><span class="pill pill-emerald">OPEN</span></td>' +
              '<td>' + esc(it.service || '—') + '</td>' +
              '<td class="mono">' + (it.rtt_ms !== null && it.rtt_ms !== undefined ? esc(it.rtt_ms) + ' ms' : '—') + '</td>' +
              '<td class="mono" style="max-width:340px;word-break:break-word">' + esc(it.banner || '—') + '</td>';
            tbody.appendChild(tr);
            document.getElementById('pt-status').textContent = t('open_ports') + ': ' + items.length;
          }
        },
        onDone: function () {
          stopStream();
          document.getElementById('pt-prog').style.width = '100%';
          document.getElementById('pt-status').textContent = t('done') + ' — ' + t('open_ports') + ': ' + items.length;
        },
        onError: function (msg) {
          stopStream();
          document.getElementById('pt-status').textContent = t('error_prefix') + msg;
          U.showToast(msg, 'error');
        }
      });
    }

    document.getElementById('pt-start').addEventListener('click', start);
    document.getElementById('pt-stop').addEventListener('click', function () {
      stopStream();
      document.getElementById('pt-status').textContent = t('cancelled');
    });
    document.getElementById('pt-target').addEventListener('keydown', function (e) { if (e.key === 'Enter') start(); });
    document.getElementById('pt-csv').addEventListener('click', function () {
      U.exportCsv('port_scan.csv', ['Port', 'State', 'Service', 'RTT_ms', 'Banner'],
        items.map(function (i) { return [i.port, i.state, i.service, i.rtt_ms, i.banner]; }));
    });
    document.getElementById('pt-json').addEventListener('click', function () {
      U.exportJson('port_scan.json', items);
    });
  }

  /* 4. ARP Scanner (SSE) */
  function renderArpScan(container, ctx) {
    var stream = null;
    var rows = [];

    function stopStream() {
      if (stream) { stream.cancel(); stream = null; }
      var sb = document.getElementById('arp-start');
      var st = document.getElementById('arp-stop');
      if (sb) sb.disabled = false;
      if (st) st.disabled = true;
    }
    if (ctx && ctx.registerCleanup) ctx.registerCleanup(stopStream);

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="arp-target" class="input mono input-grow" placeholder="' + esc(t('auto_detect_lan')) + '">' +
          '<button id="arp-start" class="btn btn-primary" type="button">' + esc(t('start')) + '</button>' +
          '<button id="arp-stop" class="btn btn-danger" type="button" disabled>' + esc(t('stop')) + '</button>' +
        '</div>' +
        '<div class="chips-row" style="justify-content:flex-start">' +
          '<label class="checkbox-label"><input id="arp-enrich" type="checkbox" checked> ' + esc(t('detect_devices')) + '</label>' +
          '<label class="checkbox-label"><input id="arp-self-only" type="checkbox"> ' + esc(t('self_hosted_only')) + '</label>' +
        '</div>' +
      '</div>' +
      '<div class="progress-track"><div id="arp-prog" class="progress-fill"></div></div>' +
      '<div class="card">' +
        '<div class="card-header" style="flex-wrap:wrap;gap:8px">' +
          '<h3 class="card-title" id="arp-status">' + esc(t('no_data')) + '</h3>' +
          '<div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">' +
            '<input id="arp-filter" class="input input-sm" style="width:210px" placeholder="' + esc(t('filter_hosts')) + '">' +
            '<button id="arp-csv" class="btn btn-sm" type="button">' + esc(t('export_csv')) + '</button>' +
            '<button id="arp-json" class="btn btn-sm" type="button">' + esc(t('export_json')) + '</button>' +
          '</div>' +
        '</div>' +
        '<div class="table-wrap"><table><thead><tr><th>IP</th><th>MAC</th><th>' + esc(t('vendor')) + '</th><th>' + esc(t('device_services')) + '</th><th>Hostname</th></tr></thead>' +
        '<tbody id="arp-tbody"></tbody></table></div>' +
      '</div>';

    var enrichEl = document.getElementById('arp-enrich');
    var shOnlyEl = document.getElementById('arp-self-only');
    var filterEl = document.getElementById('arp-filter');
    var tbody = document.getElementById('arp-tbody');

    function redraw() {
      var shOnly = shOnlyEl.checked;
      var q = filterEl.value.trim().toLowerCase();
      var list = rows.filter(function (r) {
        if (shOnly && !r.is_self_hosted) return false;
        return matchesHostQuery(r, q);
      });
      tbody.innerHTML = list.map(function (it) {
        return '<tr>' +
          '<td class="mono"><strong>' + esc(it.ip) + '</strong></td>' +
          '<td class="mono" style="white-space:nowrap">' + esc(it.mac || '—') + '</td>' +
          '<td>' + renderVendorCell(it) + '</td>' +
          '<td style="min-width:170px">' + renderDeviceCell(it) + '</td>' +
          '<td class="mono">' + esc(it.hostname || '—') + '</td>' +
        '</tr>';
      }).join('');
    }
    shOnlyEl.addEventListener('change', redraw);
    filterEl.addEventListener('input', redraw);

    function start() {
      stopStream();
      rows = [];
      tbody.innerHTML = '';
      document.getElementById('arp-prog').style.width = '0%';
      document.getElementById('arp-start').disabled = true;
      document.getElementById('arp-stop').disabled = false;
      document.getElementById('arp-status').textContent = t('running');

      var target = document.getElementById('arp-target').value.trim();
      var url = '/api/stream/arp-scan?threads=50&enrich=' + (enrichEl.checked ? '1' : '0') +
        (target ? '&target=' + encodeURIComponent(target) : '');

      stream = U.createStreamJob(url, {
        onItem: function (it) {
          var pct = it.total ? Math.round((it.index / it.total) * 100) : 0;
          document.getElementById('arp-prog').style.width = Math.min(100, pct) + '%';
          if (it.alive || it.mac) {
            rows.push(it);
            redraw();
            document.getElementById('arp-status').textContent = t('active') + ': ' + rows.length;
          }
        },
        onDone: function () {
          stopStream();
          document.getElementById('arp-prog').style.width = '100%';
          document.getElementById('arp-status').textContent = t('done') + ' (' + rows.length + ')';
        },
        onError: function (msg) {
          stopStream();
          document.getElementById('arp-status').textContent = t('error_prefix') + msg;
          U.showToast(msg, 'error');
        }
      });
    }

    document.getElementById('arp-start').addEventListener('click', start);
    document.getElementById('arp-stop').addEventListener('click', function () {
      stopStream();
      document.getElementById('arp-status').textContent = t('cancelled');
    });
    document.getElementById('arp-csv').addEventListener('click', function () {
      U.exportCsv('arp_scan.csv', ['IP', 'MAC', 'Vendor', 'DeviceType', 'SelfHosted', 'Services', 'Hostname'],
        rows.map(function (r) {
          var svcs = (r.services || []).map(function (s) { return s.name + ':' + s.port; }).join('; ');
          return [r.ip, r.mac, r.vendor, r.device_type || '', r.is_self_hosted ? 'true' : 'false', svcs, r.hostname || ''];
        }));
    });
    document.getElementById('arp-json').addEventListener('click', function () {
      U.exportJson('arp_scan.json', rows);
    });
  }

  /* 5. Local Interfaces & Routes */
  function renderInterfaces(container) {
    container.innerHTML =
      '<div class="toolbar-row" style="justify-content:space-between">' +
        '<input id="if-filter" class="input" style="max-width:320px" placeholder="' + esc(t('search_placeholder')) + '">' +
        '<button id="if-refresh" class="btn btn-primary btn-sm" type="button">' + esc(t('refresh')) + '</button>' +
      '</div>' +
      '<div id="if-cards" class="grid-2"></div>' +
      '<div class="card">' +
        '<div class="card-header"><h3 class="card-title">IPv4 Routing Table</h3></div>' +
        '<div class="table-wrap"><table><thead><tr><th>Destination</th><th>Netmask</th><th>Gateway</th><th>IF Index</th><th>Metric</th><th>Proto</th></tr></thead>' +
        '<tbody id="rt-tbody"></tbody></table></div>' +
      '</div>';

    var data = { interfaces: [], routes: [] };
    var filterEl = document.getElementById('if-filter');

    function draw() {
      var q = filterEl.value.trim().toLowerCase();
      var cardsEl = document.getElementById('if-cards');
      cardsEl.innerHTML = (data.interfaces || []).map(function (nic) {
        var v4 = (nic.ipv4 || []).map(function (x) { return x.ip + '/' + x.prefix; }).join(', ') || '—';
        var v6 = (nic.ipv6 || []).map(function (x) { return typeof x === 'string' ? x : (x.ip + '/' + x.prefix); }).join(', ') || '—';
        var pill = String(nic.status || '').toLowerCase().indexOf('up') !== -1 || nic.status === 'Connected'
          ? '<span class="pill pill-emerald">' + esc(nic.status) + '</span>'
          : '<span class="pill pill-neutral">' + esc(nic.status || '—') + '</span>';
        return '<div class="card">' +
          '<div class="card-header"><div><h3 class="card-title">' + esc(nic.name) + '</h3><div class="muted" style="font-size:11.5px">' + esc(nic.description || '') + '</div></div>' + pill + '</div>' +
          U.renderKvGrid([
            { label: 'IPv4', value: v4 },
            { label: 'IPv6', value: v6 },
            { label: 'MAC', value: nic.mac || '—' },
            { label: 'MTU', value: nic.mtu ? String(nic.mtu) : '—' },
            { label: 'Gateway', value: (nic.gateways || []).join(', ') || '—' },
            { label: 'DNS', value: (nic.dns_servers || []).join(', ') || '—' }
          ]) +
        '</div>';
      }).join('');
      U.bindCopyButtons(cardsEl);

      var routes = (data.routes || []).filter(function (rt) {
        if (!q) return true;
        return (rt.destination || '').toLowerCase().indexOf(q) !== -1 ||
               (rt.gateway || '').toLowerCase().indexOf(q) !== -1 ||
               (rt.netmask || '').toLowerCase().indexOf(q) !== -1;
      });
      document.getElementById('rt-tbody').innerHTML = routes.map(function (rt) {
        return '<tr>' +
          '<td class="mono">' + esc(rt.destination) + '</td>' +
          '<td class="mono">' + esc(rt.netmask) + '</td>' +
          '<td class="mono">' + esc(rt.gateway) + '</td>' +
          '<td class="mono">' + esc(rt.interface_index) + '</td>' +
          '<td class="mono">' + esc(rt.metric) + '</td>' +
          '<td>' + esc(rt.proto || '—') + '</td>' +
        '</tr>';
      }).join('');
    }

    async function load() {
      try {
        data = await U.apiJson('/api/local/interfaces');
        draw();
      } catch (err) {
        U.showToast(err.message, 'error');
      }
    }

    filterEl.addEventListener('input', draw);
    document.getElementById('if-refresh').addEventListener('click', load);
    load();
  }

  /* 6. Active Ports & Connections */
  function renderConnections(container) {
    var protoFilter = 'ALL';
    var rows = [];

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="con-search" class="input input-grow" placeholder="' + esc(t('search_placeholder')) + ' (port, IP, process...)">' +
          '<div class="segmented-pill">' +
            '<button type="button" class="seg-btn active con-proto" data-proto="ALL">ALL</button>' +
            '<button type="button" class="seg-btn con-proto" data-proto="TCP">TCP</button>' +
            '<button type="button" class="seg-btn con-proto" data-proto="UDP">UDP</button>' +
          '</div>' +
          '<label class="checkbox-label"><input id="con-listen" type="checkbox"> ' + esc(t('listening_only')) + '</label>' +
          '<button id="con-refresh" class="btn btn-primary btn-sm" type="button">' + esc(t('refresh')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="table-wrap"><table><thead><tr>' +
        '<th>Proto</th><th>Local</th><th>Remote</th><th>State</th><th>PID</th><th>Process</th>' +
      '</tr></thead><tbody id="con-tbody"></tbody></table></div>';

    var searchEl = document.getElementById('con-search');
    var listenEl = document.getElementById('con-listen');
    var tbody = document.getElementById('con-tbody');

    function draw() {
      var q = searchEl.value.trim().toLowerCase();
      var listen = listenEl.checked;
      var filtered = rows.filter(function (c) {
        if (protoFilter !== 'ALL' && String(c.proto).toUpperCase() !== protoFilter) return false;
        if (listen && String(c.state || '').toUpperCase().indexOf('LISTEN') === -1) return false;
        if (q) {
          var hay = [c.proto, c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.state, c.pid, c.process].join(' ').toLowerCase();
          if (hay.indexOf(q) === -1) return false;
        }
        return true;
      });
      tbody.innerHTML = filtered.map(function (c) {
        var st = String(c.state || '—');
        var pillCls = st.toUpperCase().indexOf('LISTEN') !== -1 ? 'pill-emerald' : (st.toUpperCase().indexOf('ESTAB') !== -1 ? 'pill-indigo' : 'pill-neutral');
        return '<tr>' +
          '<td class="mono"><strong>' + esc(c.proto) + '</strong></td>' +
          '<td class="mono">' + esc(c.local_ip) + ':' + esc(c.local_port) + '</td>' +
          '<td class="mono">' + esc(c.remote_ip || '*') + ':' + esc(c.remote_port || '*') + '</td>' +
          '<td><span class="pill ' + pillCls + '">' + esc(st) + '</span></td>' +
          '<td class="mono">' + esc(c.pid) + '</td>' +
          '<td>' + esc(c.process || '—') + '</td>' +
        '</tr>';
      }).join('');
    }

    async function load() {
      try {
        var res = await U.apiJson('/api/local/connections');
        rows = res.connections || [];
        draw();
      } catch (err) {
        U.showToast(err.message, 'error');
      }
    }

    container.querySelectorAll('.con-proto').forEach(function (btn) {
      btn.addEventListener('click', function () {
        container.querySelectorAll('.con-proto').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        protoFilter = btn.dataset.proto;
        draw();
      });
    });
    searchEl.addEventListener('input', draw);
    listenEl.addEventListener('change', draw);
    document.getElementById('con-refresh').addEventListener('click', load);
    load();
  }

  /* 7. Wake-on-LAN */
  function renderWol(container, ctx) {
    var LS_KEY = 'netkit_wol_devices';
    var initMac = (ctx && ctx.prefill) || '';

    function getSaved() {
      try { return JSON.parse(localStorage.getItem(LS_KEY) || '[]'); } catch (e) { return []; }
    }
    function setSaved(list) {
      try { localStorage.setItem(LS_KEY, JSON.stringify(list)); } catch (e) {}
    }

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<div class="field" style="flex:2;min-width:190px"><label class="field-label">' + esc(t('mac_address')) + '</label>' +
            '<input id="wol-mac" class="input mono" value="' + esc(initMac) + '" placeholder="AA:BB:CC:DD:EE:FF"></div>' +
          '<div class="field" style="flex:1;min-width:140px"><label class="field-label">' + esc(t('broadcast_ip')) + '</label>' +
            '<input id="wol-bcast" class="input mono" value="255.255.255.255"></div>' +
          '<div class="field" style="width:90px"><label class="field-label">' + esc(t('udp_port')) + '</label>' +
            '<select id="wol-port" class="select"><option value="9">9</option><option value="7">7</option></select></div>' +
          '<button id="wol-send" class="btn btn-primary" type="button" style="align-self:flex-end">' + esc(t('send_magic')) + '</button>' +
        '</div>' +
        '<div class="toolbar-row">' +
          '<input id="wol-name" class="input input-sm" style="max-width:220px" placeholder="' + esc(t('device_name')) + '">' +
          '<button id="wol-save" class="btn btn-sm" type="button">' + esc(t('save')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="wol-result"></div>' +
      '<div class="card">' +
        '<div class="card-header"><h3 class="card-title">' + esc(t('saved_devices')) + '</h3></div>' +
        '<div id="wol-list"></div>' +
      '</div>';

    async function sendPacket(mac, bcast, port) {
      var resEl = document.getElementById('wol-result');
      try {
        var res = await U.apiJson('/api/tools/wol', {
          method: 'POST',
          body: { mac: mac, broadcast: bcast, port: Number(port) }
        });
        var r = res.result;
        U.showToast(t('wol_sent') + ' (' + r.mac + ')', 'success');
        resEl.innerHTML = '<div class="card">' +
          U.renderKvGrid([
            { label: 'MAC', value: r.mac },
            { label: 'Broadcast', value: r.broadcast + ':' + r.port },
            { label: 'Packet Size', value: r.packet_bytes + ' bytes' }
          ]) +
          '<pre class="pre-box" style="margin-top:10px">' + esc(r.packet_hex) + '</pre>' +
        '</div>';
      } catch (err) {
        U.showToast(err.message, 'error');
      }
    }

    function drawSaved() {
      var list = getSaved();
      var el = document.getElementById('wol-list');
      if (!list.length) {
        el.innerHTML = '<div class="muted">' + esc(t('no_data')) + '</div>';
        return;
      }
      el.innerHTML = '<div class="table-wrap"><table><thead><tr><th>' + esc(t('device_name')) + '</th><th>MAC</th><th>Broadcast</th><th>Port</th><th>' + esc(t('actions')) + '</th></tr></thead><tbody>' +
        list.map(function (d, idx) {
          return '<tr>' +
            '<td><strong>' + esc(d.name) + '</strong></td>' +
            '<td class="mono">' + esc(d.mac) + '</td>' +
            '<td class="mono">' + esc(d.broadcast) + '</td>' +
            '<td class="mono">' + esc(d.port) + '</td>' +
            '<td><div style="display:flex;gap:6px">' +
              '<button type="button" class="btn btn-sm btn-primary wol-wake" data-idx="' + idx + '">' + esc(t('wake')) + '</button>' +
              '<button type="button" class="btn btn-sm btn-ghost wol-del" data-idx="' + idx + '">' + esc(t('delete')) + '</button>' +
            '</div></td>' +
          '</tr>';
        }).join('') +
      '</tbody></table></div>';

      el.querySelectorAll('.wol-wake').forEach(function (b) {
        b.addEventListener('click', function () {
          var d = getSaved()[Number(b.dataset.idx)];
          if (d) sendPacket(d.mac, d.broadcast, d.port);
        });
      });
      el.querySelectorAll('.wol-del').forEach(function (b) {
        b.addEventListener('click', function () {
          var arr = getSaved();
          arr.splice(Number(b.dataset.idx), 1);
          setSaved(arr);
          drawSaved();
        });
      });
    }

    document.getElementById('wol-send').addEventListener('click', function () {
      sendPacket(document.getElementById('wol-mac').value.trim(), document.getElementById('wol-bcast').value.trim(), document.getElementById('wol-port').value);
    });
    document.getElementById('wol-save').addEventListener('click', function () {
      var mac = document.getElementById('wol-mac').value.trim();
      var name = document.getElementById('wol-name').value.trim() || mac;
      if (!mac) return;
      var arr = getSaved();
      arr.push({ name: name, mac: mac, broadcast: document.getElementById('wol-bcast').value.trim() || '255.255.255.255', port: Number(document.getElementById('wol-port').value) });
      setSaved(arr);
      document.getElementById('wol-name').value = '';
      drawSaved();
    });

    drawSaved();
  }

  /* 8. Continuous Ping Monitor (1.2s interval + SVG chart) */
  function renderPingMonitor(container, ctx) {
    var PALETTE = ['#4f46e5', '#059669', '#d97706', '#e11d48', '#0891b2', '#9333ea'];
    var hosts = ['1.1.1.1', '8.8.8.8'];
    var history = {}; // host -> [{alive, rtt_ms}]
    var timer = null;
    var MAX_POINTS = 40;

    function stopMonitor() {
      if (timer) { clearInterval(timer); timer = null; }
      var sb = document.getElementById('pm-start');
      var st = document.getElementById('pm-stop');
      if (sb) sb.disabled = false;
      if (st) st.disabled = true;
    }
    if (ctx && ctx.registerCleanup) ctx.registerCleanup(stopMonitor);

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="pm-new" class="input mono input-grow" placeholder="' + esc(t('add_host')) + '">' +
          '<button id="pm-add" class="btn" type="button">+ ' + esc(t('add_row')) + '</button>' +
          '<button id="pm-start" class="btn btn-primary" type="button">' + esc(t('start')) + '</button>' +
          '<button id="pm-stop" class="btn btn-danger" type="button" disabled>' + esc(t('stop')) + '</button>' +
        '</div>' +
        '<div class="chips-row" id="pm-chips"></div>' +
      '</div>' +
      '<div class="card">' +
        '<div class="card-header"><h3 class="card-title">' + esc(t('ping_every')) + '</h3></div>' +
        '<div id="pm-chart" class="chart-box"></div>' +
      '</div>' +
      '<div class="table-wrap"><table><thead><tr>' +
        '<th>Host</th><th>Last</th><th>Min</th><th>Avg</th><th>Max</th><th>Jitter</th><th>Loss %</th>' +
      '</tr></thead><tbody id="pm-tbody"></tbody></table></div>';

    function drawChips() {
      var el = document.getElementById('pm-chips');
      el.innerHTML = hosts.map(function (h, idx) {
        return '<span class="chip mono">' +
          '<span style="width:8px;height:8px;border-radius:50%;background:' + PALETTE[idx % PALETTE.length] + '"></span>' +
          esc(h) +
          '<button type="button" data-del="' + idx + '" style="border:none;background:none;color:inherit;cursor:pointer;padding:0 2px">×</button>' +
        '</span>';
      }).join('');
      el.querySelectorAll('[data-del]').forEach(function (b) {
        b.addEventListener('click', function () {
          var h = hosts.splice(Number(b.dataset.del), 1)[0];
          delete history[h];
          drawChips();
          drawChartAndTable();
        });
      });
    }

    function computeStats(samples) {
      var sent = samples.length;
      var ok = samples.filter(function (s) { return s.alive && s.rtt_ms !== null; }).map(function (s) { return s.rtt_ms; });
      var loss = sent ? Math.round(((sent - ok.length) / sent) * 1000) / 10 : 0;
      if (!ok.length) return { last: null, min: null, avg: null, max: null, jitter: null, loss: loss };
      var min = Math.min.apply(null, ok);
      var max = Math.max.apply(null, ok);
      var avg = ok.reduce(function (a, b) { return a + b; }, 0) / ok.length;
      var jitter = 0;
      if (ok.length > 1) {
        var diffs = 0;
        for (var i = 1; i < ok.length; i++) diffs += Math.abs(ok[i] - ok[i - 1]);
        jitter = diffs / (ok.length - 1);
      }
      var lastSample = samples[samples.length - 1];
      return {
        last: lastSample.alive ? lastSample.rtt_ms : null,
        min: min.toFixed(1),
        avg: avg.toFixed(1),
        max: max.toFixed(1),
        jitter: jitter.toFixed(1),
        loss: loss
      };
    }

    function drawChartAndTable() {
      var chartEl = document.getElementById('pm-chart');
      var tbody = document.getElementById('pm-tbody');
      if (!chartEl || !tbody) return;

      var maxRtt = 20;
      hosts.forEach(function (h) {
        (history[h] || []).forEach(function (s) {
          if (s.rtt_ms && s.rtt_ms > maxRtt) maxRtt = s.rtt_ms;
        });
      });
      maxRtt = Math.ceil(maxRtt * 1.15);

      var W = 800, H = 190, PAD_L = 42, PAD_R = 14, PAD_T = 12, PAD_B = 20;
      var plotW = W - PAD_L - PAD_R;
      var plotH = H - PAD_T - PAD_B;

      var gridLines = [0, 0.25, 0.5, 0.75, 1].map(function (f) {
        var y = PAD_T + plotH * (1 - f);
        var val = Math.round(maxRtt * f);
        return '<line x1="' + PAD_L + '" y1="' + y + '" x2="' + (W - PAD_R) + '" y2="' + y + '" stroke="var(--border)" stroke-dasharray="3,3" />' +
               '<text x="' + (PAD_L - 6) + '" y="' + (y + 3) + '" text-anchor="end" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">' + val + '</text>';
      }).join('');

      var paths = hosts.map(function (h, idx) {
        var samples = history[h] || [];
        if (!samples.length) return '';
        var color = PALETTE[idx % PALETTE.length];
        var d = '';
        var penDown = false;
        samples.forEach(function (s, i) {
          var x = PAD_L + (samples.length === 1 ? plotW : (i / (MAX_POINTS - 1)) * plotW);
          if (!s.alive || s.rtt_ms === null) {
            penDown = false;
            return;
          }
          var y = PAD_T + plotH - (Math.min(s.rtt_ms, maxRtt) / maxRtt) * plotH;
          d += (penDown ? ' L ' : ' M ') + x.toFixed(1) + ' ' + y.toFixed(1);
          penDown = true;
        });
        return d ? '<path d="' + d + '" fill="none" stroke="' + color + '" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />' : '';
      }).join('');

      chartEl.innerHTML = '<svg viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none">' + gridLines + paths + '</svg>';

      tbody.innerHTML = hosts.map(function (h, idx) {
        var st = computeStats(history[h] || []);
        var color = PALETTE[idx % PALETTE.length];
        return '<tr>' +
          '<td class="mono"><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:' + color + ';margin-right:7px"></span>' + esc(h) + '</td>' +
          '<td class="mono">' + (st.last !== null ? '<span class="pill ' + U.latencyPillClass(st.last) + '">' + esc(st.last) + ' ms</span>' : '<span class="pill pill-rose">Timeout</span>') + '</td>' +
          '<td class="mono">' + (st.min !== null ? esc(st.min) + ' ms' : '—') + '</td>' +
          '<td class="mono">' + (st.avg !== null ? esc(st.avg) + ' ms' : '—') + '</td>' +
          '<td class="mono">' + (st.max !== null ? esc(st.max) + ' ms' : '—') + '</td>' +
          '<td class="mono">' + (st.jitter !== null ? esc(st.jitter) + ' ms' : '—') + '</td>' +
          '<td class="mono">' + esc(st.loss) + '%</td>' +
        '</tr>';
      }).join('');
    }

    async function tick() {
      if (!hosts.length) return;
      try {
        var res = await U.apiJson('/api/diag/ping-once', {
          method: 'POST',
          body: { hosts: hosts, timeout: 1.0 }
        });
        (res.results || []).forEach(function (r) {
          if (!history[r.host]) history[r.host] = [];
          history[r.host].push({ alive: !!r.alive, rtt_ms: r.rtt_ms });
          if (history[r.host].length > MAX_POINTS) history[r.host].shift();
        });
        drawChartAndTable();
      } catch (err) {}
    }

    document.getElementById('pm-add').addEventListener('click', function () {
      var v = document.getElementById('pm-new').value.trim();
      if (!v || hosts.length >= 6 || hosts.indexOf(v) !== -1) return;
      hosts.push(v);
      document.getElementById('pm-new').value = '';
      drawChips();
      drawChartAndTable();
    });

    document.getElementById('pm-start').addEventListener('click', function () {
      stopMonitor();
      document.getElementById('pm-start').disabled = true;
      document.getElementById('pm-stop').disabled = false;
      tick();
      timer = setInterval(tick, 1200);
    });
    document.getElementById('pm-stop').addEventListener('click', stopMonitor);

    drawChips();
    drawChartAndTable();
  }

  /* 9. Traceroute (SSE) */
  function renderTraceroute(container, ctx) {
    var initVal = (ctx && ctx.prefill) || '1.1.1.1';
    var stream = null;

    function stopStream() {
      if (stream) { stream.cancel(); stream = null; }
      var sb = document.getElementById('trc-start');
      var st = document.getElementById('trc-stop');
      if (sb) sb.disabled = false;
      if (st) st.disabled = true;
    }
    if (ctx && ctx.registerCleanup) ctx.registerCleanup(stopStream);

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="trc-target" class="input mono input-grow" value="' + esc(initVal) + '" placeholder="' + esc(t('target_host')) + '">' +
          '<button id="trc-start" class="btn btn-primary" type="button">' + esc(t('start')) + '</button>' +
          '<button id="trc-stop" class="btn btn-danger" type="button" disabled>' + esc(t('stop')) + '</button>' +
          '<button id="trc-opts-btn" class="btn" type="button">' + U.svgIcon('sliders', 14) + ' ' + esc(t('options')) + '</button>' +
        '</div>' +
        '<div id="trc-opts" class="options-bar hidden">' +
          '<div class="field"><label class="field-label">' + esc(t('max_hops')) + '</label>' +
            '<input id="trc-hops" class="input mono input-sm" type="number" min="10" max="40" value="30" style="width:85px"></div>' +
          '<div class="field"><label class="field-label">' + esc(t('timeout_s')) + '</label>' +
            '<input id="trc-to" class="input mono input-sm" type="number" step="0.2" min="0.5" max="5" value="1.0" style="width:85px"></div>' +
        '</div>' +
      '</div>' +
      '<div class="card">' +
        '<div class="card-header"><h3 class="card-title" id="trc-status">' + esc(t('no_data')) + '</h3></div>' +
        '<div class="table-wrap"><table><thead><tr>' +
          '<th>Hop</th><th>IP</th><th>Hostname</th><th>RTT 1</th><th>RTT 2</th><th>RTT 3</th><th>Avg</th>' +
        '</tr></thead><tbody id="trc-tbody"></tbody></table></div>' +
      '</div>';

    document.getElementById('trc-opts-btn').addEventListener('click', function () {
      document.getElementById('trc-opts').classList.toggle('hidden');
    });

    function fmtRtt(val) {
      return val !== null && val !== undefined ? esc(val) + ' ms' : '<span class="muted">*</span>';
    }

    function start() {
      stopStream();
      var target = document.getElementById('trc-target').value.trim();
      if (!target) return;
      var tbody = document.getElementById('trc-tbody');
      tbody.innerHTML = '';
      document.getElementById('trc-start').disabled = true;
      document.getElementById('trc-stop').disabled = false;
      document.getElementById('trc-status').textContent = t('running');

      var url = '/api/stream/traceroute?target=' + encodeURIComponent(target) +
        '&max_hops=' + encodeURIComponent(document.getElementById('trc-hops').value) +
        '&timeout=' + encodeURIComponent(document.getElementById('trc-to').value);

      stream = U.createStreamJob(url, {
        onItem: function (hop) {
          var rtts = hop.rtts || [];
          var avg = hop.avg_ms;
          var w = avg !== null && avg !== undefined ? Math.min(100, Math.round((avg / 200) * 100)) : 0;
          var color = U.latencyColor(avg);
          var tr = document.createElement('tr');
          tr.innerHTML =
            '<td class="mono"><strong>' + esc(hop.hop) + '</strong></td>' +
            '<td class="mono">' + (hop.timeout ? '<span class="muted">* * *</span>' : esc(hop.ip || '—')) + '</td>' +
            '<td class="mono">' + esc(hop.hostname || '—') + '</td>' +
            '<td class="mono">' + fmtRtt(rtts[0]) + '</td>' +
            '<td class="mono">' + fmtRtt(rtts[1]) + '</td>' +
            '<td class="mono">' + fmtRtt(rtts[2]) + '</td>' +
            '<td><div class="lat-bar-wrap">' +
              '<div class="lat-bar-track"><div class="lat-bar-fill" style="width:' + w + '%;background:' + color + '"></div></div>' +
              '<span class="mono">' + (avg !== null && avg !== undefined ? esc(avg) + ' ms' : '—') + '</span>' +
            '</div></td>';
          tbody.appendChild(tr);
        },
        onDone: function () {
          stopStream();
          document.getElementById('trc-status').textContent = t('done');
        },
        onError: function (msg) {
          stopStream();
          document.getElementById('trc-status').textContent = t('error_prefix') + msg;
          U.showToast(msg, 'error');
        }
      });
    }

    document.getElementById('trc-start').addEventListener('click', start);
    document.getElementById('trc-stop').addEventListener('click', function () {
      stopStream();
      document.getElementById('trc-status').textContent = t('cancelled');
    });
    document.getElementById('trc-target').addEventListener('keydown', function (e) { if (e.key === 'Enter') start(); });
  }

  /* 10. Game Server Ping (SSE + Custom localStorage servers) */
  function renderGamePing(container, ctx) {
    var LS_CUSTOM = 'netkit_custom_game_servers';
    var stream = null;
    var results = [];
    var totalServers = 0;
    var onlineServers = 0;

    function getCustom() {
      try { return JSON.parse(localStorage.getItem(LS_CUSTOM) || '[]'); } catch (e) { return []; }
    }
    function setCustom(arr) {
      try { localStorage.setItem(LS_CUSTOM, JSON.stringify(arr)); } catch (e) {}
    }

    function stopStream() {
      if (stream) { stream.cancel(); stream = null; }
      var sb = document.getElementById('gp-start');
      var st = document.getElementById('gp-stop');
      if (sb) sb.disabled = false;
      if (st) st.disabled = true;
    }
    if (ctx && ctx.registerCleanup) ctx.registerCleanup(stopStream);

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<select id="gp-cat" class="select"><option value="all">all</option></select>' +
          '<button id="gp-start" class="btn btn-primary" type="button">' + esc(t('start')) + '</button>' +
          '<button id="gp-stop" class="btn btn-danger" type="button" disabled>' + esc(t('stop')) + '</button>' +
          '<button id="gp-opts-btn" class="btn" type="button">' + U.svgIcon('sliders', 14) + ' ' + esc(t('options')) + '</button>' +
          '<div class="chips-row" style="margin-left:auto">' +
            '<span class="pill pill-emerald">&lt;30ms</span>' +
            '<span class="pill pill-indigo">30-80ms</span>' +
            '<span class="pill pill-amber">80-150ms</span>' +
            '<span class="pill pill-rose">&gt;150ms</span>' +
          '</div>' +
        '</div>' +
        '<div id="gp-opts" class="options-bar hidden">' +
          '<div class="field"><label class="field-label">' + esc(t('ping_count')) + '</label>' +
            '<input id="gp-count" class="input mono input-sm" type="number" min="1" max="10" value="4" style="width:80px"></div>' +
          '<div class="field"><label class="field-label">' + esc(t('timeout_s')) + '</label>' +
            '<input id="gp-to" class="input mono input-sm" type="number" step="0.2" min="0.5" max="5" value="2.0" style="width:80px"></div>' +
          '<div class="field"><label class="field-label">' + esc(t('add_custom_server')) + ' (Name / Host / Port)</label>' +
            '<div class="toolbar-row">' +
              '<input id="gp-cname" class="input input-sm" placeholder="My Server" style="width:120px">' +
              '<input id="gp-chost" class="input mono input-sm" placeholder="1.1.1.1" style="width:140px">' +
              '<input id="gp-cport" class="input mono input-sm" type="number" placeholder="443" style="width:75px">' +
              '<button id="gp-cadd" class="btn btn-sm" type="button">+ ' + esc(t('add_row')) + '</button>' +
            '</div>' +
          '</div>' +
        '</div>' +
      '</div>' +
      '<div class="kpi-strip">' +
        '<div class="kpi-card"><div class="kpi-label">' + esc(t('total')) + '</div><div id="gp-k-tot" class="kpi-value mono">0</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">' + esc(t('done')) + '</div><div id="gp-k-done" class="kpi-value mono">0</div></div>' +
        '<div class="kpi-card"><div class="kpi-label">' + esc(t('online')) + '</div><div id="gp-k-on" class="kpi-value mono" style="color:var(--emerald)">0</div></div>' +
      '</div>' +
      '<div class="card">' +
        '<div class="card-header">' +
          '<h3 class="card-title" id="gp-status">' + esc(t('no_data')) + '</h3>' +
          '<div style="display:flex;gap:6px">' +
            '<button id="gp-csv" class="btn btn-sm" type="button">' + esc(t('export_csv')) + '</button>' +
            '<button id="gp-json" class="btn btn-sm" type="button">' + esc(t('export_json')) + '</button>' +
          '</div>' +
        '</div>' +
        '<div class="table-wrap"><table><thead><tr>' +
          '<th>Category</th><th>Server</th><th>Host</th><th>Min</th><th>Avg</th><th>Max</th><th>Loss %</th><th>Status</th>' +
        '</tr></thead><tbody id="gp-tbody"></tbody></table></div>' +
      '</div>';

    document.getElementById('gp-opts-btn').addEventListener('click', function () {
      document.getElementById('gp-opts').classList.toggle('hidden');
    });

    U.apiJson('/api/game-servers').then(function (res) {
      var catEl = document.getElementById('gp-cat');
      var cats = res.categories || [];
      catEl.innerHTML = '<option value="all">' + esc(t('all')) + '</option>' +
        cats.map(function (c) { return '<option value="' + esc(c) + '">' + esc(c) + '</option>'; }).join('');
    }).catch(function () {});

    document.getElementById('gp-cadd').addEventListener('click', function () {
      var name = document.getElementById('gp-cname').value.trim();
      var host = document.getElementById('gp-chost').value.trim();
      var port = Number(document.getElementById('gp-cport').value) || 0;
      if (!host) return;
      var arr = getCustom();
      arr.push({ category: 'Custom', name: name || host, host: host, port: port });
      setCustom(arr);
      document.getElementById('gp-cname').value = '';
      document.getElementById('gp-chost').value = '';
      U.showToast('Custom server added', 'success');
    });

    function start() {
      stopStream();
      results = [];
      totalServers = 0;
      onlineServers = 0;
      var tbody = document.getElementById('gp-tbody');
      tbody.innerHTML = '';
      document.getElementById('gp-k-tot').textContent = '0';
      document.getElementById('gp-k-done').textContent = '0';
      document.getElementById('gp-k-on').textContent = '0';
      document.getElementById('gp-start').disabled = true;
      document.getElementById('gp-stop').disabled = false;
      document.getElementById('gp-status').textContent = t('running');

      var custom = getCustom();
      var url = '/api/stream/game-ping?category=' + encodeURIComponent(document.getElementById('gp-cat').value) +
        '&count=' + encodeURIComponent(document.getElementById('gp-count').value) +
        '&timeout=' + encodeURIComponent(document.getElementById('gp-to').value) +
        (custom.length ? '&custom=' + encodeURIComponent(JSON.stringify(custom)) : '');

      stream = U.createStreamJob(url, {
        onStart: function (p) {
          totalServers = p.total || 0;
          document.getElementById('gp-k-tot').textContent = String(totalServers);
        },
        onItem: function (it) {
          results.push(it);
          if (it.status === 'online' || (it.avg_ms !== null && it.avg_ms !== undefined && it.loss_pct < 100)) onlineServers++;
          document.getElementById('gp-k-tot').textContent = String(it.total || totalServers || results.length);
          document.getElementById('gp-k-done').textContent = String(results.length);
          document.getElementById('gp-k-on').textContent = String(onlineServers);

          var avgPill = it.avg_ms !== null && it.avg_ms !== undefined
            ? '<span class="pill ' + U.latencyPillClass(it.avg_ms) + '">' + esc(it.avg_ms) + ' ms</span>'
            : '<span class="pill pill-rose">Timeout</span>';
          var tr = document.createElement('tr');
          tr.innerHTML =
            '<td><span class="pill pill-neutral">' + esc(it.category) + '</span></td>' +
            '<td><strong>' + esc(it.name) + '</strong></td>' +
            '<td class="mono">' + esc(it.host) + (it.port ? ':' + esc(it.port) : '') + '</td>' +
            '<td class="mono">' + (it.min_ms !== null && it.min_ms !== undefined ? esc(it.min_ms) + ' ms' : '—') + '</td>' +
            '<td class="mono">' + avgPill + '</td>' +
            '<td class="mono">' + (it.max_ms !== null && it.max_ms !== undefined ? esc(it.max_ms) + ' ms' : '—') + '</td>' +
            '<td class="mono">' + esc(it.loss_pct) + '%</td>' +
            '<td>' + esc(it.status) + '</td>';
          tbody.appendChild(tr);
        },
        onDone: function () {
          stopStream();
          document.getElementById('gp-status').textContent = t('done') + ' (' + onlineServers + '/' + results.length + ')';
        },
        onError: function (msg) {
          stopStream();
          document.getElementById('gp-status').textContent = t('error_prefix') + msg;
          U.showToast(msg, 'error');
        }
      });
    }

    document.getElementById('gp-start').addEventListener('click', start);
    document.getElementById('gp-stop').addEventListener('click', function () {
      stopStream();
      document.getElementById('gp-status').textContent = t('cancelled');
    });
    document.getElementById('gp-csv').addEventListener('click', function () {
      U.exportCsv('game_ping.csv', ['Category', 'Name', 'Host', 'Port', 'Min', 'Avg', 'Max', 'LossPct', 'Status'],
        results.map(function (r) { return [r.category, r.name, r.host, r.port, r.min_ms, r.avg_ms, r.max_ms, r.loss_pct, r.status]; }));
    });
    document.getElementById('gp-json').addEventListener('click', function () {
      U.exportJson('game_ping.json', results);
    });
  }

  Object.assign(window.NetKitTools, {
    dashboard: renderDashboard,
    'ping-scan': renderPingScan,
    'port-scan': renderPortScan,
    'arp-scan': renderArpScan,
    interfaces: renderInterfaces,
    connections: renderConnections,
    wol: renderWol,
    'ping-monitor': renderPingMonitor,
    traceroute: renderTraceroute,
    'game-ping': renderGamePing
  });
})();
