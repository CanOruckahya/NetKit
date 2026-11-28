/* NetKit DNS, Web & Security Query Tools */
(function () {
  'use strict';

  var U = window.NetKitUtils;
  var esc = U.escapeHtml;
  var t = function (k, p) { return window.I18N.t(k, p); };

  /* 1. DNS Lookup */
  function renderDns(container, ctx) {
    var initDomain = (ctx && ctx.prefill) || 'cloudflare.com';
    var recType = 'ALL';
    var types = ['ALL', 'A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR', 'SRV', 'CAA'];

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="dns-dom" class="input mono input-grow" value="' + esc(initDomain) + '" placeholder="' + esc(t('domain_or_ip')) + '">' +
          '<select id="dns-srv" class="select">' +
            '<option value="1.1.1.1">1.1.1.1 (Cloudflare)</option>' +
            '<option value="8.8.8.8">8.8.8.8 (Google)</option>' +
            '<option value="9.9.9.9">9.9.9.9 (Quad9)</option>' +
            '<option value="custom">Custom</option>' +
          '</select>' +
          '<input id="dns-custom" class="input mono hidden" style="width:150px" placeholder="' + esc(t('custom_resolver')) + '">' +
          '<button id="dns-run" class="btn btn-primary" type="button">' + esc(t('run')) + '</button>' +
        '</div>' +
        '<div class="chips-row">' +
          types.map(function (tp) {
            return '<button type="button" class="chip dns-tp' + (tp === recType ? ' active' : '') + '" data-tp="' + tp + '">' + tp + '</button>';
          }).join('') +
        '</div>' +
      '</div>' +
      '<div id="dns-out"></div>';

    var srvEl = document.getElementById('dns-srv');
    var custEl = document.getElementById('dns-custom');
    var outEl = document.getElementById('dns-out');

    srvEl.addEventListener('change', function () {
      custEl.classList.toggle('hidden', srvEl.value !== 'custom');
    });

    container.querySelectorAll('.dns-tp').forEach(function (btn) {
      btn.addEventListener('click', function () {
        container.querySelectorAll('.dns-tp').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        recType = btn.dataset.tp;
        run();
      });
    });

    async function run() {
      var domain = document.getElementById('dns-dom').value.trim();
      if (!domain) return;
      var server = srvEl.value === 'custom' ? (custEl.value.trim() || '1.1.1.1') : srvEl.value;
      outEl.innerHTML = '<div class="card"><span class="spinner"></span> ' + esc(t('loading')) + '</div>';
      try {
        var res = await U.apiJson('/api/query/dns', {
          method: 'POST',
          body: { domain: domain, record_type: recType, server: server }
        });
        var r = res.result;
        var recs = r.records || [];
        outEl.innerHTML = '<div class="card">' +
          '<div class="card-header">' +
            '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
              '<h3 class="card-title mono">' + esc(r.domain) + ' (' + esc(r.record_type) + ')</h3>' +
              '<span class="pill pill-indigo mono">' + esc(r.server) + '</span>' +
              '<span class="pill pill-neutral mono">' + esc(r.transport || 'UDP') + '</span>' +
              '<span class="pill pill-emerald mono">' + esc(r.rtt_ms) + ' ms</span>' +
            '</div>' +
            '<span class="muted" style="font-size:12px">' + recs.length + ' records</span>' +
          '</div>' +
          (recs.length
            ? '<div class="table-wrap"><table><thead><tr><th>Type</th><th>Name</th><th>TTL</th><th>Value</th><th></th></tr></thead><tbody>' +
              recs.map(function (rec) {
                return '<tr>' +
                  '<td><span class="pill pill-indigo mono">' + esc(rec.type) + '</span></td>' +
                  '<td class="mono">' + esc(rec.name) + '</td>' +
                  '<td class="mono">' + esc(rec.ttl) + 's</td>' +
                  '<td class="mono" style="word-break:break-all">' + esc(rec.value) + '</td>' +
                  '<td><button type="button" class="icon-btn" data-copy="' + esc(rec.value) + '">' + U.svgIcon('copy', 13) + '</button></td>' +
                '</tr>';
              }).join('') +
              '</tbody></table></div>'
            : '<div class="muted">' + esc(t('no_data')) + '</div>') +
        '</div>';
        U.bindCopyButtons(outEl);
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('dns-run').addEventListener('click', run);
    document.getElementById('dns-dom').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    run();
  }

  /* 2. DNS Propagation */
  function renderDnsProp(container, ctx) {
    var initDomain = (ctx && ctx.prefill) || 'google.com';
    var types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA'];

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="dp-dom" class="input mono input-grow" value="' + esc(initDomain) + '" placeholder="' + esc(t('domain_or_ip')) + '">' +
          '<select id="dp-type" class="select">' + types.map(function (tp) { return '<option value="' + tp + '">' + tp + '</option>'; }).join('') + '</select>' +
          '<button id="dp-run" class="btn btn-primary" type="button">' + esc(t('run')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="dp-out"></div>';

    var outEl = document.getElementById('dp-out');

    async function run() {
      var domain = document.getElementById('dp-dom').value.trim();
      if (!domain) return;
      outEl.innerHTML = '<div class="card"><span class="spinner"></span> ' + esc(t('loading')) + '</div>';
      try {
        var res = await U.apiJson('/api/query/dns-propagation', {
          method: 'POST',
          body: { domain: domain, record_type: document.getElementById('dp-type').value }
        });
        var r = res.result;
        var pct = Number(r.consistency_pct || 0);
        var pctPill = pct >= 90 ? 'pill-emerald' : (pct >= 50 ? 'pill-amber' : 'pill-rose');
        outEl.innerHTML = '<div class="card">' +
          '<div class="card-header">' +
            '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
              '<h3 class="card-title mono">' + esc(r.domain) + ' (' + esc(r.record_type) + ')</h3>' +
              '<span class="pill ' + pctPill + '">' + esc(t('consistency')) + ': ' + esc(pct) + '%</span>' +
            '</div>' +
            (r.consensus ? '<span class="mono muted" style="font-size:12px">' + esc(Array.isArray(r.consensus) ? r.consensus.join(', ') : r.consensus) + '</span>' : '') +
          '</div>' +
          '<div class="table-wrap"><table><thead><tr><th>Resolver</th><th>IP</th><th>Location</th><th>RTT</th><th>Status</th><th>Answers</th></tr></thead><tbody>' +
          (r.resolvers || []).map(function (rv) {
            var stPill = rv.status === 'ok' ? 'pill-emerald' : 'pill-rose';
            var ans = (rv.answers && rv.answers.length) ? rv.answers.join(', ') : (rv.error || '—');
            return '<tr>' +
              '<td><strong>' + esc(rv.name) + '</strong></td>' +
              '<td class="mono">' + esc(rv.ip) + '</td>' +
              '<td>' + esc(rv.location) + '</td>' +
              '<td class="mono">' + (rv.rtt_ms !== null && rv.rtt_ms !== undefined ? esc(rv.rtt_ms) + ' ms' : '—') + '</td>' +
              '<td><span class="pill ' + stPill + '">' + esc(rv.status) + '</span></td>' +
              '<td class="mono" style="word-break:break-all">' + esc(ans) + '</td>' +
            '</tr>';
          }).join('') +
          '</tbody></table></div>' +
        '</div>';
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('dp-run').addEventListener('click', run);
    document.getElementById('dp-dom').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    run();
  }

  /* 3. Email Security Audit */
  function renderEmailSec(container, ctx) {
    var initDomain = (ctx && ctx.prefill) || 'google.com';

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="em-dom" class="input mono input-grow" value="' + esc(initDomain) + '" placeholder="' + esc(t('domain_or_ip')) + '">' +
          '<input id="em-dkim" class="input mono" style="width:220px" placeholder="' + esc(t('dkim_selector')) + '">' +
          '<button id="em-run" class="btn btn-primary" type="button">' + esc(t('run')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="em-out"></div>';

    var outEl = document.getElementById('em-out');

    async function run() {
      var domain = document.getElementById('em-dom').value.trim();
      if (!domain) return;
      outEl.innerHTML = '<div class="card"><span class="spinner"></span> ' + esc(t('loading')) + '</div>';
      try {
        var res = await U.apiJson('/api/query/email-security', {
          method: 'POST',
          body: { domain: domain, dkim_selector: document.getElementById('em-dkim').value.trim() }
        });
        var r = res.result;
        var spf = r.spf || {};
        var dmarc = r.dmarc || {};
        var dkim = r.dkim || {};
        var scorePill = r.score >= 80 ? 'pill-emerald' : (r.score >= 50 ? 'pill-amber' : 'pill-rose');
        var spfPill = spf.lookup_warning ? 'pill-rose' : (spf.found ? 'pill-emerald' : 'pill-rose');

        outEl.innerHTML =
          '<div class="kpi-strip">' +
            '<div class="kpi-card"><div class="kpi-label">' + esc(t('security_score')) + '</div><div class="kpi-value"><span class="pill ' + scorePill + '" style="font-size:16px">' + esc(r.score) + ' / 100</span></div></div>' +
            '<div class="kpi-card"><div class="kpi-label">' + esc(t('spf_lookups')) + '</div><div class="kpi-value"><span class="pill ' + spfPill + '" style="font-size:15px">' + esc(spf.lookup_count || 0) + ' / 10</span></div></div>' +
            '<div class="kpi-card"><div class="kpi-label">DMARC Policy</div><div class="kpi-value mono" style="font-size:16px">' + esc(dmarc.policy || (dmarc.found ? 'found' : 'none')) + '</div></div>' +
            '<div class="kpi-card"><div class="kpi-label">MX / CAA</div><div class="kpi-value mono" style="font-size:16px">' + esc((r.mx || []).length) + ' / ' + esc((r.caa || []).length) + '</div></div>' +
          '</div>' +
          '<div class="grid-2">' +
            '<div class="card">' +
              '<div class="card-header"><h3 class="card-title">SPF</h3>' +
              '<span class="pill ' + (spf.found ? 'pill-emerald' : 'pill-rose') + '">' + esc(spf.all_policy || (spf.found ? 'Found' : 'Missing')) + '</span></div>' +
              '<pre class="pre-box">' + esc(spf.record || 'No SPF record found') + '</pre>' +
            '</div>' +
            '<div class="card">' +
              '<div class="card-header"><h3 class="card-title">DMARC</h3>' +
              '<span class="pill ' + (dmarc.found ? 'pill-emerald' : 'pill-rose') + '">' + esc(dmarc.policy || 'Missing') + '</span></div>' +
              '<pre class="pre-box">' + esc(dmarc.record || 'No DMARC record found') + '</pre>' +
            '</div>' +
          '</div>' +
          '<div class="card">' +
            '<div class="card-header"><h3 class="card-title">DKIM (' + esc(dkim.selector || 'auto') + ')</h3>' +
            '<span class="pill ' + (dkim.found ? 'pill-emerald' : 'pill-neutral') + '">' + (dkim.found ? 'Found' : 'Not Found') + '</span></div>' +
            '<pre class="pre-box">' + esc(dkim.record || '—') + '</pre>' +
          '</div>' +
          '<div class="grid-2">' +
            '<div class="card"><div class="card-header"><h3 class="card-title">MX & CAA</h3></div>' +
              '<pre class="pre-box">' + esc('MX:\n' + ((r.mx || []).map(function (x) { return typeof x === 'string' ? x : JSON.stringify(x); }).join('\n') || '—') + '\n\nCAA:\n' + ((r.caa || []).map(function (x) { return typeof x === 'string' ? x : JSON.stringify(x); }).join('\n') || '—')) + '</pre>' +
            '</div>' +
            '<div class="card"><div class="card-header"><h3 class="card-title">Findings</h3></div>' +
              '<div style="display:flex;flex-direction:column;gap:8px">' +
              (r.findings || []).map(function (f) {
                var lv = String(f.level || 'info').toLowerCase();
                var pCls = lv === 'pass' || lv === 'ok' ? 'pill-emerald' : (lv === 'warn' || lv === 'warning' ? 'pill-amber' : (lv === 'fail' || lv === 'error' ? 'pill-rose' : 'pill-indigo'));
                return '<div style="border:1px solid var(--border);border-radius:6px;padding:8px 10px">' +
                  '<div style="display:flex;gap:8px;align-items:center;margin-bottom:3px"><span class="pill ' + pCls + '">' + esc(f.level) + '</span><strong>' + esc(f.title) + '</strong></div>' +
                  '<div class="muted" style="font-size:12px">' + esc(f.detail) + '</div>' +
                '</div>';
              }).join('') +
              '</div>' +
            '</div>' +
          '</div>';
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('em-run').addEventListener('click', run);
    document.getElementById('em-dom').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    run();
  }

  /* 4. SSL / TLS Inspector */
  function renderSsl(container, ctx) {
    var initHost = (ctx && ctx.prefill) || 'cloudflare.com';
    var chips = ['google.com', 'github.com', 'cloudflare.com', 'microsoft.com', 'apple.com'];

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="ssl-host" class="input mono input-grow" value="' + esc(initHost) + '" placeholder="example.com">' +
          '<input id="ssl-port" class="input mono" type="number" value="443" style="width:90px">' +
          '<button id="ssl-run" class="btn btn-primary" type="button">' + esc(t('run')) + '</button>' +
        '</div>' +
        '<div class="chips-row">' +
          chips.map(function (c) {
            return '<button type="button" class="chip mono ssl-chip" data-host="' + esc(c) + '">' + esc(c) + '</button>';
          }).join('') +
        '</div>' +
      '</div>' +
      '<div id="ssl-out"></div>';

    var outEl = document.getElementById('ssl-out');

    container.querySelectorAll('.ssl-chip').forEach(function (b) {
      b.addEventListener('click', function () {
        document.getElementById('ssl-host').value = b.dataset.host;
        run();
      });
    });

    async function run() {
      var host = document.getElementById('ssl-host').value.trim();
      if (!host) return;
      outEl.innerHTML = '<div class="card"><span class="spinner"></span> ' + esc(t('loading')) + '</div>';
      try {
        var res = await U.apiJson('/api/query/ssl', {
          method: 'POST',
          body: { hostname: host, port: Number(document.getElementById('ssl-port').value) || 443 }
        });
        var r = res.result;
        var days = Number(r.days_remaining);
        var daysCls = days > 30 ? 'pill-emerald' : (days > 7 ? 'pill-amber' : 'pill-rose');
        var verPill = r.verified
          ? '<span class="pill pill-emerald">' + esc(t('verified')) + '</span>'
          : '<span class="pill pill-rose">' + esc(t('unverified')) + (r.verify_error ? ': ' + esc(r.verify_error) : '') + '</span>';

        var fmtObj = function (o) {
          if (!o) return '—';
          if (typeof o === 'string') return o;
          return Object.keys(o).map(function (k) { return k + '=' + o[k]; }).join(', ');
        };

        outEl.innerHTML =
          '<div class="card">' +
            '<div class="card-header">' +
              '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
                '<h3 class="card-title mono">' + esc(r.hostname) + ':' + esc(r.port) + '</h3>' +
                verPill +
                '<span class="pill pill-indigo">' + esc(r.status || '—') + '</span>' +
                '<span class="pill ' + daysCls + '">' + esc(r.days_remaining) + ' ' + esc(t('days_remaining')) + '</span>' +
              '</div>' +
            '</div>' +
            U.renderKvGrid([
              { label: 'Subject', value: fmtObj(r.subject) },
              { label: 'Issuer', value: fmtObj(r.issuer) },
              { label: 'TLS Version', value: r.tls_version },
              { label: 'Cipher', value: Array.isArray(r.cipher) ? r.cipher.join(' / ') : r.cipher },
              { label: 'Valid From', value: r.not_before },
              { label: 'Valid Until', value: r.not_after },
              { label: 'Serial Number', value: r.serial_number },
              { label: 'SHA-256 Fingerprint', value: r.sha256 },
              { label: 'SHA-1 Fingerprint', value: r.sha1 }
            ]) +
          '</div>' +
          '<div class="card">' +
            '<div class="card-header"><h3 class="card-title">SANs (' + esc((r.sans || []).length) + ')</h3></div>' +
            '<div class="chips-row">' +
              (r.sans || []).map(function (s) { return '<span class="pill pill-neutral mono">' + esc(s) + '</span>'; }).join('') +
            '</div>' +
          '</div>';
        U.bindCopyButtons(outEl);
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('ssl-run').addEventListener('click', run);
    document.getElementById('ssl-host').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    run();
  }

  /* 5. HTTP Header & Security Audit */
  function renderHttp(container, ctx) {
    var initUrl = (ctx && ctx.prefill) || 'https://cloudflare.com';

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="ht-url" class="input mono input-grow" value="' + esc(initUrl) + '" placeholder="https://example.com">' +
          '<select id="ht-method" class="select"><option value="GET">GET</option><option value="HEAD">HEAD</option></select>' +
          '<label class="checkbox-label"><input id="ht-redir" type="checkbox" checked> ' + esc(t('follow_redirects')) + '</label>' +
          '<button id="ht-run" class="btn btn-primary" type="button">' + esc(t('run')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="ht-out"></div>';

    var outEl = document.getElementById('ht-out');

    async function run() {
      var url = document.getElementById('ht-url').value.trim();
      if (!url) return;
      outEl.innerHTML = '<div class="card"><span class="spinner"></span> ' + esc(t('loading')) + '</div>';
      try {
        var res = await U.apiJson('/api/query/http', {
          method: 'POST',
          body: {
            url: url,
            method: document.getElementById('ht-method').value,
            follow_redirects: document.getElementById('ht-redir').checked
          }
        });
        var r = res.result;
        var stCls = r.status_code >= 200 && r.status_code < 400 ? 'pill-emerald' : 'pill-rose';
        var gr = String(r.grade || 'F');
        var grCls = gr.charAt(0) === 'A' ? 'pill-emerald' : (gr.charAt(0) === 'B' || gr.charAt(0) === 'C' ? 'pill-amber' : 'pill-rose');
        var headers = r.headers || {};

        outEl.innerHTML =
          '<div class="kpi-strip">' +
            '<div class="kpi-card"><div class="kpi-label">' + esc(t('status')) + '</div><div class="kpi-value"><span class="pill ' + stCls + '" style="font-size:15px">' + esc(r.status_code) + ' ' + esc(r.status_text || '') + '</span></div></div>' +
            '<div class="kpi-card"><div class="kpi-label">Time</div><div class="kpi-value mono">' + esc(r.elapsed_ms) + ' ms</div></div>' +
            '<div class="kpi-card"><div class="kpi-label">Size</div><div class="kpi-value mono">' + esc(r.content_length !== null && r.content_length !== undefined ? r.content_length + ' B' : '—') + '</div></div>' +
            '<div class="kpi-card"><div class="kpi-label">' + esc(t('grade')) + '</div><div class="kpi-value"><span class="pill ' + grCls + '" style="font-size:16px">' + esc(r.grade) + ' (' + esc(r.score) + ')</span></div></div>' +
          '</div>' +
          '<div class="card">' +
            '<div class="card-header"><h3 class="card-title">Security Headers Audit</h3><span class="mono muted" style="font-size:12px">' + esc(r.final_url || r.url) + '</span></div>' +
            '<div class="table-wrap"><table><thead><tr><th>Header</th><th>Status</th><th>Value</th><th>Note</th></tr></thead><tbody>' +
            (r.security_audit || []).map(function (a) {
              var ok = String(a.status).toLowerCase() === 'present' || String(a.status).toLowerCase() === 'ok' || String(a.status).toLowerCase() === 'pass';
              return '<tr>' +
                '<td class="mono"><strong>' + esc(a.header) + '</strong></td>' +
                '<td><span class="pill ' + (ok ? 'pill-emerald' : 'pill-rose') + '">' + esc(a.status) + '</span></td>' +
                '<td class="mono" style="max-width:280px;word-break:break-all">' + esc(a.value || '—') + '</td>' +
                '<td>' + esc(a.note || '—') + '</td>' +
              '</tr>';
            }).join('') +
            '</tbody></table></div>' +
          '</div>' +
          '<div class="card">' +
            '<div class="card-header"><h3 class="card-title">Raw Response Headers</h3></div>' +
            '<div class="table-wrap"><table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>' +
            Object.keys(headers).map(function (k) {
              return '<tr><td class="mono"><strong>' + esc(k) + '</strong></td><td class="mono" style="word-break:break-all">' + esc(headers[k]) + '</td></tr>';
            }).join('') +
            '</tbody></table></div>' +
          '</div>';
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('ht-run').addEventListener('click', run);
    document.getElementById('ht-url').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    run();
  }

  /* 6. WHOIS / RDAP & GeoIP */
  function renderWhois(container, ctx) {
    var initQuery = (ctx && ctx.prefill) || '1.1.1.1';

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="wh-q" class="input mono input-grow" value="' + esc(initQuery) + '" placeholder="' + esc(t('domain_or_ip')) + '">' +
          '<button id="wh-myip" class="btn" type="button">' + esc(t('my_public_ip')) + '</button>' +
          '<button id="wh-run" class="btn btn-primary" type="button">' + esc(t('run')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="wh-out"></div>';

    var qEl = document.getElementById('wh-q');
    var outEl = document.getElementById('wh-out');

    async function run() {
      var q = qEl.value.trim();
      if (!q) return;
      outEl.innerHTML = '<div class="card"><span class="spinner"></span> ' + esc(t('loading')) + '</div>';
      try {
        var res = await U.apiJson('/api/query/whois', { method: 'POST', body: { query: q } });
        var r = res.result;
        var geo = r.geo || {};
        var rdap = r.rdap || {};

        outEl.innerHTML =
          '<div class="grid-2">' +
            '<div class="card">' +
              '<div class="card-header"><h3 class="card-title">GeoIP</h3><span class="pill pill-indigo mono">' + esc(r.resolved_ip || geo.ip || '—') + '</span></div>' +
              U.renderKvGrid([
                { label: 'IP', value: geo.ip },
                { label: 'Location', value: [geo.city, geo.region, geo.country].filter(Boolean).join(', ') },
                { label: 'ISP / Org', value: [geo.isp, geo.org].filter(Boolean).join(' / ') },
                { label: 'ASN', value: geo.asn },
                { label: 'Timezone', value: geo.timezone },
                { label: 'Coords', value: (geo.lat && geo.lon) ? geo.lat + ', ' + geo.lon : null }
              ]) +
            '</div>' +
            '<div class="card">' +
              '<div class="card-header"><h3 class="card-title">RDAP</h3><span class="pill pill-neutral mono">' + esc(r.query_type || '—') + '</span></div>' +
              U.renderKvGrid([
                { label: 'Name / Handle', value: [rdap.name, rdap.handle].filter(Boolean).join(' · ') },
                { label: 'Registrar', value: rdap.registrar },
                { label: 'Status', value: Array.isArray(rdap.status) ? rdap.status.join(', ') : rdap.status },
                { label: 'Created', value: rdap.created },
                { label: 'Updated', value: rdap.updated },
                { label: 'Expires', value: rdap.expires },
                { label: 'Nameservers', value: Array.isArray(rdap.nameservers) ? rdap.nameservers.join(', ') : rdap.nameservers }
              ]) +
            '</div>' +
          '</div>' +
          '<div class="card">' +
            '<div class="card-header">' +
              '<h3 class="card-title">' + esc(t('raw_whois')) + '</h3>' +
              '<button id="wh-toggle-raw" class="btn btn-sm" type="button">' + esc(t('show_raw')) + '</button>' +
            '</div>' +
            '<pre id="wh-raw" class="pre-box">' + esc(r.raw_whois || '—') + '</pre>' +
          '</div>';

        U.bindCopyButtons(outEl);
        document.getElementById('wh-toggle-raw').addEventListener('click', function () {
          document.getElementById('wh-raw').classList.toggle('hidden');
        });
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('wh-myip').addEventListener('click', async function () {
      try {
        var res = await U.apiJson('/api/public-ip');
        if (res.ip) {
          qEl.value = res.ip;
          run();
        }
      } catch (err) {
        U.showToast(err.message, 'error');
      }
    });
    document.getElementById('wh-run').addEventListener('click', run);
    qEl.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    run();
  }

  /* 7. MAC / OUI Lookup */
  function renderMac(container, ctx) {
    var initMac = (ctx && ctx.prefill) || '00:50:56:C0:00:08';

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="mac-inp" class="input mono input-grow" value="' + esc(initMac) + '" placeholder="00:50:56:C0:00:08">' +
          '<label class="checkbox-label"><input id="mac-online" type="checkbox"> ' + esc(t('online_oui')) + '</label>' +
          '<button id="mac-run" class="btn btn-primary" type="button">' + esc(t('run')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="mac-out"></div>';

    var outEl = document.getElementById('mac-out');

    async function run() {
      var mac = document.getElementById('mac-inp').value.trim();
      if (!mac) return;
      try {
        var res = await U.apiJson('/api/query/mac', {
          method: 'POST',
          body: { mac: mac, online: document.getElementById('mac-online').checked }
        });
        var r = res.result;
        var fmts = r.formats || {};
        outEl.innerHTML = '<div class="card">' +
          '<div class="card-header">' +
            '<div><h3 class="card-title">' + esc(r.vendor || 'Unknown Vendor') + '</h3><div class="mono muted" style="font-size:12px">OUI: ' + esc(r.oui) + ' (' + esc(r.source || 'local') + ')</div></div>' +
            '<div style="display:flex;gap:6px;flex-wrap:wrap">' +
              '<span class="pill ' + (r.is_multicast ? 'pill-amber' : 'pill-emerald') + '">' + (r.is_multicast ? 'Multicast' : 'Unicast') + '</span>' +
              '<span class="pill ' + (r.is_local_admin ? 'pill-indigo' : 'pill-neutral') + '">' + (r.is_local_admin ? 'LAA (Locally Administered)' : 'UAA (Universal)') + '</span>' +
            '</div>' +
          '</div>' +
          U.renderKvGrid([
            { label: 'Colon', value: fmts.colon },
            { label: 'Dash', value: fmts.dash },
            { label: 'Cisco', value: fmts.cisco },
            { label: 'Bare', value: fmts.bare },
            { label: 'Binary', value: fmts.binary },
            { label: 'EUI-64 IPv6', value: r.eui64_ipv6 }
          ]) +
        '</div>';
        U.bindCopyButtons(outEl);
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('mac-run').addEventListener('click', run);
    document.getElementById('mac-inp').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    run();
  }

  Object.assign(window.NetKitTools, {
    dns: renderDns,
    'dns-prop': renderDnsProp,
    'email-sec': renderEmailSec,
    ssl: renderSsl,
    http: renderHttp,
    whois: renderWhois,
    mac: renderMac
  });
})();
