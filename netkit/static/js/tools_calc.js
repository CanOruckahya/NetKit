/* NetKit IP, Subnetting & Bandwidth Calculators */
(function () {
  'use strict';

  var U = window.NetKitUtils;
  var esc = U.escapeHtml;
  var t = function (k, p) { return window.I18N.t(k, p); };

  function renderBinaryBitsRow(label, dottedBin, prefixLen) {
    if (!dottedBin) return '';
    var clean = dottedBin.replace(/\./g, '');
    var html = '<div class="bin-row"><span class="bin-row-label">' + esc(label) + '</span><div class="bin-bits">';
    var bitIdx = 0;
    for (var o = 0; o < 4; o++) {
      html += '<div class="bin-octet">';
      for (var b = 0; b < 8; b++) {
        var ch = clean.charAt(bitIdx) || '0';
        var cls = bitIdx < prefixLen ? 'bit bit-net' : 'bit bit-host';
        html += '<span class="' + cls + '">' + esc(ch) + '</span>';
        bitIdx++;
      }
      html += '</div>';
    }
    html += '</div></div>';
    return html;
  }

  /* 1. IPv4 Subnet Calculator */
  function renderSubnet(container, ctx) {
    var initVal = (ctx && ctx.prefill) || '192.168.1.128/25';
    var examples = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '192.168.1.128/25', '10.10.10.0/30', '192.168.1.0/28'];
    var displayMode = 'all';
    var lastResult = null;

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="sub-cidr" class="input mono input-grow" type="text" value="' + esc(initVal) + '" placeholder="192.168.1.128/25">' +
          '<input id="sub-mask" class="input mono" style="width:190px" type="text" placeholder="' + esc(t('optional_mask')) + '">' +
          '<select id="sub-mode" class="select">' +
            '<option value="all">' + esc(t('mode_all')) + '</option>' +
            '<option value="network">' + esc(t('mode_network')) + '</option>' +
            '<option value="binary">' + esc(t('mode_binary')) + '</option>' +
          '</select>' +
          '<button id="sub-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
        '</div>' +
        '<div class="chips-row">' +
          '<span class="muted" style="font-size:11.5px">' + esc(t('examples')) + ':</span>' +
          examples.map(function (ex) {
            return '<button type="button" class="chip mono sub-ex" data-ex="' + esc(ex) + '">' + esc(ex) + '</button>';
          }).join('') +
        '</div>' +
      '</div>' +
      '<div id="sub-out"></div>';

    var cidrEl = document.getElementById('sub-cidr');
    var maskEl = document.getElementById('sub-mask');
    var modeEl = document.getElementById('sub-mode');
    var outEl = document.getElementById('sub-out');

    function draw() {
      if (!lastResult) return;
      var r = lastResult;
      var html = '';

      if (displayMode === 'all' || displayMode === 'network') {
        var scopePill = r.is_private
          ? '<span class="pill pill-emerald">' + esc(r.private_type || 'Private') + '</span>'
          : '<span class="pill pill-indigo">Public</span>';
        html += '<div class="card">' +
          '<div class="card-header">' +
            '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">' +
              '<h3 class="card-title mono">' + esc(r.cidr) + '</h3>' +
              scopePill +
              '<span class="pill pill-neutral">' + esc(r.ip_class) + '</span>' +
            '</div>' +
            '<div style="display:flex;gap:6px">' +
              '<button id="sub-copy-json" class="btn btn-sm" type="button">' + esc(t('copy_json')) + '</button>' +
            '</div>' +
          '</div>' +
          U.renderKvGrid([
            { label: 'CIDR', value: r.cidr },
            { label: 'Network Address', value: r.network },
            { label: 'Broadcast Address', value: r.broadcast },
            { label: 'Netmask', value: r.netmask },
            { label: 'Wildcard Mask', value: r.wildcard },
            { label: 'Prefix / Host Bits', value: '/' + r.prefixlen + ' (' + r.host_bits + ' host bits)' },
            { label: 'First Usable', value: r.first_usable },
            { label: 'Last Usable', value: r.last_usable },
            { label: 'Total IPs', value: Number(r.total_ips).toLocaleString() },
            { label: 'Usable Hosts', value: Number(r.usable_hosts).toLocaleString() },
            { label: 'Network Hex', value: r.network_hex },
            { label: 'Netmask Hex', value: r.netmask_hex }
          ]) +
        '</div>';
      }

      if (displayMode === 'all' || displayMode === 'binary') {
        html += '<div class="card">' +
          '<div class="card-header">' +
            '<h3 class="card-title">32-Bit Binary Map</h3>' +
            '<div style="display:flex;gap:8px">' +
              '<span class="pill pill-indigo">' + esc(t('net_bits')) + ': ' + esc(r.prefixlen) + '</span>' +
              '<span class="pill pill-emerald">' + esc(t('host_bits')) + ': ' + esc(r.host_bits) + '</span>' +
            '</div>' +
          '</div>' +
          '<div class="bin-bar-wrap">' +
            renderBinaryBitsRow('Network', r.network_bin, r.prefixlen) +
            renderBinaryBitsRow('Netmask', r.netmask_bin, r.prefixlen) +
            renderBinaryBitsRow('Broadcast', r.broadcast_bin, r.prefixlen) +
          '</div>' +
        '</div>';
      }

      outEl.innerHTML = html;
      U.bindCopyButtons(outEl);
      var jsonBtn = document.getElementById('sub-copy-json');
      if (jsonBtn) {
        jsonBtn.addEventListener('click', function () {
          U.copyText(JSON.stringify(r, null, 2));
        });
      }
    }

    async function run() {
      try {
        var res = await U.apiJson('/api/calc/subnet', {
          method: 'POST',
          body: { cidr: cidrEl.value.trim(), mask: maskEl.value.trim() }
        });
        lastResult = res.result;
        draw();
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('sub-run').addEventListener('click', run);
    cidrEl.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    maskEl.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    modeEl.addEventListener('change', function () {
      displayMode = modeEl.value;
      draw();
    });
    container.querySelectorAll('.sub-ex').forEach(function (btn) {
      btn.addEventListener('click', function () {
        cidrEl.value = btn.getAttribute('data-ex');
        maskEl.value = '';
        run();
      });
    });

    run();
  }

  /* 2. IPv6 Subnet Calculator */
  function renderIpv6(container, ctx) {
    var initVal = (ctx && ctx.prefill) || '2001:db8:85a3::/48';

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="v6-cidr" class="input mono input-grow" type="text" value="' + esc(initVal) + '" placeholder="2001:db8:85a3::/48">' +
          '<input id="v6-prefix" class="input mono" style="width:140px" type="number" min="1" max="128" value="64" placeholder="' + esc(t('new_prefix')) + '">' +
          '<input id="v6-mac" class="input mono" style="width:190px" type="text" placeholder="' + esc(t('optional_mac')) + '">' +
          '<button id="v6-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="v6-out"></div>';

    var cidrEl = document.getElementById('v6-cidr');
    var prefEl = document.getElementById('v6-prefix');
    var macEl = document.getElementById('v6-mac');
    var outEl = document.getElementById('v6-out');

    async function run() {
      try {
        var payload = {
          cidr: cidrEl.value.trim(),
          new_prefix: prefEl.value.trim() ? Number(prefEl.value.trim()) : null,
          mac: macEl.value.trim()
        };
        var res = await U.apiJson('/api/calc/ipv6', { method: 'POST', body: payload });
        var r = res.result;

        var kv = [
          { label: 'CIDR', value: r.cidr },
          { label: 'Scope', value: r.scope },
          { label: 'Compressed', value: r.compressed },
          { label: 'Exploded', value: r.exploded },
          { label: 'Network Start', value: r.network },
          { label: 'Last Address', value: r.last_address },
          { label: 'Prefix / Host Bits', value: '/' + r.prefixlen + ' (' + r.host_bits + ' host bits)' },
          { label: 'Total Addresses', value: r.total_addresses + ' (' + r.power_of_2 + ')' }
        ];
        if (r.eui64_interface_id) {
          kv.push({ label: 'EUI-64 Interface ID', value: r.eui64_interface_id });
          kv.push({ label: 'EUI-64 Global Address', value: r.eui64_address });
        }

        var html = '<div class="card">' +
          '<div class="card-header"><h3 class="card-title mono">' + esc(r.cidr) + '</h3>' +
          '<span class="pill pill-indigo">' + esc(r.scope) + '</span></div>' +
          U.renderKvGrid(kv) +
        '</div>';

        if (r.subnets && r.subnets.length) {
          html += '<div class="card">' +
            '<div class="card-header">' +
              '<h3 class="card-title">Subnets (' + esc(r.total_subnets) + (r.subnets_truncated ? ' — preview' : '') + ')</h3>' +
              '<button id="v6-csv" class="btn btn-sm" type="button">' + esc(t('export_csv')) + '</button>' +
            '</div>' +
            '<div class="table-wrap"><table><thead><tr><th>#</th><th>CIDR</th><th>Network</th><th>Last Address</th></tr></thead><tbody>' +
            r.subnets.map(function (s) {
              return '<tr><td class="mono">' + esc(s.index) + '</td><td class="mono">' + esc(s.cidr) + '</td><td class="mono">' + esc(s.network) + '</td><td class="mono">' + esc(s.last) + '</td></tr>';
            }).join('') +
            '</tbody></table></div></div>';
        }

        outEl.innerHTML = html;
        U.bindCopyButtons(outEl);
        var csvBtn = document.getElementById('v6-csv');
        if (csvBtn && r.subnets) {
          csvBtn.addEventListener('click', function () {
            U.exportCsv('ipv6_subnets.csv', ['Index', 'CIDR', 'Network', 'Last'], r.subnets.map(function (s) {
              return [s.index, s.cidr, s.network, s.last];
            }));
          });
        }
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('v6-run').addEventListener('click', run);
    [cidrEl, prefEl, macEl].forEach(function (el) {
      el.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    });
    run();
  }

  /* 3. VLSM & Supernet */
  function renderVlsm(container) {
    var activeTab = 'vlsm';
    var reqs = [
      { name: 'Yönetim', hosts: 50 },
      { name: 'Muhasebe', hosts: 25 },
      { name: 'Sunucular', hosts: 10 },
      { name: 'Bağlantı', hosts: 2 }
    ];

    container.innerHTML =
      '<div class="subtabs">' +
        '<button type="button" class="subtab active" data-tab="vlsm">' + esc(t('vlsm_planner')) + '</button>' +
        '<button type="button" class="subtab" data-tab="supernet">' + esc(t('supernet_sum')) + '</button>' +
      '</div>' +
      '<div id="vlsm-panel"></div>';

    var panel = document.getElementById('vlsm-panel');

    function renderVlsmTab() {
      panel.innerHTML =
        '<div class="toolbar-card">' +
          '<div class="toolbar-row">' +
            '<div class="field" style="flex:1;min-width:200px">' +
              '<label class="field-label">' + esc(t('base_cidr')) + '</label>' +
              '<input id="vlsm-cidr" class="input mono" type="text" value="192.168.1.0/24">' +
            '</div>' +
            '<button id="vlsm-run" class="btn btn-primary" type="button" style="align-self:flex-end">' + esc(t('calculate')) + '</button>' +
          '</div>' +
          '<div class="grid-2">' +
            '<div>' +
              '<div class="field-label" style="margin-bottom:6px">' + esc(t('requirements_label')) + '</div>' +
              '<div id="vlsm-rows" style="display:flex;flex-direction:column;gap:6px"></div>' +
              '<button id="vlsm-add" class="btn btn-sm" type="button" style="margin-top:8px">+ ' + esc(t('add_row')) + '</button>' +
            '</div>' +
            '<div class="field">' +
              '<label class="field-label">' + esc(t('bulk_text')) + '</label>' +
              '<textarea id="vlsm-bulk" class="textarea">Yönetim 50\nMuhasebe 25\nSunucular 10\nBağlantı 2</textarea>' +
              '<button id="vlsm-parse" class="btn btn-sm" type="button" style="align-self:flex-start">' + esc(t('bulk_text')) + '</button>' +
            '</div>' +
          '</div>' +
        '</div>' +
        '<div id="vlsm-out" style="margin-top:14px"></div>';

      var rowsEl = document.getElementById('vlsm-rows');
      var outEl = document.getElementById('vlsm-out');

      function drawRows() {
        rowsEl.innerHTML = reqs.map(function (r, idx) {
          return '<div class="toolbar-row">' +
            '<input class="input input-sm vlsm-name" data-idx="' + idx + '" value="' + esc(r.name) + '" placeholder="Name" style="flex:1">' +
            '<input class="input input-sm mono vlsm-hosts" data-idx="' + idx + '" type="number" min="1" value="' + esc(r.hosts) + '" style="width:95px">' +
            '<button type="button" class="btn btn-sm btn-ghost vlsm-del" data-idx="' + idx + '">×</button>' +
          '</div>';
        }).join('');

        rowsEl.querySelectorAll('.vlsm-name').forEach(function (inp) {
          inp.addEventListener('input', function () { reqs[Number(inp.dataset.idx)].name = inp.value; });
        });
        rowsEl.querySelectorAll('.vlsm-hosts').forEach(function (inp) {
          inp.addEventListener('input', function () { reqs[Number(inp.dataset.idx)].hosts = Number(inp.value) || 1; });
        });
        rowsEl.querySelectorAll('.vlsm-del').forEach(function (btn) {
          btn.addEventListener('click', function () {
            reqs.splice(Number(btn.dataset.idx), 1);
            drawRows();
          });
        });
      }

      document.getElementById('vlsm-add').addEventListener('click', function () {
        reqs.push({ name: 'Subnet ' + (reqs.length + 1), hosts: 14 });
        drawRows();
      });

      document.getElementById('vlsm-parse').addEventListener('click', function () {
        var lines = document.getElementById('vlsm-bulk').value.split(/\r?\n/);
        var parsed = [];
        lines.forEach(function (ln) {
          var m = ln.trim().match(/^(.+?)\s+(\d+)$/);
          if (m) parsed.push({ name: m[1].trim(), hosts: Number(m[2]) });
        });
        if (parsed.length) {
          reqs = parsed;
          drawRows();
          runVlsm();
        }
      });

      async function runVlsm() {
        try {
          var res = await U.apiJson('/api/calc/vlsm', {
            method: 'POST',
            body: { cidr: document.getElementById('vlsm-cidr').value.trim(), requirements: reqs }
          });
          var r = res.result;
          var html = '<div class="kpi-strip">' +
            '<div class="kpi-card"><div class="kpi-label">' + esc(t('total')) + '</div><div class="kpi-value mono">' + esc(r.total_space) + '</div></div>' +
            '<div class="kpi-card"><div class="kpi-label">' + esc(t('used_space')) + '</div><div class="kpi-value mono">' + esc(r.used_space) + '</div></div>' +
            '<div class="kpi-card"><div class="kpi-label">' + esc(t('remaining_space')) + '</div><div class="kpi-value mono">' + esc(r.remaining_space) + '</div></div>' +
            '<div class="kpi-card"><div class="kpi-label">' + esc(t('utilization')) + '</div><div class="kpi-value mono">' + esc(r.utilization_pct) + '%</div></div>' +
          '</div>' +
          '<div class="card" style="margin-top:12px">' +
            '<div class="card-header">' +
              '<h3 class="card-title">' + esc(r.cidr) + '</h3>' +
              '<div style="display:flex;gap:6px">' +
                '<button id="vlsm-csv" class="btn btn-sm" type="button">' + esc(t('export_csv')) + '</button>' +
                '<button id="vlsm-json" class="btn btn-sm" type="button">' + esc(t('export_json')) + '</button>' +
              '</div>' +
            '</div>' +
            '<div class="progress-track" style="margin-bottom:14px"><div class="progress-fill" style="width:' + Math.min(100, Number(r.utilization_pct) || 0) + '%"></div></div>' +
            '<div class="table-wrap"><table><thead><tr>' +
              '<th>Name</th><th>Req</th><th>Alloc</th><th>Wasted</th><th>CIDR</th><th>Mask</th><th>Usable Range</th><th>Broadcast</th>' +
            '</tr></thead><tbody>' +
            r.allocations.map(function (a) {
              return '<tr>' +
                '<td><strong>' + esc(a.name) + '</strong></td>' +
                '<td class="mono">' + esc(a.requested_hosts) + '</td>' +
                '<td class="mono">' + esc(a.allocated_hosts) + '</td>' +
                '<td class="mono">' + esc(a.wasted_hosts) + '</td>' +
                '<td class="mono">' + esc(a.cidr) + '</td>' +
                '<td class="mono">' + esc(a.mask) + '</td>' +
                '<td class="mono">' + esc(a.first_usable) + ' — ' + esc(a.last_usable) + '</td>' +
                '<td class="mono">' + esc(a.broadcast) + '</td>' +
              '</tr>';
            }).join('') +
            '</tbody></table></div>' +
          '</div>';

          outEl.innerHTML = html;
          document.getElementById('vlsm-csv').addEventListener('click', function () {
            U.exportCsv('vlsm_plan.csv', ['Name', 'Requested', 'Allocated', 'Wasted', 'CIDR', 'Mask', 'First', 'Last', 'Broadcast'],
              r.allocations.map(function (a) {
                return [a.name, a.requested_hosts, a.allocated_hosts, a.wasted_hosts, a.cidr, a.mask, a.first_usable, a.last_usable, a.broadcast];
              }));
          });
          document.getElementById('vlsm-json').addEventListener('click', function () {
            U.exportJson('vlsm_plan.json', r);
          });
        } catch (err) {
          outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
        }
      }

      document.getElementById('vlsm-run').addEventListener('click', runVlsm);
      drawRows();
      runVlsm();
    }

    function renderSupernetTab() {
      panel.innerHTML =
        '<div class="toolbar-card">' +
          '<div class="field">' +
            '<label class="field-label">' + esc(t('cidrs_multiline')) + '</label>' +
            '<textarea id="sup-cidrs" class="textarea">192.168.0.0/24\n192.168.1.0/24\n192.168.2.0/24\n192.168.3.0/24</textarea>' +
          '</div>' +
          '<div class="toolbar-row">' +
            '<button id="sup-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
          '</div>' +
        '</div>' +
        '<div id="sup-out" style="margin-top:14px"></div>';

      async function runSup() {
        var outEl = document.getElementById('sup-out');
        var list = document.getElementById('sup-cidrs').value.split(/[\r\n,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
        try {
          var res = await U.apiJson('/api/calc/supernet', { method: 'POST', body: { cidrs: list } });
          var r = res.result;
          outEl.innerHTML = '<div class="card">' +
            U.renderKvGrid([
              { label: 'Spanning Supernet', value: r.spanning_supernet },
              { label: 'Spanning Netmask', value: r.spanning_netmask },
              { label: 'Spanning Range', value: r.spanning_range },
              { label: 'Total IPs', value: Number(r.total_ips).toLocaleString() },
              { label: 'Collapsed Blocks', value: (r.collapsed || []).join(', ') }
            ]) +
          '</div>';
          U.bindCopyButtons(outEl);
        } catch (err) {
          outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
        }
      }

      document.getElementById('sup-run').addEventListener('click', runSup);
      runSup();
    }

    container.querySelectorAll('.subtab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        container.querySelectorAll('.subtab').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        activeTab = btn.dataset.tab;
        if (activeTab === 'vlsm') renderVlsmTab();
        else renderSupernetTab();
      });
    });

    renderVlsmTab();
  }

  /* 4. Subnet Splitter */
  function renderSplitter(container, ctx) {
    var initVal = (ctx && ctx.prefill) || '192.168.0.0/22';

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="spl-cidr" class="input mono input-grow" value="' + esc(initVal) + '" placeholder="192.168.0.0/22">' +
          '<select id="spl-mode" class="select">' +
            '<option value="count">' + esc(t('split_by_count')) + '</option>' +
            '<option value="prefix">' + esc(t('split_by_prefix')) + '</option>' +
          '</select>' +
          '<input id="spl-val" class="input mono" type="number" min="1" value="4" style="width:110px">' +
          '<button id="spl-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="spl-out"></div>';

    var outEl = document.getElementById('spl-out');

    async function run() {
      try {
        var res = await U.apiJson('/api/calc/split', {
          method: 'POST',
          body: {
            cidr: document.getElementById('spl-cidr').value.trim(),
            mode: document.getElementById('spl-mode').value,
            value: Number(document.getElementById('spl-val').value)
          }
        });
        var r = res.result;
        outEl.innerHTML = '<div class="card">' +
          '<div class="card-header">' +
            '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
              '<h3 class="card-title mono">' + esc(r.cidr) + ' → /' + esc(r.new_prefix) + '</h3>' +
              '<span class="pill pill-indigo">' + esc(r.total_subnets) + ' subnets</span>' +
              '<span class="pill pill-emerald">' + esc(r.hosts_per_subnet) + ' hosts/subnet</span>' +
            '</div>' +
            '<div style="display:flex;gap:6px">' +
              '<button id="spl-csv" class="btn btn-sm" type="button">' + esc(t('export_csv')) + '</button>' +
              '<button id="spl-json" class="btn btn-sm" type="button">' + esc(t('export_json')) + '</button>' +
            '</div>' +
          '</div>' +
          '<div class="table-wrap"><table><thead><tr><th>#</th><th>CIDR</th><th>Network</th><th>Netmask</th><th>Usable Range</th><th>Broadcast</th><th>Hosts</th></tr></thead><tbody>' +
          r.subnets.map(function (s) {
            return '<tr><td class="mono">' + esc(s.index) + '</td><td class="mono">' + esc(s.cidr) + '</td><td class="mono">' + esc(s.network) + '</td><td class="mono">' + esc(s.netmask) + '</td><td class="mono">' + esc(s.first_usable) + ' — ' + esc(s.last_usable) + '</td><td class="mono">' + esc(s.broadcast) + '</td><td class="mono">' + esc(s.usable_hosts) + '</td></tr>';
          }).join('') +
          '</tbody></table></div></div>';

        document.getElementById('spl-csv').addEventListener('click', function () {
          U.exportCsv('subnets.csv', ['Index', 'CIDR', 'Network', 'Netmask', 'First', 'Last', 'Broadcast', 'Hosts'],
            r.subnets.map(function (s) { return [s.index, s.cidr, s.network, s.netmask, s.first_usable, s.last_usable, s.broadcast, s.usable_hosts]; }));
        });
        document.getElementById('spl-json').addEventListener('click', function () {
          U.exportJson('subnets.json', r);
        });
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('spl-run').addEventListener('click', run);
    document.getElementById('spl-mode').addEventListener('change', function (e) {
      document.getElementById('spl-val').value = e.target.value === 'prefix' ? '24' : '4';
    });
    run();
  }

  /* 5. IP Range & Match */
  function renderIpRange(container) {
    container.innerHTML =
      '<div class="subtabs">' +
        '<button type="button" class="subtab active" data-tab="range_to_cidr">' + esc(t('range_to_cidr')) + '</button>' +
        '<button type="button" class="subtab" data-tab="check_ip">' + esc(t('check_ip_subnet')) + '</button>' +
      '</div>' +
      '<div id="rng-panel"></div>';

    var panel = document.getElementById('rng-panel');

    function renderRangeTab() {
      panel.innerHTML =
        '<div class="toolbar-card">' +
          '<div class="toolbar-row">' +
            '<input id="rng-start" class="input mono input-grow" value="192.168.1.10" placeholder="' + esc(t('start_ip')) + '">' +
            '<input id="rng-end" class="input mono input-grow" value="192.168.1.120" placeholder="' + esc(t('end_ip')) + '">' +
            '<button id="rng-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
          '</div>' +
        '</div><div id="rng-out" style="margin-top:14px"></div>';

      async function run() {
        var outEl = document.getElementById('rng-out');
        try {
          var res = await U.apiJson('/api/calc/range', {
            method: 'POST',
            body: { mode: 'range_to_cidr', start_ip: document.getElementById('rng-start').value.trim(), end_ip: document.getElementById('rng-end').value.trim() }
          });
          var r = res.result;
          outEl.innerHTML = '<div class="card">' +
            '<div class="card-header"><h3 class="card-title">' + esc(r.start_ip) + ' — ' + esc(r.end_ip) + '</h3>' +
            '<span class="pill pill-indigo">' + esc(r.total_ips) + ' IPs / ' + esc(r.cidr_count) + ' CIDRs</span></div>' +
            U.renderKvGrid((r.cidrs || []).map(function (c, i) { return { label: 'CIDR #' + (i + 1), value: c }; })) +
          '</div>';
          U.bindCopyButtons(outEl);
        } catch (err) {
          outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
        }
      }
      document.getElementById('rng-run').addEventListener('click', run);
      run();
    }

    function renderCheckTab() {
      panel.innerHTML =
        '<div class="toolbar-card">' +
          '<div class="toolbar-row">' +
            '<input id="chk-ip" class="input mono input-grow" value="192.168.1.42" placeholder="' + esc(t('ip_address')) + '">' +
            '<input id="chk-cidr" class="input mono input-grow" value="192.168.1.0/26" placeholder="CIDR">' +
            '<button id="chk-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
          '</div>' +
        '</div><div id="chk-out" style="margin-top:14px"></div>';

      async function run() {
        var outEl = document.getElementById('chk-out');
        try {
          var res = await U.apiJson('/api/calc/range', {
            method: 'POST',
            body: { mode: 'check_ip', ip: document.getElementById('chk-ip').value.trim(), cidr: document.getElementById('chk-cidr').value.trim() }
          });
          var r = res.result;
          var pill = r.in_subnet
            ? '<span class="pill pill-emerald">IN SUBNET (' + esc(r.role) + ')</span>'
            : '<span class="pill pill-rose">OUTSIDE</span>';
          outEl.innerHTML = '<div class="card">' +
            '<div class="card-header"><h3 class="card-title mono">' + esc(r.ip) + ' ∈ ' + esc(r.cidr) + '</h3>' + pill + '</div>' +
            U.renderKvGrid([
              { label: 'Role', value: r.role },
              { label: 'Offset from Network', value: r.offset !== null ? String(r.offset) : '—' },
              { label: 'Network', value: r.network },
              { label: 'Broadcast', value: r.broadcast }
            ]) +
          '</div>';
          U.bindCopyButtons(outEl);
        } catch (err) {
          outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
        }
      }
      document.getElementById('chk-run').addEventListener('click', run);
      run();
    }

    container.querySelectorAll('.subtab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        container.querySelectorAll('.subtab').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        if (btn.dataset.tab === 'range_to_cidr') renderRangeTab();
        else renderCheckTab();
      });
    });

    renderRangeTab();
  }

  /* 6. IP Converter */
  function renderConverter(container, ctx) {
    var initVal = (ctx && ctx.prefill) || '192.168.1.10';

    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="conv-val" class="input mono input-grow" value="' + esc(initVal) + '" placeholder="192.168.1.10 / 0xC0A8010A / 3232235786 / 2001:db8::1">' +
          '<button id="conv-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div id="conv-out"></div>';

    var inp = document.getElementById('conv-val');
    var outEl = document.getElementById('conv-out');

    async function run() {
      try {
        var res = await U.apiJson('/api/calc/convert', { method: 'POST', body: { value: inp.value.trim() } });
        var r = res.result;
        var items = [
          { label: 'IPv4', value: r.ipv4 },
          { label: 'Integer', value: r.integer },
          { label: 'Hex', value: r.hex },
          { label: 'Hex (Dotted)', value: r.hex_dotted },
          { label: 'Binary (Dotted)', value: r.binary_dotted },
          { label: 'Binary (Raw)', value: r.binary },
          { label: 'IPv4-mapped IPv6', value: r.ipv6_mapped },
          { label: '6to4 Prefix', value: r.ipv6_6to4 },
          { label: 'Reverse PTR', value: r.reverse_ptr },
          { label: 'IPv6 Compressed', value: r.ipv6_compressed },
          { label: 'IPv6 Exploded', value: r.ipv6_exploded }
        ].filter(function (x) { return x.value !== null && x.value !== undefined; });

        outEl.innerHTML = '<div class="card">' +
          '<div class="card-header"><h3 class="card-title">' + esc(t('detected_format')) + '</h3>' +
          '<span class="pill pill-indigo mono">' + esc(r.detected_type) + '</span></div>' +
          U.renderKvGrid(items) +
        '</div>';
        U.bindCopyButtons(outEl);
      } catch (err) {
        outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
      }
    }

    document.getElementById('conv-run').addEventListener('click', run);
    inp.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    run();
  }

  /* 7. CIDR Reference Table */
  function renderCidrTable(container) {
    container.innerHTML =
      '<div class="toolbar-card">' +
        '<div class="toolbar-row">' +
          '<input id="cidr-filter" class="input input-grow" placeholder="' + esc(t('search_placeholder')) + ' (/24, 255.255, Class C...)">' +
          '<button id="cidr-csv" class="btn" type="button">' + esc(t('export_csv')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="table-wrap"><table><thead><tr>' +
        '<th>Prefix</th><th>Netmask</th><th>Wildcard</th><th>Total IPs</th><th>Usable Hosts</th><th>Note</th>' +
      '</tr></thead><tbody id="cidr-tbody"></tbody></table></div>';

    var rows = [];
    var tbody = document.getElementById('cidr-tbody');
    var filterEl = document.getElementById('cidr-filter');

    function draw() {
      var q = filterEl.value.trim().toLowerCase();
      var list = rows.filter(function (r) {
        if (!q) return true;
        return r.prefix.toLowerCase().indexOf(q) !== -1 ||
               r.netmask.toLowerCase().indexOf(q) !== -1 ||
               r.wildcard.toLowerCase().indexOf(q) !== -1 ||
               (r.class_note || '').toLowerCase().indexOf(q) !== -1;
      });
      tbody.innerHTML = list.map(function (r) {
        return '<tr>' +
          '<td class="mono"><strong>' + esc(r.prefix) + '</strong></td>' +
          '<td class="mono">' + esc(r.netmask) + '</td>' +
          '<td class="mono">' + esc(r.wildcard) + '</td>' +
          '<td class="mono">' + esc(Number(r.total_ips).toLocaleString()) + '</td>' +
          '<td class="mono">' + esc(Number(r.usable_hosts).toLocaleString()) + '</td>' +
          '<td>' + (r.class_note ? '<span class="pill pill-indigo">' + esc(r.class_note) + '</span>' : '<span class="muted">—</span>') + '</td>' +
        '</tr>';
      }).join('');
    }

    U.apiJson('/api/calc/cidr-table').then(function (res) {
      rows = res.rows || [];
      draw();
    }).catch(function (err) {
      U.showToast(err.message, 'error');
    });

    filterEl.addEventListener('input', draw);
    document.getElementById('cidr-csv').addEventListener('click', function () {
      U.exportCsv('cidr_reference.csv', ['Prefix', 'Netmask', 'Wildcard', 'Total IPs', 'Usable Hosts', 'Note'],
        rows.map(function (r) { return [r.prefix, r.netmask, r.wildcard, r.total_ips, r.usable_hosts, r.class_note]; }));
    });
  }

  /* 8. Bandwidth & BDP Calculator */
  function renderBandwidth(container) {
    container.innerHTML =
      '<div class="subtabs">' +
        '<button type="button" class="subtab active" data-tab="convert">' + esc(t('bw_convert')) + '</button>' +
        '<button type="button" class="subtab" data-tab="transfer">' + esc(t('bw_transfer')) + '</button>' +
        '<button type="button" class="subtab" data-tab="bdp">' + esc(t('bw_bdp')) + '</button>' +
      '</div>' +
      '<div id="bw-panel"></div>';

    var panel = document.getElementById('bw-panel');
    var bwUnits = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps', 'B/s', 'KB/s', 'MB/s', 'GB/s'];
    var sizeUnits = ['B', 'KB', 'MB', 'GB', 'TB'];

    function renderConvert() {
      panel.innerHTML =
        '<div class="toolbar-card"><div class="toolbar-row">' +
          '<input id="bw-val" class="input mono input-grow" type="number" step="any" value="100">' +
          '<select id="bw-unit" class="select">' + bwUnits.map(function (u) {
            return '<option value="' + u + '"' + (u === 'Mbps' ? ' selected' : '') + '>' + u + '</option>';
          }).join('') + '</select>' +
          '<button id="bw-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
        '</div></div><div id="bw-out" style="margin-top:14px"></div>';

      async function run() {
        var outEl = document.getElementById('bw-out');
        try {
          var res = await U.apiJson('/api/calc/bandwidth', {
            method: 'POST',
            body: { mode: 'convert', value: Number(document.getElementById('bw-val').value), unit: document.getElementById('bw-unit').value }
          });
          var vals = res.result.values || {};
          outEl.innerHTML = '<div class="card">' +
            U.renderKvGrid(Object.keys(vals).map(function (k) { return { label: k, value: String(vals[k]) }; })) +
          '</div>';
          U.bindCopyButtons(outEl);
        } catch (err) {
          outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
        }
      }
      document.getElementById('bw-run').addEventListener('click', run);
      run();
    }

    function renderTransfer() {
      panel.innerHTML =
        '<div class="toolbar-card"><div class="toolbar-row">' +
          '<input id="tr-size" class="input mono" type="number" step="any" value="10" style="width:110px">' +
          '<select id="tr-sunit" class="select">' + sizeUnits.map(function (u) {
            return '<option value="' + u + '"' + (u === 'GB' ? ' selected' : '') + '>' + u + '</option>';
          }).join('') + '</select>' +
          '<input id="tr-speed" class="input mono" type="number" step="any" value="100" style="width:110px">' +
          '<select id="tr-spunit" class="select">' + bwUnits.map(function (u) {
            return '<option value="' + u + '"' + (u === 'Mbps' ? ' selected' : '') + '>' + u + '</option>';
          }).join('') + '</select>' +
          '<div class="field"><label class="field-label">Overhead %</label><input id="tr-ov" class="input mono input-sm" type="number" value="5" style="width:80px"></div>' +
          '<button id="tr-run" class="btn btn-primary" type="button">' + esc(t('calculate')) + '</button>' +
        '</div></div><div id="tr-out" style="margin-top:14px"></div>';

      async function run() {
        var outEl = document.getElementById('tr-out');
        try {
          var res = await U.apiJson('/api/calc/bandwidth', {
            method: 'POST',
            body: {
              mode: 'transfer',
              size: Number(document.getElementById('tr-size').value),
              size_unit: document.getElementById('tr-sunit').value,
              speed: Number(document.getElementById('tr-speed').value),
              speed_unit: document.getElementById('tr-spunit').value,
              overhead_pct: Number(document.getElementById('tr-ov').value)
            }
          });
          var r = res.result;
          outEl.innerHTML = '<div class="card">' +
            U.renderKvGrid([
              { label: 'Duration', value: r.duration_human },
              { label: 'Seconds', value: r.seconds + ' s' },
              { label: 'Effective Mbps', value: r.effective_mbps + ' Mbps' },
              { label: 'Effective MB/s', value: r.effective_mbs + ' MB/s' }
            ]) +
          '</div>';
          U.bindCopyButtons(outEl);
        } catch (err) {
          outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
        }
      }
      document.getElementById('tr-run').addEventListener('click', run);
      run();
    }

    function renderBdp() {
      panel.innerHTML =
        '<div class="toolbar-card"><div class="toolbar-row">' +
          '<div class="field"><label class="field-label">Bandwidth (Mbps)</label><input id="bdp-bw" class="input mono" type="number" step="any" value="1000"></div>' +
          '<div class="field"><label class="field-label">RTT (ms)</label><input id="bdp-rtt" class="input mono" type="number" step="any" value="40"></div>' +
          '<button id="bdp-run" class="btn btn-primary" type="button" style="align-self:flex-end">' + esc(t('calculate')) + '</button>' +
        '</div></div><div id="bdp-out" style="margin-top:14px"></div>';

      async function run() {
        var outEl = document.getElementById('bdp-out');
        try {
          var res = await U.apiJson('/api/calc/bandwidth', {
            method: 'POST',
            body: {
              mode: 'bdp',
              bandwidth_mbps: Number(document.getElementById('bdp-bw').value),
              rtt_ms: Number(document.getElementById('bdp-rtt').value)
            }
          });
          var r = res.result;
          outEl.innerHTML = '<div class="card">' +
            U.renderKvGrid([
              { label: 'BDP (Bytes)', value: Number(r.bdp_bytes).toLocaleString() },
              { label: 'BDP (KiB / MiB)', value: r.bdp_kb + ' KiB (' + r.bdp_mb + ' MiB)' },
              { label: 'Recommended TCP Window', value: r.recommended_window_kb + ' KiB' },
              { label: 'Max 64 KiB Stream', value: r.max_64k_window_mbps + ' Mbps' }
            ]) +
          '</div>';
          U.bindCopyButtons(outEl);
        } catch (err) {
          outEl.innerHTML = '<div class="card"><span class="pill pill-rose">' + esc(err.message) + '</span></div>';
        }
      }
      document.getElementById('bdp-run').addEventListener('click', run);
      run();
    }

    container.querySelectorAll('.subtab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        container.querySelectorAll('.subtab').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        if (btn.dataset.tab === 'convert') renderConvert();
        else if (btn.dataset.tab === 'transfer') renderTransfer();
        else renderBdp();
      });
    });

    renderConvert();
  }

  Object.assign(window.NetKitTools, {
    subnet: renderSubnet,
    ipv6: renderIpv6,
    vlsm: renderVlsm,
    splitter: renderSplitter,
    'ip-range': renderIpRange,
    converter: renderConverter,
    'cidr-table': renderCidrTable,
    bandwidth: renderBandwidth
  });
})();
