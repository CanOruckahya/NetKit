/* NetKit App Shell, Navigation, Command Palette & Lifecycle */
(function () {
  'use strict';

  var U = window.NetKitUtils;
  var esc = U.escapeHtml;
  var t = function (k, p) { return window.I18N.t(k, p); };

  var TOOL_GROUPS = [
    {
      id: 'overview',
      titleKey: 'grp_overview',
      tools: [
        { id: 'dashboard', titleKey: 't_dashboard', subKey: 's_dashboard', icon: 'overview', badge: 'LIVE' }
      ]
    },
    {
      id: 'ip',
      titleKey: 'grp_ip',
      tools: [
        { id: 'subnet', titleKey: 't_subnet', subKey: 's_subnet', icon: 'subnet' },
        { id: 'ipv6', titleKey: 't_ipv6', subKey: 's_ipv6', icon: 'ipv6' },
        { id: 'vlsm', titleKey: 't_vlsm', subKey: 's_vlsm', icon: 'vlsm' },
        { id: 'splitter', titleKey: 't_splitter', subKey: 's_splitter', icon: 'splitter' },
        { id: 'ip-range', titleKey: 't_ip_range', subKey: 's_ip_range', icon: 'range' },
        { id: 'converter', titleKey: 't_converter', subKey: 's_converter', icon: 'convert' },
        { id: 'cidr-table', titleKey: 't_cidr_table', subKey: 's_cidr_table', icon: 'table' }
      ]
    },
    {
      id: 'discovery',
      titleKey: 'grp_discovery',
      tools: [
        { id: 'ping-scan', titleKey: 't_ping_scan', subKey: 's_ping_scan', icon: 'radar', badge: 'SSE' },
        { id: 'port-scan', titleKey: 't_port_scan', subKey: 's_port_scan', icon: 'shield', badge: 'SSE' },
        { id: 'arp-scan', titleKey: 't_arp_scan', subKey: 's_arp_scan', icon: 'lan', badge: 'SSE' },
        { id: 'interfaces', titleKey: 't_interfaces', subKey: 's_interfaces', icon: 'nic' },
        { id: 'connections', titleKey: 't_connections', subKey: 's_connections', icon: 'plug' },
        { id: 'wol', titleKey: 't_wol', subKey: 's_wol', icon: 'power' }
      ]
    },
    {
      id: 'diag',
      titleKey: 'grp_diag',
      tools: [
        { id: 'ping-monitor', titleKey: 't_ping_monitor', subKey: 's_ping_monitor', icon: 'activity', badge: '1.2s' },
        { id: 'traceroute', titleKey: 't_traceroute', subKey: 's_traceroute', icon: 'route', badge: 'SSE' },
        { id: 'game-ping', titleKey: 't_game_ping', subKey: 's_game_ping', icon: 'gamepad', badge: 'SSE' },
        { id: 'bandwidth', titleKey: 't_bandwidth', subKey: 's_bandwidth', icon: 'gauge' }
      ]
    },
    {
      id: 'query',
      titleKey: 'grp_query',
      tools: [
        { id: 'dns', titleKey: 't_dns', subKey: 's_dns', icon: 'dns' },
        { id: 'dns-prop', titleKey: 't_dns_prop', subKey: 's_dns_prop', icon: 'globe' },
        { id: 'email-sec', titleKey: 't_email_sec', subKey: 's_email_sec', icon: 'mail' },
        { id: 'ssl', titleKey: 't_ssl', subKey: 's_ssl', icon: 'lock' },
        { id: 'http', titleKey: 't_http', subKey: 's_http', icon: 'http' },
        { id: 'whois', titleKey: 't_whois', subKey: 's_whois', icon: 'whois' },
        { id: 'mac', titleKey: 't_mac', subKey: 's_mac', icon: 'chip' }
      ]
    }
  ];

  var ALL_TOOLS = [];
  var TOOLS_BY_ID = {};
  TOOL_GROUPS.forEach(function (grp) {
    grp.tools.forEach(function (tool) {
      tool.groupTitleKey = grp.titleKey;
      ALL_TOOLS.push(tool);
      TOOLS_BY_ID[tool.id] = tool;
    });
  });

  var PIN_KEY = 'netkit_pinned';
  var THEME_KEY = 'netkit_theme';

  var activeToolId = 'dashboard';
  var cleanupFns = [];
  var cmdSelectedIdx = 0;
  var cmdItemsList = [];

  function getPinned() {
    try {
      var arr = JSON.parse(localStorage.getItem(PIN_KEY) || '[]');
      return Array.isArray(arr) ? arr.filter(function (id) { return !!TOOLS_BY_ID[id]; }) : [];
    } catch (e) {
      return [];
    }
  }

  function setPinned(arr) {
    try { localStorage.setItem(PIN_KEY, JSON.stringify(arr)); } catch (e) {}
  }

  function runCleanups() {
    while (cleanupFns.length) {
      var fn = cleanupFns.pop();
      try { fn(); } catch (e) {}
    }
  }

  function registerCleanup(fn) {
    if (typeof fn === 'function') cleanupFns.push(fn);
  }

  function closeMobileSidebar() {
    document.getElementById('sidebar').classList.remove('open');
    document.getElementById('sidebar-backdrop').classList.remove('open');
  }

  function renderSidebar() {
    var pinned = getPinned();
    var pinnedEl = document.getElementById('pinned-nav');
    if (pinned.length) {
      pinnedEl.classList.remove('hidden');
      pinnedEl.innerHTML =
        '<div class="nav-group-title">' + esc(t('pinned')) + '</div>' +
        pinned.map(function (id) {
          var tool = TOOLS_BY_ID[id];
          return '<button type="button" class="nav-item' + (id === activeToolId ? ' active' : '') + '" data-tool="' + esc(id) + '">' +
            U.svgIcon(tool.icon, 15) +
            '<span class="nav-item-label">' + esc(t(tool.titleKey)) + '</span>' +
          '</button>';
        }).join('');
    } else {
      pinnedEl.classList.add('hidden');
      pinnedEl.innerHTML = '';
    }

    var navEl = document.getElementById('sidebar-nav');
    navEl.innerHTML = TOOL_GROUPS.map(function (grp) {
      return '<div class="nav-group">' +
        '<div class="nav-group-title">' + esc(t(grp.titleKey)) + '</div>' +
        grp.tools.map(function (tool) {
          return '<button type="button" class="nav-item' + (tool.id === activeToolId ? ' active' : '') + '" data-tool="' + esc(tool.id) + '">' +
            U.svgIcon(tool.icon, 15) +
            '<span class="nav-item-label">' + esc(t(tool.titleKey)) + '</span>' +
          '</button>';
        }).join('') +
      '</div>';
    }).join('');

    document.querySelectorAll('.nav-item[data-tool]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        navigate(btn.dataset.tool);
        closeMobileSidebar();
      });
    });

    document.getElementById('cmd-trigger-label').textContent = t('quick_search');
  }

  function updateChromeControls() {
    var lang = window.I18N.getLang();
    document.querySelectorAll('#lang-toggle .seg-btn').forEach(function (b) {
      b.classList.toggle('active', b.dataset.lang === lang);
    });

    var isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    document.getElementById('theme-icon').innerHTML = U.svgIcon(isDark ? 'sun' : 'moon', 13);
    document.getElementById('theme-label').textContent = isDark ? t('theme_light') : t('theme_dark');

    var cmdInp = document.getElementById('cmd-input');
    if (cmdInp) cmdInp.placeholder = t('cmd_placeholder');
    document.querySelectorAll('[data-i18n]').forEach(function (el) {
      el.textContent = t(el.getAttribute('data-i18n'));
    });
  }

  function updateTopbar(tool) {
    document.getElementById('tool-title').textContent = t(tool.titleKey);
    document.getElementById('tool-subtitle').textContent = t(tool.subKey);

    var badge = document.getElementById('topbar-badge');
    if (tool.badge) {
      badge.textContent = tool.badge;
      badge.className = 'pill ' + (tool.badge === 'LIVE' ? 'pill-emerald' : 'pill-indigo');
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }

    var pinBtn = document.getElementById('pin-btn');
    var isPinned = getPinned().indexOf(tool.id) !== -1;
    pinBtn.classList.toggle('pinned', isPinned);
    pinBtn.title = isPinned ? t('pin_remove') : t('pin_add');
  }

  function navigate(toolId, opts) {
    var targetId = TOOLS_BY_ID[toolId] ? toolId : 'dashboard';
    runCleanups();
    activeToolId = targetId;
    if (window.location.hash !== '#' + targetId) {
      try { history.replaceState(null, '', '#' + targetId); } catch (e) { window.location.hash = targetId; }
    }

    var tool = TOOLS_BY_ID[targetId];
    updateTopbar(tool);
    renderSidebar();

    var viewEl = document.getElementById('tool-view');
    viewEl.innerHTML = '';
    var renderer = window.NetKitTools[targetId];
    if (typeof renderer === 'function') {
      renderer(viewEl, {
        prefill: opts && opts.prefill ? opts.prefill : null,
        registerCleanup: registerCleanup,
        navigate: navigate
      });
    } else {
      viewEl.innerHTML = '<div class="empty-state">' + esc(t('no_data')) + '</div>';
    }
  }

  /* Command Palette */
  function openCmdPalette() {
    var modal = document.getElementById('cmd-palette');
    var inp = document.getElementById('cmd-input');
    modal.classList.remove('hidden');
    inp.value = '';
    renderCmdResults('');
    setTimeout(function () { inp.focus(); }, 10);
  }

  function closeCmdPalette() {
    document.getElementById('cmd-palette').classList.add('hidden');
  }

  function fuzzyMatch(query, text) {
    if (!query) return true;
    var q = query.toLowerCase();
    var s = text.toLowerCase();
    if (s.indexOf(q) !== -1) return true;
    var qi = 0;
    for (var i = 0; i < s.length && qi < q.length; i++) {
      if (s[i] === q[qi]) qi++;
    }
    return qi === q.length;
  }

  function renderCmdResults(query) {
    var resEl = document.getElementById('cmd-results');
    var q = (query || '').trim();
    cmdItemsList = [];
    cmdSelectedIdx = 0;

    var smart = U.detectInputIntent(q);
    var html = '';

    if (smart.length) {
      html += '<div class="cmd-section-label">' + esc(t('cmd_smart')) + '</div>';
      smart.forEach(function (s) {
        var tool = TOOLS_BY_ID[s.toolId];
        if (!tool) return;
        var idx = cmdItemsList.length;
        cmdItemsList.push({ toolId: tool.id, prefill: s.value });
        html += '<button type="button" class="cmd-item' + (idx === 0 ? ' selected' : '') + '" data-cmd-idx="' + idx + '">' +
          '<span class="cmd-item-left">' + U.svgIcon(tool.icon, 15) +
            '<span><strong>' + esc(t('cmd_open_with', { tool: t(tool.titleKey) })) + '</strong></span>' +
          '</span>' +
          '<span class="pill pill-indigo mono">' + esc(s.value) + '</span>' +
        '</button>';
      });
    }

    var matched = ALL_TOOLS.filter(function (tool) {
      if (!q) return true;
      return fuzzyMatch(q, t(tool.titleKey)) ||
             fuzzyMatch(q, t(tool.subKey)) ||
             fuzzyMatch(q, tool.id);
    });

    if (matched.length) {
      html += '<div class="cmd-section-label">' + esc(t('cmd_tools')) + '</div>';
      matched.forEach(function (tool) {
        var idx = cmdItemsList.length;
        cmdItemsList.push({ toolId: tool.id, prefill: null });
        html += '<button type="button" class="cmd-item' + (idx === 0 ? ' selected' : '') + '" data-cmd-idx="' + idx + '">' +
          '<span class="cmd-item-left">' + U.svgIcon(tool.icon, 15) +
            '<span><strong>' + esc(t(tool.titleKey)) + '</strong> <span class="cmd-item-sub">' + esc(t(tool.groupTitleKey)) + '</span></span>' +
          '</span>' +
          '<span class="cmd-item-sub mono">' + esc(tool.id) + '</span>' +
        '</button>';
      });
    }

    if (!cmdItemsList.length) {
      html = '<div style="padding:20px;text-align:center" class="muted">' + esc(t('cmd_no_results')) + '</div>';
    }

    resEl.innerHTML = html;
    resEl.querySelectorAll('.cmd-item').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var item = cmdItemsList[Number(btn.dataset.cmdIdx)];
        if (item) {
          closeCmdPalette();
          navigate(item.toolId, { prefill: item.prefill });
        }
      });
    });
  }

  function updateCmdSelection(delta) {
    if (!cmdItemsList.length) return;
    cmdSelectedIdx = (cmdSelectedIdx + delta + cmdItemsList.length) % cmdItemsList.length;
    var items = document.querySelectorAll('#cmd-results .cmd-item');
    items.forEach(function (el, i) {
      el.classList.toggle('selected', i === cmdSelectedIdx);
      if (i === cmdSelectedIdx) el.scrollIntoView({ block: 'nearest' });
    });
  }

  function initEvents() {
    document.getElementById('theme-toggle').addEventListener('click', function () {
      var isDark = document.documentElement.getAttribute('data-theme') === 'dark';
      var next = isDark ? 'light' : 'dark';
      if (next === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
      else document.documentElement.removeAttribute('data-theme');
      try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
      updateChromeControls();
    });

    document.querySelectorAll('#lang-toggle .seg-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        window.I18N.setLang(btn.dataset.lang);
        updateChromeControls();
        navigate(activeToolId);
      });
    });

    document.getElementById('pin-btn').addEventListener('click', function () {
      var pinned = getPinned();
      var idx = pinned.indexOf(activeToolId);
      if (idx === -1) pinned.push(activeToolId);
      else pinned.splice(idx, 1);
      setPinned(pinned);
      updateTopbar(TOOLS_BY_ID[activeToolId]);
      renderSidebar();
    });

    document.getElementById('brand-home').addEventListener('click', function (e) {
      e.preventDefault();
      navigate('dashboard');
      closeMobileSidebar();
    });

    document.getElementById('mobile-menu-btn').addEventListener('click', function () {
      document.getElementById('sidebar').classList.add('open');
      document.getElementById('sidebar-backdrop').classList.add('open');
    });
    document.getElementById('sidebar-close-btn').addEventListener('click', closeMobileSidebar);
    document.getElementById('sidebar-backdrop').addEventListener('click', closeMobileSidebar);

    document.getElementById('cmd-trigger').addEventListener('click', openCmdPalette);
    document.getElementById('cmd-palette').addEventListener('click', function (e) {
      if (e.target.id === 'cmd-palette') closeCmdPalette();
    });

    var cmdInput = document.getElementById('cmd-input');
    cmdInput.addEventListener('input', function () { renderCmdResults(cmdInput.value); });
    cmdInput.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowDown') { e.preventDefault(); updateCmdSelection(1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); updateCmdSelection(-1); }
      else if (e.key === 'Enter') {
        e.preventDefault();
        var item = cmdItemsList[cmdSelectedIdx];
        if (item) {
          closeCmdPalette();
          navigate(item.toolId, { prefill: item.prefill });
        }
      } else if (e.key === 'Escape') {
        closeCmdPalette();
      }
    });

    document.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        var modal = document.getElementById('cmd-palette');
        if (modal.classList.contains('hidden')) openCmdPalette();
        else closeCmdPalette();
      } else if (e.key === 'Escape') {
        closeCmdPalette();
      }
    });

    window.addEventListener('hashchange', function () {
      var hashId = (window.location.hash || '').replace(/^#/, '');
      if (TOOLS_BY_ID[hashId] && hashId !== activeToolId) {
        navigate(hashId);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    updateChromeControls();
    initEvents();
    var initial = (window.location.hash || '').replace(/^#/, '') || 'dashboard';
    navigate(TOOLS_BY_ID[initial] ? initial : 'dashboard');
  });
})();
