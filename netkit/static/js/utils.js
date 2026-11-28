/* NetKit Shared Utilities */
(function () {
  'use strict';

  var t = function (k, p) { return window.I18N.t(k, p); };

  function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function apiJson(url, options) {
    var opts = Object.assign({ headers: {} }, options || {});
    if (opts.body && typeof opts.body !== 'string') {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    var resp = await fetch(url, opts);
    var data;
    try {
      data = await resp.json();
    } catch (e) {
      throw new Error('Invalid JSON response (' + resp.status + ')');
    }
    if (!resp.ok || (data && data.ok === false)) {
      throw new Error((data && data.error) || ('HTTP ' + resp.status));
    }
    return data;
  }

  function showToast(message, type) {
    var container = document.getElementById('toast-container');
    if (!container) return;
    var el = document.createElement('div');
    el.className = 'toast toast-' + (type || 'info');
    el.textContent = String(message || '');
    container.appendChild(el);
    setTimeout(function () {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.18s ease';
      setTimeout(function () {
        if (el.parentNode) el.parentNode.removeChild(el);
      }, 200);
    }, 2800);
  }

  async function copyText(text, customMsg) {
    var str = text === null || text === undefined ? '' : String(text);
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(str);
      } else {
        var ta = document.createElement('textarea');
        ta.value = str;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      showToast(customMsg || t('copied'), 'success');
    } catch (err) {
      showToast(t('error_prefix') + err.message, 'error');
    }
  }

  function downloadBlob(filename, content, mime) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function exportCsv(filename, headers, rows) {
    var csvCell = function (v) {
      var s = v === null || v === undefined ? '' : String(v);
      if (/[",\n\r]/.test(s)) {
        return '"' + s.replace(/"/g, '""') + '"';
      }
      return s;
    };
    var lines = [headers.map(csvCell).join(',')];
    rows.forEach(function (r) {
      lines.push(r.map(csvCell).join(','));
    });
    downloadBlob(filename, '\uFEFF' + lines.join('\r\n'), 'text/csv;charset=utf-8;');
    showToast(filename, 'success');
  }

  function exportJson(filename, data) {
    downloadBlob(filename, JSON.stringify(data, null, 2), 'application/json;charset=utf-8;');
    showToast(filename, 'success');
  }

  /**
   * Opens an SSE EventSource stream and handles clean cancellation
   * (both closing EventSource and POSTing /api/jobs/<id>/cancel).
   */
  function createStreamJob(url, handlers) {
    var jobId = null;
    var closed = false;
    var es = new EventSource(url);

    function safeParse(raw) {
      try { return JSON.parse(raw); } catch (e) { return {}; }
    }

    es.addEventListener('start', function (ev) {
      var payload = safeParse(ev.data);
      jobId = payload.job_id || null;
      if (handlers.onStart) handlers.onStart(payload);
    });

    es.addEventListener('item', function (ev) {
      if (closed) return;
      var payload = safeParse(ev.data);
      if (handlers.onItem) handlers.onItem(payload);
    });

    es.addEventListener('done', function (ev) {
      if (closed) return;
      closed = true;
      es.close();
      var payload = safeParse(ev.data);
      if (handlers.onDone) handlers.onDone(payload);
    });

    es.addEventListener('error', function (ev) {
      if (closed) return;
      if (ev && ev.data) {
        var payload = safeParse(ev.data);
        closed = true;
        es.close();
        if (handlers.onError) handlers.onError(payload.error || 'Stream error');
        return;
      }
      if (es.readyState === EventSource.CLOSED) {
        closed = true;
        if (handlers.onError) handlers.onError('Connection closed');
      }
    });

    function cancel() {
      if (closed) return;
      closed = true;
      try { es.close(); } catch (e) {}
      if (jobId) {
        fetch('/api/jobs/' + encodeURIComponent(jobId) + '/cancel', { method: 'POST' }).catch(function () {});
      }
    }

    return {
      cancel: cancel,
      getJobId: function () { return jobId; },
      isClosed: function () { return closed; }
    };
  }

  function svgIcon(name, size) {
    var s = size || 15;
    var paths = {
      overview: '<rect x="3" y="3" width="7" height="7" rx="1"></rect><rect x="14" y="3" width="7" height="7" rx="1"></rect><rect x="14" y="14" width="7" height="7" rx="1"></rect><rect x="3" y="14" width="7" height="7" rx="1"></rect>',
      subnet: '<circle cx="12" cy="12" r="9"></circle><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 0 0 18M12 3a14 14 0 0 1 0 18"></path>',
      ipv6: '<rect x="3" y="4" width="18" height="16" rx="2"></rect><path d="M7 9h10M7 15h6"></path>',
      vlsm: '<path d="M3 3v18h18"></path><rect x="7" y="10" width="3" height="7"></rect><rect x="12" y="6" width="3" height="11"></rect><rect x="17" y="13" width="3" height="4"></rect>',
      splitter: '<path d="M16 3h5v5M4 20L21 3M21 16v5h-5M15 15l6 6M4 4l5 5"></path>',
      range: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"></path>',
      convert: '<polyline points="17 1 21 5 17 9"></polyline><path d="M3 11V9a4 4 0 0 1 4-4h14"></path><polyline points="7 23 3 19 7 15"></polyline><path d="M21 13v2a4 4 0 0 1-4 4H3"></path>',
      table: '<rect x="3" y="3" width="18" height="18" rx="2"></rect><path d="M3 9h18M3 15h18M9 3v18"></path>',
      radar: '<circle cx="12" cy="12" r="9"></circle><circle cx="12" cy="12" r="4"></circle><line x1="12" y1="12" x2="18.4" y2="5.6"></line>',
      shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>',
      lan: '<rect x="9" y="2" width="6" height="6" rx="1"></rect><rect x="2" y="16" width="6" height="6" rx="1"></rect><rect x="16" y="16" width="6" height="6" rx="1"></rect><path d="M12 8v4M5 16v-4h14v4"></path>',
      nic: '<rect x="2" y="6" width="20" height="12" rx="2"></rect><path d="M6 10h2M10 10h2M14 10h4M6 14h12"></path>',
      plug: '<path d="M12 22v-5M9 8V2M15 8V2M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"></path>',
      power: '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"></path><line x1="12" y1="2" x2="12" y2="12"></line>',
      activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>',
      route: '<circle cx="6" cy="19" r="3"></circle><path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"></circle><circle cx="18" cy="5" r="3"></circle>',
      gamepad: '<rect x="2" y="6" width="20" height="12" rx="4"></rect><path d="M6 12h4M8 10v4M15 11h.01M18 13h.01"></path>',
      gauge: '<path d="M12 14l4-4"></path><path d="M3.34 19a10 10 0 1 1 17.32 0"></path>',
      dns: '<ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"></path><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path>',
      globe: '<circle cx="12" cy="12" r="10"></circle><line x1="2" y1="12" x2="22" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>',
      mail: '<rect x="2" y="4" width="20" height="16" rx="2"></rect><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"></path>',
      lock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path>',
      http: '<polyline points="16 18 22 12 16 6"></polyline><polyline points="8 6 2 12 8 18"></polyline>',
      whois: '<circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line>',
      chip: '<rect x="4" y="4" width="16" height="16" rx="2"></rect><rect x="9" y="9" width="6" height="6"></rect><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"></path>',
      copy: '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>',
      moon: '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>',
      sun: '<circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>',
      sliders: '<line x1="4" y1="21" x2="4" y2="14"></line><line x1="4" y1="10" x2="4" y2="3"></line><line x1="12" y1="21" x2="12" y2="12"></line><line x1="12" y1="8" x2="12" y2="3"></line><line x1="20" y1="21" x2="20" y2="16"></line><line x1="20" y1="12" x2="20" y2="3"></line><line x1="1" y1="14" x2="7" y2="14"></line><line x1="9" y1="8" x2="15" y2="8"></line><line x1="17" y1="16" x2="23" y2="16"></line>'
    };
    return '<svg width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (paths[name] || paths.overview) + '</svg>';
  }

  /**
   * Smart-detect what the user typed/pasted in Cmd+K palette.
   */
  function detectInputIntent(raw) {
    var val = (raw || '').trim();
    if (!val) return [];
    var suggestions = [];

    // CIDR (IPv4)
    if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(val)) {
      suggestions.push({ toolId: 'subnet', value: val });
      suggestions.push({ toolId: 'ping-scan', value: val });
      suggestions.push({ toolId: 'splitter', value: val });
      return suggestions;
    }

    // MAC Address
    if (/^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$/.test(val) || /^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$/.test(val)) {
      suggestions.push({ toolId: 'mac', value: val });
      suggestions.push({ toolId: 'wol', value: val });
      return suggestions;
    }

    // URL
    if (/^https?:\/\//i.test(val)) {
      suggestions.push({ toolId: 'http', value: val });
      try {
        var host = new URL(val).hostname;
        suggestions.push({ toolId: 'ssl', value: host });
        suggestions.push({ toolId: 'dns', value: host });
      } catch (e) {}
      return suggestions;
    }

    // IPv4
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(val)) {
      suggestions.push({ toolId: 'subnet', value: val + '/24' });
      suggestions.push({ toolId: 'port-scan', value: val });
      suggestions.push({ toolId: 'whois', value: val });
      suggestions.push({ toolId: 'converter', value: val });
      return suggestions;
    }

    // IPv6 CIDR or IPv6 address
    if (val.indexOf(':') !== -1 && /^[0-9a-fA-F:\/]+$/.test(val)) {
      if (val.indexOf('/') !== -1) {
        suggestions.push({ toolId: 'ipv6', value: val });
      } else {
        suggestions.push({ toolId: 'converter', value: val });
        suggestions.push({ toolId: 'whois', value: val });
      }
      return suggestions;
    }

    // Domain
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(val)) {
      suggestions.push({ toolId: 'dns', value: val });
      suggestions.push({ toolId: 'ssl', value: val });
      suggestions.push({ toolId: 'email-sec', value: val });
      suggestions.push({ toolId: 'whois', value: val });
      suggestions.push({ toolId: 'http', value: 'https://' + val });
      return suggestions;
    }

    return suggestions;
  }

  function renderKvGrid(items) {
    return '<div class="kv-grid">' + items.map(function (item) {
      var val = item.value === null || item.value === undefined || item.value === '' ? '—' : String(item.value);
      var canCopy = item.copy !== false && val !== '—';
      return '<div class="kv-item">' +
        '<div class="kv-item-left">' +
          '<div class="kv-key">' + escapeHtml(item.label) + '</div>' +
          '<div class="kv-val">' + escapeHtml(val) + '</div>' +
        '</div>' +
        (canCopy ? '<button type="button" class="icon-btn btn-copy-kv" data-copy="' + escapeHtml(val) + '" title="' + escapeHtml(t('copy')) + '">' + svgIcon('copy', 13) + '</button>' : '') +
      '</div>';
    }).join('') + '</div>';
  }

  function bindCopyButtons(root) {
    if (!root) return;
    root.querySelectorAll('[data-copy]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        copyText(btn.getAttribute('data-copy'));
      });
    });
  }

  function latencyColor(ms) {
    if (ms === null || ms === undefined) return 'var(--text-muted)';
    if (ms < 30) return 'var(--emerald)';
    if (ms < 80) return 'var(--accent)';
    if (ms < 150) return 'var(--amber)';
    return 'var(--rose)';
  }

  function latencyPillClass(ms) {
    if (ms === null || ms === undefined) return 'pill-neutral';
    if (ms < 30) return 'pill-emerald';
    if (ms < 80) return 'pill-indigo';
    if (ms < 150) return 'pill-amber';
    return 'pill-rose';
  }

  window.NetKitUtils = {
    escapeHtml: escapeHtml,
    apiJson: apiJson,
    showToast: showToast,
    copyText: copyText,
    exportCsv: exportCsv,
    exportJson: exportJson,
    createStreamJob: createStreamJob,
    svgIcon: svgIcon,
    detectInputIntent: detectInputIntent,
    renderKvGrid: renderKvGrid,
    bindCopyButtons: bindCopyButtons,
    latencyColor: latencyColor,
    latencyPillClass: latencyPillClass
  };

  window.NetKitTools = window.NetKitTools || {};
})();
