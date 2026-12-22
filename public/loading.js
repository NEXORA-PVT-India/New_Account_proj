/* Shared full-screen loader controller and reusable skeleton builders. */
(function () {
  'use strict';

  function el(tag, className, style, children) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (style) node.style.cssText = style;
    if (children) {
      for (var i = 0; i < children.length; i++) {
        if (children[i]) node.appendChild(children[i]);
      }
    }
    return node;
  }

  function ensureLoader() {
    var existing = document.getElementById('appLoader');
    if (existing) return existing;
    var overlay = el('div', 'app-loader');
    overlay.id = 'appLoader';
    overlay.setAttribute('aria-hidden', 'true');
    overlay.appendChild(el('div', 'loader-stage', null, [
      el('div', 'loader-aura'),
      el('div', 'loader-frame-outer'),
      el('div', 'loader-frame-mid'),
      el('div', 'loader-morph'),
      el('div', 'loader-core')
    ]));
    document.body.prepend(overlay);
    return overlay;
  }

  var loaderShownAt = Date.now();
  var hideTimer = null;

  function showLoader() {
    if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; }
    var overlay = ensureLoader();
    loaderShownAt = Date.now();
    overlay.classList.remove('is-hidden');
  }

  function hideLoader() {
    var overlay = document.getElementById('appLoader');
    if (!overlay || overlay.classList.contains('is-hidden')) return;
    if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; }
    var elapsed = Date.now() - loaderShownAt;
    var delay = elapsed < 180 ? 180 - elapsed : 0;
    hideTimer = setTimeout(function () {
      requestAnimationFrame(function () {
        overlay.classList.add('is-hidden');
      });
      hideTimer = null;
    }, delay);
  }

  function sk(cls, style) {
    return el('div', 'sk ' + (cls || ''), style);
  }

  function skeletonCards(count) {
    var n = count || 4;
    var grid = el('div', 'sk-grid');
    for (var i = 0; i < n; i++) {
      grid.appendChild(el('div', 'sk-card', null, [
        sk('sk-line sm', 'width:52%'),
        sk('sk-val')
      ]));
    }
    return grid;
  }

  function skeletonTable(rows, cols) {
    var r = rows || 5;
    var c = cols || 5;
    var colsTpl = 'grid-template-columns: repeat(' + c + ', minmax(0, 1fr))';
    var wrap = el('div', 'sk-table');
    var head = el('div', 'sk-row head', colsTpl);
    for (var j = 0; j < c; j++) head.appendChild(sk('sk-line sm', 'width:' + (j === 0 ? '68%' : '54%')));
    wrap.appendChild(head);
    var widths = ['78%', '64%', '86%', '52%', '72%'];
    for (var i = 0; i < r; i++) {
      var row = el('div', 'sk-row', colsTpl);
      for (var k = 0; k < c; k++) {
        row.appendChild(sk('sk-line', 'width:' + widths[(i + k) % widths.length]));
      }
      wrap.appendChild(row);
    }
    return wrap;
  }

  function skeletonChart() {
    var heights = ['38%', '66%', '48%', '82%', '60%', '92%', '54%', '74%'];
    var chart = el('div', 'sk-chart');
    for (var i = 0; i < heights.length; i++) {
      chart.appendChild(sk('sk-bar', 'height:' + heights[i]));
    }
    return el('div', 'sk-card', null, [
      sk('sk-line', 'width:34%;margin-bottom:8px'),
      chart
    ]);
  }

  function skeletonNotifications(rows) {
    var n = rows || 2;
    var list = el('div', 'sk-list');
    for (var i = 0; i < n; i++) {
      list.appendChild(el('div', 'sk-notif', null, [
        sk('sk-line', 'width:10px;height:28px;border-radius:6px;flex:none'),
        sk('sk-line', 'width:' + (i % 2 ? '68%' : '82%'))
      ]));
    }
    return list;
  }

  function skeletonList(rows) {
    var n = rows || 5;
    var list = el('div', 'sk-list');
    for (var i = 0; i < n; i++) {
      list.appendChild(el('div', 'sk-list-item', null, [
        sk('sk-avatar'),
        el('div', 'sk-list-body', null, [
          sk('sk-line', 'width:' + (i % 2 ? '36%' : '44%')),
          sk('sk-line sm', 'width:' + (i % 2 ? '58%' : '50%'))
        ]),
        sk('sk-btn', 'width:84px;height:28px')
      ]));
    }
    return list;
  }

  function skeletonProfile() {
    return el('div', 'sk-wrap', null, [
      el('div', 'sk-card sk-profile', null, [
        el('div', 'sk-profile-head', null, [
          sk('sk-avatar', 'width:52px;height:52px'),
          el('div', 'sk-list-body', null, [
            sk('sk-title', 'width:180px'),
            sk('sk-line sm', 'width:240px')
          ])
        ]),
        el('div', 'sk-fields', null, [
          sk('sk-line', 'height:38px;border-radius:10px'),
          sk('sk-line', 'height:38px;border-radius:10px'),
          sk('sk-line', 'height:38px;border-radius:10px'),
          sk('sk-line', 'height:38px;border-radius:10px')
        ]),
        el('div', 'sk-quick', null, [sk('sk-btn')])
      ]),
      skeletonTable(4, 4)
    ]);
  }

  function skeletonReport() {
    return el('div', 'sk-wrap', null, [
      sk('sk-title'),
      el('div', 'sk-quick', null, [
        sk('sk-line', 'width:180px;height:36px;border-radius:10px'),
        sk('sk-line', 'width:140px;height:36px;border-radius:10px'),
        sk('sk-line', 'width:140px;height:36px;border-radius:10px'),
        sk('sk-btn')
      ]),
      skeletonTable(6, 5)
    ]);
  }

  function skeletonDashboard() {
    return el('div', 'sk-wrap', null, [
      el('div', 'sk-quick', null, [sk('sk-btn'), sk('sk-btn'), sk('sk-btn')]),
      skeletonNotifications(2),
      sk('sk-title', 'width:160px'),
      skeletonCards(4),
      skeletonChart(),
      skeletonTable(4, 4)
    ]);
  }

  function skeletonCoaTree(rows) {
    var n = rows || 6;
    var box = el('div', 'sk-table');
    for (var i = 0; i < n; i++) {
      box.appendChild(el('div', 'sk-coa-row', null, [
        el('div', null, 'flex:1;display:grid;gap:7px', [
          sk('sk-line', 'width:' + (i % 2 ? '48%' : '62%')),
          sk('sk-line sm', 'width:' + (i % 2 ? '32%' : '40%'))
        ]),
        sk('sk-line sm', 'width:82px;height:20px;border-radius:99px')
      ]));
    }
    return box;
  }

  function skeletonForView(view) {
    if (view === 'dash') return skeletonDashboard();
    if (view === 'reports' || view === 'compliance' || view === 'daily') return skeletonReport();
    if (view === 'users' || view === 'parties' || view === 'tenants') {
      return el('div', 'sk-wrap', null, [
        sk('sk-title'),
        skeletonList(4),
        skeletonTable(4, 4)
      ]);
    }
    if (view === 'settings' || view === 'templates' || view === 'billing') return skeletonProfile();
    return el('div', 'sk-wrap', null, [
      sk('sk-title'),
      el('div', 'sk-quick', null, [sk('sk-btn'), sk('sk-btn')]),
      skeletonTable(5, 5)
    ]);
  }

  window.AbleLoader = {
    show: showLoader,
    hide: hideLoader,
    skeletonDashboard: skeletonDashboard,
    skeletonCards: skeletonCards,
    skeletonTable: skeletonTable,
    skeletonProfile: skeletonProfile,
    skeletonList: skeletonList,
    skeletonChart: skeletonChart,
    skeletonReport: skeletonReport,
    skeletonNotifications: skeletonNotifications,
    skeletonCoaTree: skeletonCoaTree,
    skeletonForView: skeletonForView
  };
})();
