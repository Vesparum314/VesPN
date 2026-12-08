/* Route map: columns of pools (entry → transit → exit), routes as coloured lines.
   Shared by «Парк» (admin) and «Устройства» (client): SchemeMap(stage, data, opt).

   data = {cols: [{title, sub, pools: [{key, name, meta, flags: [cc], countries,
                    servers: [{id, name, sub, dot, also, now, cc}], empty}]}] (2 or 3 columns),
           routes: [{name, color, path: [pool keys], strands: [{id, broken}],
                     tail_broken, paused, direct}]}

   Layout without crossings:
   1. Every column is a layer of a graph. With a transit column, a route that skips it
      gets a «lane» there — free space the line passes through instead of diving under
      a pool card.
   2. The order of pools in every column minimises crossing lines (then: straighter
      lines, then: closer to the given order). Small parks — exhaustive search; bigger
      ones — sifting (every pool tried at every place) from several starts.
   3. A transit pool / lane stands level between its ends.
   4. Lines enter and leave a card in the order of their other end's height, so they
      don't cross at the card. The strands from a pool's gates merge into a short fan
      right at the card: a break on one gate shows on its strand, the rest is one line. */
(function () {
  'use strict';
  var REGION = null;
  try { REGION = new Intl.DisplayNames(['ru'], { type: 'region' }); } catch (e) {}
  function country(cc) { try { return (REGION && REGION.of(cc.toUpperCase())) || cc.toUpperCase(); } catch (e) { return cc.toUpperCase(); } }

  function fact(n) { return n <= 1 ? 1 : n * fact(n - 1); }
  function perms(a) {
    if (a.length <= 1) return [a.slice()];
    var out = [];
    a.forEach(function (x, i) {
      perms(a.slice(0, i).concat(a.slice(i + 1))).forEach(function (p) { out.push([x].concat(p)); });
    });
    return out;
  }

  // layers: [[key…]…]; edges: [[{a, b, w}…] between layers i and i+1]
  function cost(layers, edges, orig) {
    var pos = {}, cross = 0, bend = 0, moved = 0;
    layers.forEach(function (l) {
      l.forEach(function (k, i) { pos[k] = l.length > 1 ? i / (l.length - 1) : .5; moved += Math.abs(i - orig[k]); });
    });
    edges.forEach(function (es) {
      for (var i = 0; i < es.length; i++) {
        var e = es[i];
        bend += e.w * Math.abs(pos[e.a] - pos[e.b]);
        for (var j = i + 1; j < es.length; j++) {
          var f = es[j];
          if ((pos[e.a] - pos[f.a]) * (pos[e.b] - pos[f.b]) < 0) cross += e.w * f.w;
        }
      }
    });
    return cross * 1e6 + bend * 1e3 + moved;
  }

  function optimize(layers, edges) {
    var orig = {};
    layers.forEach(function (l) { l.forEach(function (k, i) { orig[k] = i; }); });
    var best = layers.map(function (l) { return l.slice(); }), bestC = cost(best, edges, orig);
    if (layers.reduce(function (s, l) { return s * fact(l.length); }, 1) <= 400000) {
      var P = layers.map(perms), idx = layers.map(function () { return 0; });
      for (;;) {
        var cand = P.map(function (p, i) { return p[idx[i]]; }), c = cost(cand, edges, orig);
        if (c < bestC) { bestC = c; best = cand; }
        var d = 0;
        while (d < idx.length && ++idx[d] === P[d].length) { idx[d] = 0; d++; }
        if (d === idx.length) return best;
      }
    }
    // sifting from several starts (the given order + shuffles with a fixed seed): a single
    // start easily gets stuck in a local minimum
    var seed = 7;
    function rnd() { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; }
    function shuffle(l) { l = l.slice(); for (var i = l.length - 1; i > 0; i--) { var j = Math.floor(rnd() * (i + 1)), t = l[i]; l[i] = l[j]; l[j] = t; } return l; }
    function sift(cur) {
      var curC = cost(cur, edges, orig);
      for (var pass = 0, better = true; better && pass < 30; pass++) {
        better = false;
        for (var li = 0; li < cur.length; li++) {
          for (var i = 0; i < cur[li].length; i++) {
            var l = cur[li], k = l[i], rest = l.slice(0, i).concat(l.slice(i + 1));
            for (var p = 0; p <= rest.length; p++) {
              if (p === i) continue;
              var t = cur.slice(); t[li] = rest.slice(0, p).concat([k], rest.slice(p));
              var c2 = cost(t, edges, orig);
              if (c2 < curC) { curC = c2; cur = t; better = true; break; }
            }
          }
        }
      }
      return [cur, curC];
    }
    for (var run = 0; run < 60; run++) {
      var r = sift(run ? layers.map(shuffle) : best);
      if (r[1] < bestC) { best = r[0]; bestC = r[1]; }
    }
    return best;
  }

  function esc(t) { var d = document.createElement('div'); d.textContent = t == null ? '' : String(t); return d.innerHTML; }
  function curve(x1, y1, x2, y2) { var m = (x1 + x2) / 2; return 'M' + x1 + ',' + y1 + ' C' + m + ',' + y1 + ' ' + m + ',' + y2 + ' ' + x2 + ',' + y2; }
  function flagImg(cc) {
    return '<img src="/static/flags/' + esc(cc) + '.svg" alt="" title="' + esc(country(cc)) + '" width="18" height="13" onerror="this.remove()">';
  }

  window.SchemeMap = function (stage, data, opt) {
    opt = opt || {};
    var FAN = 34, LANE = 12, GAP = 14;
    var cols = data.cols, R = data.routes;
    var three = cols.length === 3 && cols[1].pools.length > 0;
    var colOf = {};
    cols.forEach(function (c, ci) { c.pools.forEach(function (p) { colOf[p.key] = ci; }); });

    // a route → its sequence of layout nodes (pools + lanes)
    var lanes = {};
    R.forEach(function (r) {
      r.nodes = r.path.slice();
      if (three && r.path.length === 2 && colOf[r.path[0]] === 0 && colOf[r.path[1]] === 2) {
        var lk = 'L:' + r.path[0] + '>' + r.path[1];
        (lanes[lk] = lanes[lk] || []).push(r);
        r.nodes = [r.path[0], lk, r.path[1]];
      }
    });

    // layers and edges (weight — number of strands)
    var used = {};
    R.forEach(function (r) { r.nodes.forEach(function (k) { used[k] = 1; }); });
    var layers = [];
    cols.forEach(function (c, ci) {
      if (ci === 1 && cols.length === 3 && !three) return;
      var l = c.pools.filter(function (p) { return used[p.key]; }).map(function (p) { return p.key; });
      if (ci === 1 && three) l = l.concat(Object.keys(lanes));
      layers.push(l);
    });
    var layerOf = {};
    layers.forEach(function (l, i) { l.forEach(function (k) { layerOf[k] = i; }); });
    var edges = layers.slice(1).map(function () { return []; });
    R.forEach(function (r) {
      var w = Math.max(1, r.strands.length);
      for (var h = 0; h < r.nodes.length - 1; h++) {
        var a = r.nodes[h], b = r.nodes[h + 1];
        if (layerOf[b] === layerOf[a] + 1) edges[layerOf[a]].push({ a: a, b: b, w: h === 0 ? w : 1 });
      }
    });
    var order = optimize(layers, edges);
    var rank = {};
    order.forEach(function (l) { l.forEach(function (k, i) { rank[k] = i; }); });

    // markup
    function poolHtml(p) {
      var flags = p.flags || [], name = p.countries
        ? (flags.length > 2 ? flags.map(function (c) { return c.toUpperCase(); }).join(' · ') : flags.map(country).join(' / '))
        : p.name;
      var tip = p.countries && flags.length > 2 ? ' title="' + esc(flags.map(country).join(', ')) + '"' : '';
      return '<div class="spool' + (used[p.key] ? '' : ' unused') + '" data-pool="' + esc(p.key) + '"><h3>' +
        (flags.length ? '<span class="sflags">' + flags.map(flagImg).join('') + '</span>' : '') +
        '<span class="pn"' + tip + '>' + esc(name) + '</span>' + (p.meta ? '<span class="n">' + esc(p.meta) + '</span>' : '') + '</h3>' +
        (p.servers.length ? p.servers.map(function (s) {
          return '<div class="ssrv" data-srv="' + esc(p.key + '/' + s.id) + '"><span class="sdot ' + esc(s.dot || '') + '"></span>' +
            '<span class="nm2">' + esc(s.name) + (s.sub ? '<small>' + esc(s.sub) + '</small>' : '') + '</span>' +
            (s.now ? '<span class="also now" title="трафик идёт через этот сервер">сейчас</span>' : '') +
            (s.also ? '<span class="also">' + esc(s.also) + '</span>' : '') +
            (s.cc ? '<span class="flag">' + flagImg(s.cc) + esc(s.cc.toUpperCase()) + '</span>' : '') +
            '</div>';
        }).join('') : '<div class="ssrv muted">' + esc(p.empty || 'пусто') + '</div>') + '</div>';
    }
    var html = '<svg class="swires" aria-hidden="true"></svg>';
    cols.forEach(function (c, ci) {
      if (ci === 1 && cols.length === 3 && !three) return;
      var mid = three && ci === 1;
      var ps = c.pools.slice().sort(function (a, b) {
        var ra = a.key in rank ? rank[a.key] : 1e3 + c.pools.indexOf(a), rb = b.key in rank ? rank[b.key] : 1e3 + c.pools.indexOf(b);
        return ra - rb;
      });
      html += '<div class="scol' + (mid ? ' mid' : '') + '" data-col="' + (mid ? 1 : ci) + '"><div class="scolh">' + esc(c.title) +
        '<small>' + esc(c.sub || '') + '</small></div>' + ps.map(poolHtml).join('') + '</div>';
    });
    stage.innerHTML = html;
    stage.classList.toggle('notransit', !three);
    var svg = stage.querySelector('.swires');
    function box(k) { return stage.querySelector('[data-pool="' + (window.CSS && CSS.escape ? CSS.escape(k) : k) + '"]'); }
    function stacked() { return getComputedStyle(svg).display === 'none'; }

    var laneY = {};
    function place(o) {
      // the middle column: a transit pool and lanes stand level between their ends
      laneY = {};
      if (!three) return;
      var col = stage.querySelector('.scol.mid'), ct = col.getBoundingClientRect().top;
      var y = col.querySelector('.scolh').offsetHeight + GAP;
      var mids = order[1].slice().concat(cols[1].pools.filter(function (p) { return !used[p.key]; }).map(function (p) { return p.key; }));
      mids.forEach(function (k) {
        var ys = [];
        R.forEach(function (r) {
          var h = r.nodes.indexOf(k);
          if (h < 0) return;
          [r.nodes[h - 1], r.nodes[h + 1]].forEach(function (n) {
            var b = n && n.indexOf('L:') !== 0 && box(n);
            if (b) { var bb = b.getBoundingClientRect(); ys.push(bb.top + bb.height / 2 - ct); }
          });
        });
        var target = ys.length ? ys.reduce(function (s, v) { return s + v; }, 0) / ys.length : y;
        if (k.indexOf('L:') === 0) {
          var hgt = LANE * lanes[k].length, top = Math.max(y, target - hgt / 2);
          laneY[k] = top + ct - o.top;
          y = top + hgt + GAP;
        } else {
          var b = box(k), top2 = Math.max(y, target - b.offsetHeight / 2);
          b.style.top = top2 + 'px';
          y = top2 + b.offsetHeight + GAP;
        }
      });
      col.style.minHeight = (y + 4) + 'px';
    }

    function draw() {
      if (!stage.offsetParent) return;
      var midCol = stage.querySelector('.scol.mid');
      stage.querySelectorAll('.scol.mid .spool').forEach(function (b) { b.style.top = ''; });
      if (midCol) midCol.style.minHeight = '';
      if (stacked()) { svg.innerHTML = ''; return; }
      place(stage.getBoundingClientRect());
      var o = stage.getBoundingClientRect(), out = [];
      function rect(k) { var el = box(k), b = el.getBoundingClientRect(); return { l: b.left - o.left, r: b.right - o.left, t: b.top - o.top, h: b.height, head: el.querySelector('h3').offsetHeight }; }
      function ctr(k) {
        if (k.indexOf('L:') === 0) return laneY[k] + LANE * lanes[k].length / 2;
        var r = rect(k); return r.t + r.h / 2;
      }
      // slots: on every side of a card — in the order of the other end's height
      var sides = {};
      function want(k, side, ri, other) { (sides[k + side] = sides[k + side] || []).push({ ri: ri, y: other }); }
      R.forEach(function (r, ri) {
        if (!r.nodes.every(function (k) { return k.indexOf('L:') === 0 || box(k); })) { r.skip = true; return; }
        if (r.direct) { want(r.nodes[0], '<', ri, ctr(r.nodes[0])); return; }
        for (var h = 0; h < r.nodes.length - 1; h++) {
          want(r.nodes[h], '>', ri, ctr(r.nodes[h + 1]));
          want(r.nodes[h + 1], '<', ri, ctr(r.nodes[h]));
        }
      });
      Object.keys(sides).forEach(function (s) { sides[s].sort(function (a, b) { return a.y - b.y || a.ri - b.ri; }); });
      function slot(k, side, ri) {
        var l = sides[k + side], i = l.map(function (x) { return x.ri; }).indexOf(ri);
        if (k.indexOf('L:') === 0) return laneY[k] + LANE * (i + .5);
        var r = rect(k), body = r.h - r.head - 6;
        return r.t + r.head + body * (i + 1) / (l.length + 1);
      }
      var colX = {};
      stage.querySelectorAll('.scol').forEach(function (c) { var b = c.getBoundingClientRect(); colX[c.getAttribute('data-col')] = [b.left - o.left, b.right - o.left]; });

      R.forEach(function (r, ri) {
        if (r.skip || !r.nodes.length) return;
        var pause = r.paused ? ' pause' : '';
        function path(d, broken, extra) { out.push('<path class="rw' + (broken ? ' bad' : '') + pause + (extra || '') + '" data-r="' + ri + '" stroke="' + esc(r.color) + '" d="' + d + '"/>'); }
        function x(cx, cy) { out.push('<text class="xmark" data-r="' + ri + '" x="' + (cx - 5) + '" y="' + (cy + 4) + '">✕</text>'); }
        if (r.direct) {  // no gate: a stub from the left into its exit pool
          var e = rect(r.nodes[0]), y = slot(r.nodes[0], '<', ri);
          path('M' + (e.l - 60) + ',' + y + ' L' + e.l + ',' + y, r.tail_broken);
          return;
        }
        if (r.nodes.length < 2) return;
        // the fan: the strands from the pool's gates merge at the card
        var g = rect(r.nodes[0]), fx = g.r + FAN, fy = slot(r.nodes[0], '>', ri);
        var allBad = r.strands.length > 0 && r.strands.every(function (s) { return s.broken; });
        r.strands.forEach(function (s) {
          var row = stage.querySelector('[data-srv="' + r.nodes[0] + '/' + s.id + '"]'); if (!row) return;
          var rb = row.getBoundingClientRect(), y1 = rb.top - o.top + rb.height / 2;
          path(curve(g.r, y1, fx, fy), s.broken, ' fan');
          if (s.broken && !allBad) x(g.r + FAN * .45, (y1 + fy) / 2);
        });
        // the trunk and on
        var px = fx, py = fy;
        for (var h = 1; h < r.nodes.length; h++) {
          var k = r.nodes[h], last = h === r.nodes.length - 1;
          var bad = h === 1 ? allBad : (last && r.tail_broken);
          if (k.indexOf('L:') === 0) {
            var ly = slot(k, '<', ri), cx = colX[1];
            path(curve(px, py, cx[0], ly) + ' L' + cx[1] + ',' + ly, bad);
            if (bad) x((px + cx[0]) / 2, (py + ly) / 2);
            px = cx[1]; py = ly;
            continue;
          }
          var b = rect(k), y2 = slot(k, '<', ri);
          path(curve(px, py, b.l, y2), bad);
          if (bad) x((px + b.l) / 2, (py + y2) / 2);
          if (!last) { px = b.r; py = slot(k, '>', ri); }
        }
      });
      svg.innerHTML = out.join('');
      if (focused.length) focusRoutes(focused);
    }

    var focused = [];
    function clear() {
      stage.classList.remove('dim');
      stage.querySelectorAll('.hl').forEach(function (x) { x.classList.remove('hl'); });
    }
    function focusRoutes(list) {
      clear();
      focused = list || [];
      if (!focused.length) return;
      stage.classList.add('dim');
      focused.forEach(function (i) {
        svg.querySelectorAll('[data-r="' + i + '"]').forEach(function (w) { w.classList.add('hl'); });
        R[i].path.forEach(function (k) { var b = box(k); if (b) b.classList.add('hl'); });
      });
    }
    stage.querySelectorAll('.spool').forEach(function (b) {
      var k = b.getAttribute('data-pool');
      b.addEventListener('mouseenter', function () {
        var idx = R.map(function (r, i) { return r.path.indexOf(k) >= 0 ? i : -1; }).filter(function (i) { return i >= 0; });
        focusRoutes(idx); b.classList.add('hl'); stage.classList.add('dim');
        if (opt.onPool) opt.onPool(k, idx, b.querySelector('.pn').textContent);
      });
      b.addEventListener('mouseleave', function () { focusRoutes([]); if (opt.onPool) opt.onPool(null, [], ''); });
    });
    window.addEventListener('resize', draw);
    if (document.fonts) document.fonts.ready.then(draw);
    draw();
    return { draw: draw, focus: focusRoutes, order: order, country: country };
  };
  window.SchemeMap.country = country;
})();
