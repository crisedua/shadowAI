/* Home page scenes. Scroll Craft pins each act and publishes its progress as --sc-p; the two bespoke scenes below read it. */
ScrollCraft.mount(document.body);
(() => {
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const still = ScrollCraft.reduce, clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)), mix = (a, b, t) => a + (b - a) * t;
  const span = (p, a, b) => clamp((p - a) / (b - a)), ease = t => t * t * (3 - 2 * t), prog = el => parseFloat(el.style.getPropertyValue("--sc-p")) || 0;
  const near = el => { const r = el.getBoundingClientRect(); return r.bottom > -50 && r.top < innerHeight + 50; };
  let mx = 0, my = 0, ax = 0, ay = 0;
  if (!still && matchMedia("(hover:hover) and (pointer:fine)").matches)
    addEventListener("pointermove", e => { mx = e.clientX / innerWidth - .5; my = e.clientY / innerHeight - .5; }, { passive: true });
  const place = (el, stop) => {
    let x = 0, y = 0;
    for (let n = el; n && n !== stop; n = n.offsetParent) { x += n.offsetLeft; y += n.offsetTop; }
    return [x, y, el.offsetWidth, el.offsetHeight];
  };

  /* Scene 1: fly through one office window, then watch a customer's record leave the company. */
  const A = $("#inicio"), land = $(".land", A), planes = $$(".land img", A), room = $(".room", A), inner = $(".room-in", A),
    out = $(".outside", A), mon = $(".mon", A), all5 = $$(".fld", A);
  // Per plane, back to front: zoom, share of the pan toward the window, sway with the pointer. WIN: window centre and size in scene units.
  const RATE = [.1, .2, .36, .8, 4.3, 2.1], PAN = [.25, .35, .5, .75, 1, 1.25], SWAY = [3, 6, 10, 16, 24, 44], WIN = [1125, 508, 25.7, 30];
  let flds = all5, base = [], G = {};
  function measureA() {
    const u = land.offsetWidth / 1600;
    G = { u, wx: land.offsetLeft + WIN[0] * u, wy: land.offsetTop + WIN[1] * u, w: A.clientWidth, h: $("[data-sc-stage]", A).clientHeight };
    G.small = G.w <= 900;
    flds = all5.filter(f => f.offsetParent); // phones show four
    base = flds.map(f => place(f, inner));
  }
  function sceneA(p) {
    const z = still ? (p > .3 ? 1 : 0) : ease(span(p, .03, .42)), S = Math.exp(RATE[4] * z), pan = 1 - (1 - z) * (1 - z);
    planes.forEach((im, i) => {
      const k = still ? 1 : Math.exp(RATE[i] * z), go = still ? 0 : pan * PAN[i];
      im.style.transform = `translate3d(${(G.w / 2 - G.wx) * go - ax * SWAY[i]}px,${(G.h / 2 - G.wy) * go - ay * SWAY[i] * .4}px,0) scale(${k})`;
    });
    planes[5].style.opacity = still ? 1 : 1 - span(z, .45, .7);
    const ww = WIN[2] * G.u * S * 1.05, wh = WIN[3] * G.u * S * 1.05, open = still ? z : span(z, .3, .5);
    room.style.visibility = open > 0 ? "visible" : "hidden";
    room.style.opacity = open;
    room.style.clipPath = still ? "none" : `inset(${Math.max(0, (G.h - wh) / 2)}px ${Math.max(0, (G.w - ww) / 2)}px)`;
    inner.style.transform = `scale(${still ? 1 : mix(.2, 1, ease(span(z, .3, 1)))})`;
    const shut = (1 - ease(span(p, .54, .66))) * 100;
    out.style.transform = G.small ? `translateY(${shut}%)` : `translateX(${shut}%)`;
    mon.style.transform = `perspective(1400px) rotateY(${still || G.small ? 0 : 16 * ease(span(p, .52, .7))}deg)`;
    const n = flds.length;
    flds.forEach((f, i) => {
      const t = ease(span(p, .6 + i * .035, .76 + i * .035)), [x, y, , h] = base[i], col = i % 2, k = G.small ? 1 : [1.15, .95, 1.06, 1, 1.18][i % 5];
      const X = G.small ? G.w * (col ? .51 : .05) : G.w * (.76 + col * .055), Y = G.small ? G.h * .74 + 40 + Math.floor(i / 2) * (h + 8) : G.h * .2 + i * G.h * .66 / n;
      const arc = still ? 0 : Math.sin(t * Math.PI);
      f.style.transform = `translate3d(${(X - x) * t - ax * 34 * t * k}px,${(Y - y) * t - arc * 60 - ay * 18 * t * k}px,0) scale(${mix(1, k, t)}) rotate(${arc * (col ? 5 : -4)}deg)`;
      f.classList.toggle("gone", t > .55);
    });
  }

  /* Scene 2: one sheet per person and AI service leaves the building, then every sheet lines up into the report. */
  const B = $("#auditoria"), cv = $("canvas", B), cx = cv.getContext("2d"), landB = $(".land", B), plB = $$(".land img", B),
    rows = JSON.parse($("#filas").textContent), labs = $$(".fila", B), chart = $(".chart", B);
  const rnd = (n => () => (n = (n * 16807) % 2147483647) / 2147483647)(77);
  const LIT = [[1232, 250], [1054, 293], [1089, 293], [1232, 293], [1018, 336], [1054, 379], [1161, 379], [1232, 379], [1196, 422], [1054, 465], [1125, 508], [1161, 508],
    [1089, 551], [1232, 551], [1089, 594], [1161, 594], [1054, 637], [1018, 723], [1196, 723], [1054, 766], [1161, 766], [1054, 809], [1232, 852], [1089, 895]];
  const sheets = [];
  rows.forEach((r, ri) => { for (let c = 0; c < r[1]; c++) sheets.push({ ri, c, w: LIT[Math.floor(rnd() * LIT.length)], a: rnd(), b: rnd(), d: rnd(), s: rnd(), ok: r[2] }); });
  sheets.sort((x, y) => x.d - y.d);
  let H = { rows: [] };
  function measureB() {
    const st = $("[data-sc-stage]", B), dpr = Math.min(devicePixelRatio || 1, 2), c = place(chart, st);
    H = { w: st.clientWidth, h: st.clientHeight, u: landB.offsetWidth / 1600, lx: landB.offsetLeft, ly: landB.offsetTop, rows: labs.map(l => place(l, st)) };
    H.small = H.w <= 900;
    cv.width = H.w * dpr; cv.height = H.h * dpr; cx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const lab = H.small ? 0 : 176, max = Math.max(...rows.map(r => r[1]));
    H.x0 = c[0] + lab; H.step = Math.min(24, (c[2] - lab - 44) / max); H.sw = H.step * .74; H.sh = Math.min(H.sw * 1.32, 26);
  }
  function sheet(x, y, w, r, col, al, tag) {
    if (al <= 0) return;
    const h = w * 1.32;
    cx.save(); cx.globalAlpha = al; cx.translate(x, y); cx.rotate(r);
    if (w > 13) { cx.fillStyle = "rgba(13,48,125,.18)"; cx.fillRect(-w / 2 + w * .07, -h / 2 + w * .12, w, h); }
    cx.fillStyle = col; cx.fillRect(-w / 2, -h / 2, w, h);
    if (tag > .02) {
      cx.globalAlpha = al * tag; cx.fillStyle = "#ff6a45"; cx.fillRect(-w * .34, -h * .36, w * .3, w * .3);
      cx.fillStyle = "#9fb9e6"; for (let i = 0; i < 4; i++) cx.fillRect(-w * .34, -h * .02 + i * h * .12, w * (i === 3 ? .4 : .68), Math.max(1, h * .045));
    }
    cx.restore();
  }
  const rgb = (a, b, t) => `rgb(${a.map((v, i) => Math.round(mix(v, b[i], t))).join()})`;
  function sceneB(p, now) {
    const away = ease(span(p, .46, .74)), T = still ? 0 : now / 1000, rise = 1 - span(p, 0, .5);
    plB.forEach((im, i) => {
      im.style.transform = `translate3d(${-ax * SWAY[i]}px,${away * H.h * [.85, .8, .8, .9, 1.15, 1.3][i] + rise * [0, -4, -8, -14, 0, 26][i]}px,0)`;
    });
    chart.style.opacity = span(p, .72, .84);
    cx.clearRect(0, 0, H.w, H.h);
    sheets.forEach((q, i) => {
      const R = H.rows[q.ri]; if (!R) return;
      const go = clamp((p + .1 - q.a * .34) / .34), t = ease(go), x0 = H.lx + q.w[0] * H.u, y0 = H.ly + q.w[1] * H.u;
      const X = H.w * (-.04 + q.b * 1.04), Y = H.h * (H.small ? .34 + q.s * .42 : X < H.w * .56 ? .45 + q.s * .4 : .05 + q.s * .7), size = mix(5, H.small ? 12 + q.d * 24 : 15 + q.d * q.d * 60, t);
      const x = mix(x0, X, t) + Math.sin(T * .5 + i) * 9 * t - ax * 70 * q.d * t;
      const y = mix(y0, Y, Math.pow(t, .7)) - Math.sin(t * Math.PI) * H.h * .12 + Math.cos(T * .6 + i * 1.7) * 8 * t - ay * 40 * q.d * t;
      const k = ease(span(p, .5 + q.b * .1, .7 + q.b * .1)), arc = still ? 0 : Math.sin(k * Math.PI);
      const fx = H.x0 + q.c * H.step + H.sw / 2, fy = H.small ? R[1] + R[3] - H.sh / 2 - 2 : R[1] + R[3] / 2;
      const r = still ? 0 : Math.sin(i * 2.4 + T * .35) * .5 * t * (1 - k) + arc * (q.b - .5) * 2;
      sheet(mix(x, fx, k), mix(y, fy, k) - arc * 40 * (q.s - .5), mix(size, H.sw, k), r, rgb([255, 255, 255], q.ok ? [22, 87, 217] : [255, 106, 69], span(k, .45, .95)), Math.min(1, go * 8), 1 - span(k, .4, .8));
    });
  }

  let last = "";
  const all = () => { measureA(); measureB(); last = ""; };
  all(); addEventListener("resize", all); addEventListener("load", all);
  if (document.fonts) document.fonts.ready.then(all);
  (function frame(now) {
    ax += (mx - ax) * .06; ay += (my - ay) * .06;
    if (near(A)) { const p = prog(A), key = p + "|" + ax.toFixed(4) + ay.toFixed(4); if (key !== last) { last = key; sceneA(p); } }
    if (near(B)) sceneB(prog(B), now || 0);
    requestAnimationFrame(frame);
  })(0);
})();
