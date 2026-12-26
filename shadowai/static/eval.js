/* Self-evaluation. Everything runs in the browser: answers are never sent or stored. All texts come from the page (#ev). */
(() => {
  const D = JSON.parse(document.getElementById("ev").textContent), $ = s => document.querySelector(s);
  const quiz = $("#quiz"), res = $("#res"), planes = [...document.querySelectorAll(".land img")], RATE = [6, 12, 20, 34, 52, 80];
  const el = (tag, cls, text, ...kids) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; n.append(...kids); return n; };
  const steps = [{ id: "pais", q: D.country, a: D.countries.map((n, i) => [n, i]) }, ...D.questions];
  const got = {}, picked = {};         // value and button of each answer ("No" and "No lo sé" share a value)
  let at = 0;

  function ask(focus) {
    const s = steps[at];
    planes.forEach((im, i) => { im.style.transform = `translate3d(${(steps.length / 2 - at) * RATE[i] / 6}px,0,0) scale(${1 + at * .004 * (i + 1)})`; });
    const h = el("h2", "", s.q), list = el("div", "opts");
    h.tabIndex = -1;
    s.a.forEach(([label, v], i) => {
      const b = el("button", "opt", label);
      b.type = "button"; b.setAttribute("aria-pressed", picked[s.id] === i);
      b.onclick = () => { got[s.id] = v; picked[s.id] = i; if (++at < steps.length) ask(true); else show(); };
      list.append(b);
    });
    const bar = el("div", "prog", null, el("i")), foot = el("div", "qfoot");
    bar.firstChild.style.transform = `scaleX(${(at + 1) / steps.length})`;
    if (at) { const back = el("button", "lnk", "Volver"); back.type = "button"; back.onclick = () => { at--; ask(true); }; foot.append(back); }
    foot.append(el("span", "", `Pregunta ${at + 1} de ${steps.length}`));
    quiz.replaceChildren(bar, h, ...(s.help ? [el("p", "help", s.help)] : []), list, foot);
    if (focus) h.focus({ preventScroll: true });
  }

  function show() {
    // Protections missing (0 in place, 1 partial, 2 missing or unknown) count 60 %; how delicate and how many the data are, 40 %.
    const gaps = D.questions.filter(q => q.lens), sum = gaps.reduce((t, q) => t + got[q.id], 0);
    const load = D.questions.filter(q => !q.lens).reduce((t, q) => t + got[q.id], 0);
    const risk = sum / (gaps.length * 2) * .6 + load / 4 * .4, lv = !sum || risk < .3 ? 0 : risk < .6 ? 1 : 2, missing = gaps.filter(q => got[q.id] > 0);
    const name = D.countries[got.pais], fine = D.fines[name] || D.fines.otro;
    const h = el("h1", "", D.levels[lv][0]); h.tabIndex = -1;
    const scale = el("div", "scale l" + lv, null, el("i"), el("i"), el("i"));
    scale.setAttribute("aria-hidden", "true");
    const top = el("div", "rtop", null, h, scale, el("p", "sub", missing.length ? `${missing.length} de ${gaps.length} protecciones faltan, están a medias o no se conocen. ${D.levels[lv][1]}` : D.levels[lv][1]));

    const lenses = el("div", "lens");
    for (const [key, title, texts] of D.lenses) {
      const v = gaps.filter(q => q.lens === key).reduce((t, q) => t + got[q.id], 0), k = v === 0 ? 0 : v < 3 ? 1 : 2;
      lenses.append(el("div", "s" + k, null, el("h3", "", title), el("b", "", D.states[k]), el("p", "", texts[k])));
    }

    const money = el("div", "fine", null, el("h2", "", fine.title));
    if (fine.bars) {
      const ul = el("div", "stairs"), max = Math.max(...fine.bars.map(b => b[1]));
      fine.bars.forEach(([n, v, big, small]) => { const i = el("i"); i.style.width = v / max * 100 + "%"; ul.append(el("div", "", null, el("span", "", n), el("div", "", null, i), el("b", "", big), el("small", "", small))); });
      money.append(ul);
    } else if (fine.big) money.append(el("p", "bigf", fine.big));
    fine.text.forEach(t => money.append(el("p", "", t)));
    if (fine.links.length) money.append(el("p", "meta", "Fuentes: ", ...fine.links.flatMap(([n, u], i) => { const a = el("a", "", n); a.href = u; a.rel = "noopener"; return i ? [" · ", a] : [a]; })));

    const first = missing.map((q, i) => [q, i]).sort((x, y) => got[y[0].id] - got[x[0].id] || x[1] - y[1]).slice(0, 3).map(x => x[0]);
    const todo = el("div", "todo", null, el("h2", "", first.length ? "Por dónde empezar" : "Manténgalo así"));
    if (first.length) todo.append(el("ol", "", null, ...first.map(q => el("li", "", null, el("h3", "", q.todo[0]), el("p", "", q.todo[1])))));
    else todo.append(el("p", "", "Revise estas respuestas cada seis meses. Las herramientas de IA que usa su gente cambian rápido."));

    const go = el("a", "btn w", "Solicitar una auditoría"); go.href = "/solicitar?pais=" + encodeURIComponent(name);
    const pr = el("button", "btn gh", "Imprimir o guardar en PDF"); pr.type = "button"; pr.onclick = () => print();
    const again = el("button", "lnk", "Responder de nuevo"); again.type = "button";
    again.onclick = () => { at = 0; for (const k in got) { delete got[k]; delete picked[k]; } res.hidden = true; $("#evq").hidden = false; ask(true); scrollTo(0, 0); };
    const end = el("div", "next", null, el("h2", "", got.uso ? "La auditoría responde lo primero: qué IA usa su gente y dónde está el riesgo." : "Confirme con datos lo que cree saber."), el("div", "ctas", null, go, pr), again);
    res.firstElementChild.replaceChildren(top, lenses, el("div", "duo", null, money, todo), end, el("p", "meta", D.note));
    $("#evq").hidden = true; res.hidden = false; scrollTo(0, 0); h.focus({ preventScroll: true });
  }
  ask(false);
})();
