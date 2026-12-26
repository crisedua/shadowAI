"""Public pages of the web portal, in Spanish. The home page speaks to managers about data protection law;
what IT needs is on /ficha-ti and the sample dashboard on /demostracion.

Layers and scroll effects use Scroll Craft by Nate Herk (static/scrollcraft.*, MIT, unmodified); the engine reads the data-sc-* attributes.
Without JavaScript the page shows every section, without motion.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from functools import lru_cache
from html import escape as e

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = {     # public path -> (file, content type)
    "/ejemplo/resumen-ejecutivo.pdf": ("resumen_ejecutivo.pdf", "application/pdf"),
    "/ejemplo/informe-completo.pdf": ("informe_completo.pdf", "application/pdf"),
    "/ejemplo/datos.xlsx": ("datos.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
}
VENDORS = "FortiGate · Palo Alto · Cisco ASA · pfSense · Squid · Blue Coat · Suricata · Zeek · DNS de Windows · Pi-hole · CEF · LEEF · JSON · CSV"
DETECTS = ["Qué servicios de IA se contactaron, cuándo y con qué frecuencia", "Qué usuario, equipo o IP los usó, si el log lo registra",
           "Cuántos datos se enviaron y si el acceso fue permitido o bloqueado", "El uso probable, como estimación según el servicio y la dirección visitada"]
CANNOT = ["Qué se escribió, qué archivo se subió o si contenía información confidencial", "El uso fuera de su red: celulares con datos móviles o equipos en casa sin VPN",
          "Funciones de IA integradas en otro software que usa el mismo dominio", "Si una cuenta es personal o corporativa, salvo que el log lo indique"]
SENT = ["Hora, volumen y si fue permitido o bloqueado", "Un código en lugar de cada usuario, IP y equipo", "Para servicios de IA: sitio, ruta sin parámetros y programa usado",
        "Departamentos, si usted los entrega"]
KEPT = ["Los logs originales", "Nombres, IP y equipos", "La clave que genera los códigos y la tabla que los relaciona con personas", "Los nombres de los demás sitios visitados"]
FAQ = [
    ("¿Puede el informe probar que se filtró información confidencial?",
     "No. Un volumen alto enviado a un servicio de IA es una señal para investigar, no una prueba. Para saber qué se compartió hacen falta otras fuentes, "
     "como un sistema de prevención de pérdida de datos (DLP), los registros del proveedor de IA o una conversación con la persona."),
    ("¿Puede el portal saber a quién corresponde un código?", "No. La clave se genera en su equipo y nunca se envía."),
    ("¿Qué hay que instalar?", "Python 3.10 o superior en el computador que ejecuta el agente. Nada en la red ni en los equipos de los empleados."),
    ("¿Qué período conviene analizar?", "Entre dos y cuatro semanas. El portal acepta hasta 100 MB de datos codificados por auditoría."),
    ("¿Cuánto tiempo se guardan los datos?", "Los registros enviados se eliminan al iniciar el análisis. Los informes, a los 30 días o cuando usted los borre."),
]

STATIC = {      # public path -> content type
    "scrollcraft.js": "text/javascript; charset=utf-8", "scrollcraft.css": "text/css; charset=utf-8", "home.js": "text/javascript; charset=utf-8", "demo.js": "text/javascript; charset=utf-8", "eval.js": "text/javascript; charset=utf-8",
    "site.css": "text/css; charset=utf-8", "archivo.woff2": "font/woff2", "icon.svg": "image/svg+xml", "LICENSES.txt": "text/plain; charset=utf-8",
    **{f"informe-{n}.webp": "image/webp" for n in (1, 2, 3, 5)}, **{f"capa-{n}.svg": "image/svg+xml" for n in range(1, 7)}, **{f"cerro-{n}.svg": "image/svg+xml" for n in "abc"},
}
CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'"


@lru_cache(maxsize=None)
def static(name):
    with open(os.path.join(HERE, "static", name), "rb") as fh:
        return fh.read()


def asset(name):
    """Address that changes with the content, so browsers can keep each file for a year."""
    return f"/static/{name}?v={hashlib.sha256(static(name)).hexdigest()[:10]}"


def operator():
    """Who runs the portal, from the environment; nothing is shown for values that are not set."""
    get = lambda k: " ".join(os.environ.get(k, "").split())[:200]
    return {"name": get("SHADOWAI_OPERATOR"), "info": get("SHADOWAI_OPERATOR_INFO"), "email": get("SHADOWAI_CONTACT_EMAIL")}


def sample(path):
    name, ctype = SAMPLES[path]
    with open(os.path.join(HERE, "sample", name), "rb") as fh:
        return fh.read(), ctype, name


def _shell(title, desc, body, home=False, page=""):
    links = "".join(f'<a class="l" href="/#{a}">{n}</a>' for a, n in (("ley", "La ley"), ("informe", "El informe"), ("paises", "Países")))
    links += '<a class="l" href="/evaluacion">Evalúe su riesgo</a>'
    op = operator()
    who = " · ".join(e(x) for x in (op["name"], op["info"]) if x)
    mail = f'<a href="mailto:{e(op["email"], quote=True)}">{e(op["email"])}</a>' if op["email"] else ""
    css = f'<link rel="stylesheet" href="{asset("scrollcraft.css")}">' if home else ""
    noscript = ('<noscript><style>[data-sc-cue],[data-sc-in],[data-sc-stagger]>*{opacity:1!important;transform:none!important}.room,.act canvas,.lands .ridge{display:none}'
                '.act [data-sc-stage]{position:relative!important;height:auto!important;padding:7rem 0 4rem}.copies,.copy,.chart{position:relative!important;inset:auto!important}'
                '.copies{display:grid;gap:3rem}.chart{opacity:1!important}.sky .land{opacity:.25}.rail{flex-wrap:wrap;width:auto}'
                '</style></noscript>') if home else ""
    return (f'<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<link rel="icon" href="{asset("icon.svg")}"><title>{e(title)}</title><meta name="description" content="{e(desc, quote=True)}"><link rel="preload" href="{asset("archivo.woff2")}" as="font" type="font/woff2" crossorigin>'
            f'<style>@font-face{{font-family:Archivo;src:url({asset("archivo.woff2")}) format("woff2");font-weight:100 900;font-display:swap}}</style>'
            f'{css}<link rel="stylesheet" href="{asset("site.css")}">{noscript}</head><body class="{"home" if home else page}">'
            f'<header class="nav"><div class="wrap"><a class="brand" href="/">Shadow AI Audit</a>{links}<a href="/app?lang=es">Ingresar</a><a class="btn p" href="/solicitar">Solicitar una auditoría</a></div></header>'
            f'<main>{body}</main>'
            f'<footer><div class="wrap"><p>{"<strong>" + who + "</strong><br>" if who else ""}Vemos conexiones, no el contenido de los mensajes.</p>'
            f'<nav><a href="/solicitar">Contacto</a><a href="/ficha-ti">Ficha para TI</a><a href="/privacidad">Política de privacidad</a><a href="/app?lang=es">Clientes</a>{mail}</nav></div></footer></body></html>')


CTA = '<a class="btn p" href="/solicitar">Solicitar una auditoría</a>'
RECORD = [("Nombre", "María Rojas"), ("Documento", "15.•••.•••-4"), ("Teléfono", "+56 9 •••• 2210"), ("Diagnóstico", "Diabetes tipo 2"), ("Deuda", "$ 1.840.000")]    # invented
CHILE_START = datetime.date(2027, 10, 15)       # Ley 21.855, Diario Oficial 23-11-2026
# Checked on 2026-12-26 against the official texts linked here: country, figure, sentence, source name, source address
COUNTRIES = [
    ("Chile", None, "para que rija la nueva ley de datos personales, el 15 de octubre de 2027.", "Ley 21.719", "https://www.bcn.cl/leychile/navegar?idNorma=1230520"),
    ("Perú", "48 horas", "para avisar a la autoridad si un incidente expone datos sensibles o de muchas personas.", "Reglamento de la Ley 29733", "https://www.gob.pe/institucion/anpd/campa%C3%B1as/128319-nuevo-reglamento-de-proteccion-de-datos-personales"),
    ("México", "De inmediato", "hay que informar a las personas si una vulneración las afecta de forma significativa.", "Ley federal de 2025", "https://www.diputados.gob.mx/LeyesBiblio/pdf/LFPDPPP.pdf"),
    ("Argentina", "Prohibido", "enviar datos personales a países sin protección adecuada, salvo excepciones.", "Ley 25.326, artículo 12", "https://www.argentina.gob.ar/normativa/nacional/ley-25326-64790/actualizacion"),
]


@lru_cache(maxsize=None)
def _demo():
    with open(os.path.join(HERE, "sample", "demo.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _rows(n=7):
    """The most used services of the sample: (name, people and machines, approved)."""
    d, users = _demo(), {}
    for who, _, service, *_ in d["pairs"]:
        users.setdefault(service, set()).add(who)
    ok = {x["name"]: x["sanctioned"] for x in d["services"]}
    return [(k, len(v), ok.get(k, False)) for k, v in sorted(users.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:n]]


def render(today=None):
    land = lambda planes=range(1, 7), eager=True: ('<div class="land" aria-hidden="true">' + "".join(
        f'<img src="{asset(f"capa-{n}.svg")}" alt="" width="1600" height="1000"{"" if eager else " loading=lazy"}>' for n in planes) + "</div>")
    paper = lambda n, alt="": f'<img src="{asset(f"informe-{n}.webp")}" width="911" height="1288" alt="{e(alt, quote=True)}" loading="lazy">'
    days = (CHILE_START - (today or datetime.date.today())).days
    out = []
    # 1. The camera flies through one office window; inside, a customer's record leaves the company field by field.
    out.append('<section class="act sky" id="inicio" data-sc-act="pin" data-sc-span="5.2"><div data-sc-stage>' + land()
               + '<div class="room"><div class="room-in"><div class="desk"></div><div class="outside"><b>Fuera de su empresa</b></div>'
               '<div class="mon"><div class="scr"><p class="bar">Asistente de IA</p><p class="ask">Resume esta ficha y escríbele a la clienta:</p><div class="rec">'
               + "".join(f'<div class="fld"><span>{e(k)}</span><b>{e(v)}</b></div>' for k, v in RECORD) + '</div></div></div></div></div>'
               '<div class="wrap copies"><div class="copy top" data-sc-cue="0 .2 0 .6"><h1>¿Qué datos de sus clientes terminan en la IA?</h1>'
               '<p class="lead">La ley hace responsable a su empresa. Nosotros le mostramos dónde está el riesgo.</p>'
               f'<div class="ctas">{CTA}<a class="btn g" href="/evaluacion">Evalúe su riesgo</a></div></div>'
               '<div class="copy in" data-sc-cue=".36 .62 .2 .15"><h2>Alguien quiere ahorrar tiempo.</h2><p class="lead">Pega la ficha de una clienta en una IA.</p></div>'
               '<div class="copy in" data-sc-cue=".62 1 .25 0"><h2>Los datos ya salieron.</h2><p class="lead">Y nadie en la gerencia se enteró.</p></div></div></div></section>')
    # 2. The law, as one sentence in front of the mountains
    out.append('<section class="law" id="ley" data-sc-act="flow"><div class="ridge r1" data-sc-parallax="-2.4" aria-hidden="true"></div><div class="ridge r2" data-sc-parallax="-1.2" aria-hidden="true"></div>'
               '<div class="wrap"><h2 data-sc-in>No es un tema de TI. <span>Ante la ley, responde la empresa.</span></h2></div><div class="ridge r3" data-sc-parallax=".9" aria-hidden="true"></div></section>')
    # 3. Peak: sheets leave every window, then line up into the report
    rows = _rows()
    total = sum(r[1] for r in rows)
    out.append('<section class="act sky" id="auditoria" data-sc-act="pin" data-sc-span="4.4"><div data-sc-stage>' + land(eager=False) + '<canvas aria-hidden="true"></canvas>'
               '<div class="wrap copies"><div class="copy top" data-sc-cue="0 .42 0 .25"><h2>Ahora piense en toda la empresa.</h2></div>'
               '<div class="copy top" data-sc-cue=".5 1 .25 0"><h2>La auditoría pone orden.</h2><p class="lead">Qué IA se usa, cuánta gente la usa y cuál nadie aprobó.</p></div>'
               '<div class="chart" role="img" aria-label="' + e("Ejemplo con datos ficticios, usuarios y equipos por servicio: " + ", ".join(f"{n} {c}{'' if ok else ' (no aprobado)'}" for n, c, ok in rows), quote=True) + '">'
               + "".join(f'<div class="fila"><span>{e(n)}</span><b>{c}</b></div>' for n, c, ok in rows)
               + '<p class="key"><i></i>No aprobada<i class="ok"></i>Aprobada<span>Cada hoja es un usuario o equipo. Datos ficticios.</span></p></div></div></div></section>'
               f'<script type="application/json" id="filas">{json.dumps(rows, ensure_ascii=False)}</script>')
    # 4. What management receives
    out.append('<section class="rep" id="informe" data-sc-act="flow"><div class="wrap"><div class="stack" aria-hidden="true">'
               f'<div data-sc-parallax="-1.9">{paper(3)}</div><div data-sc-parallax="-.5">{paper(2)}</div><div data-sc-parallax="1.3">{paper(1)}</div></div>'
               '<div class="rt" data-sc-in><h2>Un informe para llevar al directorio</h2><ul><li>Dónde está el riesgo</li><li>Qué áreas lo concentran</li><li>Qué corregir primero</li></ul>'
               '<a class="btn p" href="/ejemplo/resumen-ejecutivo.pdf">Descargar ejemplo (PDF)</a><a class="dl" href="/demostracion">Explorar el ejemplo en línea</a></div></div></section>')
    # 5. Countries, side by side
    cards = ""
    for name, big, text, src, url in COUNTRIES:
        if big is None:
            big, text = (f"{days} días", text) if days > 1 else ("Ya rige", "la nueva ley de datos personales, desde el 15 de octubre de 2027.")
        cards += f'<article class="pais"><h3>{name}</h3><p class="big">{big}</p><p>{e(text)}</p><a href="{e(url, quote=True)}" rel="noopener">{e(src)}</a></article>'
    out.append('<section class="lands" id="paises" data-sc-act="pan" data-sc-span="3.6"><div data-sc-stage><div class="ridge p1" aria-hidden="true"></div><div class="ridge p2" aria-hidden="true"></div>'
               '<div class="rail" data-sc-pan=".02"><div class="intro"><h2>La exigencia crece en toda la región</h2></div>' + cards
               + '<div class="intro end-c"><h3>¿Está en otro país?</h3><p>Cuéntenos cuál.</p>' + CTA + '<p class="meta">Información general, no asesoría legal. Revisada el 26-12-2026.</p></div></div></div></section>')
    out.append('<section class="self"><div class="wrap"><h2 data-sc-in>¿Y su empresa, qué riesgo corre?</h2><div data-sc-in><p>Nueve preguntas para gerentes. Sin tecnicismos y sin dejar sus datos.</p>'
               '<a class="btn w" href="/evaluacion">Hacer la autoevaluación</a></div></div></section>')
    # 6. How it works and what it does not do
    out.append('<section class="how"><div class="wrap"><h2 data-sc-in>Usted pide. TI ejecuta un archivo. Usted recibe el informe.</h2>'
               '<div class="trio" data-sc-in data-sc-stagger="80"><p><b>Sin exponer nombres.</b> Se reemplazan por códigos antes de salir, o todo se procesa en un equipo suyo.</p>'
               '<p><b>Sin leer mensajes.</b> Vemos conexiones a servicios de IA, no lo que se escribió.</p>'
               '<p><b>Sin promesas de más.</b> El informe muestra dónde investigar. No prueba una filtración ni reemplaza a su asesor legal.</p></div>'
               '<p class="meta"><a href="/ficha-ti">Ficha técnica para su equipo de TI</a></p></div></section>')
    # 7. Close
    out.append('<section class="end" data-sc-act="flow"><div class="ridge r1" data-sc-parallax="-2" aria-hidden="true"></div><div class="ridge r2" data-sc-parallax="-1" aria-hidden="true"></div>'
               f'<div class="wrap"><h2 data-sc-in>Sepa qué está saliendo antes de que se lo pregunten.</h2>{CTA.replace("btn p", "btn w")}</div><div class="ridge r3" data-sc-parallax=".8" aria-hidden="true"></div></section>'
               f'<script src="{asset("scrollcraft.js")}"></script><script src="{asset("home.js")}"></script>')
    return _shell("Protección de datos personales e IA: qué datos salen de su empresa",
                  "Auditoría para gerencias de Latinoamérica: qué herramientas de IA usa su empresa y dónde están en riesgo los datos personales.", "".join(out), home=True)


def render_demo():
    data = json.dumps(_demo(), ensure_ascii=False).replace("<", "\\u003c")
    opt = lambda items: "".join(f'<option value="{v}">{n}</option>' for v, n in items)
    body = ('<section class="sec doc"><div class="wrap"><h1>Explore un resultado de ejemplo</h1>'
               '<p class="sub">Datos ficticios: 66 usuarios y equipos durante 14 días. Elija un servicio para ver quién lo usa.</p>'
               '<div class="dash"><div class="bar1"><label>Área<select id="fa"><option value="">Todas</option></select></label>'
               f'<label>Riesgo<select id="fr">{opt((("", "Todos"), ("high", "Alto"), ("medium", "Medio"), ("low", "Bajo")))}</select></label>'
               f'<label>Estado<select id="fo">{opt((("", "Todos"), ("no", "No aprobado"), ("si", "Aprobado")))}</select></label>'
               '<div role="group" aria-label="Medir"><span>Medir</span><div class="seg"><button type="button" id="m1" aria-pressed="true">Registros</button><button type="button" id="m2" aria-pressed="false">Datos enviados</button></div></div>'
               '<div role="group" aria-label="Identidades"><span>Identidades</span><div class="seg"><button type="button" id="v1" aria-pressed="true">Como lo ve usted</button><button type="button" id="v2" aria-pressed="false">Como lo ve el portal</button></div></div></div>'
               '<div class="kp"><div><strong id="k1"></strong><span>servicios de IA</span></div><div><strong id="k2"></strong><span>usuarios y equipos</span></div>'
               '<div><strong id="k3"></strong><span>enviados</span></div><div><strong id="k4"></strong><span>servicios no aprobados</span></div></div>'
               '<div class="dgrid"><div><h3>Servicios de IA</h3><div class="lst" id="sv"></div></div><div><h3 id="wh">Quién lo usa</h3><p class="meta" id="wm"></p>'
               '<div class="lst" tabindex="0"><table><thead><tr><th>Identidad</th><th>Área</th><th id="wc">Registros</th></tr></thead><tbody id="wt"></tbody></table></div></div></div>'
               '<p class="foot1">El volumen indica cuánto se envió, no qué contenía. “Sin dato”: ese log no registra volumen.</p></div>'
               '<noscript><p>La demostración necesita JavaScript. Puede descargar el informe de ejemplo.</p></noscript></div></section>')
    body += f'<script type="application/json" id="dd">{data}</script><script src="{asset("demo.js")}"></script>'
    return _shell("Demostración · Shadow AI Audit", "Explore un resultado de ejemplo con datos ficticios.", body)


def render_it(origin="https://su-portal"):
    lst = lambda items: "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>"
    body = ('<section class="sec doc"><div class="wrap"><h1>Ficha técnica para TI</h1><p class="sub">Un solo archivo, en un equipo que pueda leer los logs de firewall, proxy o DNS. Hay dos modos.</p>'
            f'<p class="meta">Lee logs de {VENDORS}</p>'
            '<div class="cmd"><h2>100% local</h2><p>El análisis y el informe se hacen en su equipo. No se sube ningún dato.</p><code>python3 shadowai-agent.pyz --local /ruta/a/los/logs --lang es</code>'
            '<h2>Con portal</h2><p>Se envían datos de conexión con códigos en lugar de nombres e IP.</p>'
            f'<code>python3 shadowai-agent.pyz {e(origin)} /ruta/a/los/logs --user su-usuario --lang es</code></div>'
            f'<h2>Qué sale de su red en modo portal</h2><div class="out"><div><h3>Se envía</h3>{lst(SENT)}</div><div><h3>Se queda con usted</h3>{lst(KEPT)}</div></div>'
            '<p class="meta">Excepción: si un servicio de IA usa una dirección con el nombre de su empresa, como empresa.ejemplo-ia.com, esa dirección se envía tal cual.</p>'
            '<h2>Qué puede detectar y qué no</h2><p class="sub">Los logs muestran conexiones, no contenido. El informe señala dónde investigar; no demuestra que se haya compartido información confidencial.</p>'
            f'<div class="two"><div class="yes"><h3>Sí detecta</h3>{lst(DETECTS)}</div><div class="no"><h3>No puede establecer</h3>{lst(CANNOT)}</div></div>'
            '<h2>Preguntas</h2>' + "".join(f"<details><summary>{e(q)}</summary><p>{e(a)}</p></details>" for q, a in FAQ)
            + '<p class="meta">Archivos del ejemplo: <a href="/ejemplo/informe-completo.pdf">informe completo (PDF)</a> y <a href="/ejemplo/datos.xlsx">datos de respaldo (Excel)</a>.</p></div></section>')
    return _shell("Ficha técnica para TI · Shadow AI Audit", "Cómo se ejecuta la auditoría, qué datos salen de la red y qué puede detectar.", body)


YES = [["Sí", 0], ["En parte", 1], ["No", 2], ["No lo sé", 2]]
BCN = "https://www.bcn.cl/leychile/navegar?idNorma=1209272"
# Self-evaluation for managers. "lens" groups a protection; questions without it measure how much is exposed.
EVAL = {
    "country": "¿En qué país está su empresa?",
    "countries": ["Chile", "Argentina", "Perú", "México", "Otro país"],
    "questions": [
        {"id": "uso", "lens": "dinero", "q": "¿Sabe qué herramientas de IA usa su gente hoy?", "help": "Por ejemplo ChatGPT, Copilot o Gemini, aprobadas o no.", "a": YES,
         "todo": ["Averigüe qué IA se usa", "Pida a cada jefatura una lista esta semana y compárela con lo que muestra una auditoría."]},
        {"id": "reglas", "lens": "clientes", "q": "¿Está por escrito qué datos no se pueden poner en una IA?", "a": YES,
         "todo": ["Escriba una regla de una página", "Diga qué datos nunca van a una IA: documentos de identidad, salud, deudas y claves. Envíela a todos."]},
        {"id": "cuentas", "lens": "clientes", "q": "¿Su gente usa cuentas de IA contratadas por la empresa, y no cuentas personales?", "a": YES,
         "todo": ["Ofrezca una herramienta aprobada", "Con una cuenta de empresa puede fijar condiciones sobre los datos. Con una personal, no."]},
        {"id": "delicados", "q": "¿Guarda datos delicados de personas?", "help": "Salud, deudas, huellas, datos de niños.", "a": [["No", 0], ["Algunos", 1], ["Sí, muchos", 2], ["No lo sé", 2]]},
        {"id": "cuantas", "q": "¿De cuántas personas tiene datos?", "help": "Clientes, pacientes, alumnos y trabajadores.", "a": [["Menos de 1.000", 0], ["Entre 1.000 y 50.000", 1], ["Más de 50.000", 2], ["No lo sé", 2]]},
        {"id": "cargo", "lens": "ley", "q": "¿Hay una persona a cargo de proteger los datos personales?", "a": YES,
         "todo": ["Nombre a un responsable", "Una persona con nombre y tiempo asignado, que informe a la gerencia."]},
        {"id": "aviso", "lens": "dinero", "q": "Si mañana se filtran datos, ¿sabe a quién avisar y en qué plazo?", "a": YES,
         "todo": ["Prepare el aviso antes del problema", "Defina quién decide, a quién se avisa y qué se dice a los clientes. Pida a su abogado que confirme el plazo."]},
        {"id": "pruebas", "lens": "ley", "q": "Si la autoridad pregunta, ¿puede mostrar qué hizo para proteger los datos?", "a": YES,
         "todo": ["Junte sus pruebas", "Guarde en un solo lugar la regla, las capacitaciones, los contratos y los informes."]},
    ],
    "levels": [["Riesgo bajo", "Tiene lo básico en orden."], ["Riesgo medio", "Todavía puede ordenarlo con calma."], ["Riesgo alto", "Conviene llevarlo a la próxima reunión de gerencia."]],
    "states": ["En orden", "Con dudas", "Expuesto"],
    "lenses": [
        ["ley", "Cumplimiento", ["Hay responsable y hay pruebas de lo que se hizo.", "Podría responder a la autoridad solo en parte.", "Hoy le costaría demostrar que protegió los datos."]],
        ["dinero", "Dinero", ["Sabe qué se usa y cómo reaccionar. Eso reduce el costo de un incidente.", "Un incidente le tomaría por sorpresa en algún punto, y la demora cuesta.",
                              "Investigar, avisar y defenderse cuesta más cuando se parte de cero."]],
        ["clientes", "Confianza de sus clientes", ["Su gente sabe qué puede compartir y dónde.", "Hay reglas o cuentas a medias: depende del criterio de cada persona.",
                                                 "Los datos de un cliente podrían terminar en una cuenta personal."]],
    ],
    # Checked on 2026-12-26 against official sources: art. 35, 36 and sixth transitory article of Ley 21.719; UTM of December 2026 (SII): $72.802
    "fines": {
        "Chile": {"title": "Multas máximas en Chile", "bars": [["Leve", 5000, "5.000 UTM", "unos $364 millones"], ["Grave", 10000, "10.000 UTM", "unos $728 millones"], ["Gravísima", 20000, "20.000 UTM", "unos $1.456 millones"]],
                  "text": ["Son topes, no lo que paga una empresa típica. La ley rige desde el 15 de octubre de 2027.",
                           "Una empresa que no es pequeña y ya fue sancionada dos o más veces en 30 meses puede llegar al 2% o 4% de sus ingresos anuales, según la gravedad.",
                           "Durante los primeros 12 meses, las empresas de menor tamaño pueden recibir una amonestación escrita en vez de una multa."],
                  "links": [["Ley 21.719", BCN], ["Fecha de inicio", "https://www.bcn.cl/leychile/navegar?idNorma=1230520"], ["UTM diciembre 2026", "https://www.sii.cl/valores_y_fechas/utm/utm2026.htm"]]},
        "Perú": {"title": "Multas en Perú", "big": "Hasta 100 UIT",
                 "text": ["Es el tope para una infracción muy grave, y no puede superar el 10% de los ingresos brutos anuales.", "En enero de 2026 la autoridad multó a un banco con S/ 326.700 por el uso indebido de datos biométricos."],
                 "links": [["Ley 29733", "https://cdn.www.gob.pe/uploads/document/file/272360/Ley%20N%C2%BA%2029733.pdf.pdf"], ["Multa de enero de 2026", "https://www.gob.pe/institucion/minjus/noticias/1333997-minjusdh-multa-a-bancos-por-uso-indebido-de-datos-biometricos-y-alerta-a-ciudadanos-sobre-sus-derechos"]]},
        "México": {"title": "Multas máximas en México", "big": "320.000 UMA", "text": ["Unos $37,5 millones de pesos mexicanos con la UMA de 2026. Es un tope, no lo que paga una empresa típica.", "Puede aumentar si se trata de datos sensibles."],
                   "links": [["Ley federal, artículo 59", "https://www.diputados.gob.mx/LeyesBiblio/pdf/LFPDPPP.pdf"], ["UMA 2026", "https://www.inegi.org.mx/contenidos/saladeprensa/boletines/2026/uma/uma2026.pdf"]]},
        "Argentina": {"title": "Sanciones en Argentina", "big": "Más que una multa", "text": ["La autoridad puede apercibir, multar, suspender y hasta clausurar o cancelar la base de datos.", "Para muchas empresas, perder el uso de su base de clientes pesa más que la multa."],
                      "links": [["Ley 25.326, artículo 31", "https://www.argentina.gob.ar/normativa/nacional/ley-25326-64790/actualizacion"]]},
        "otro": {"title": "Las multas dependen de su país", "text": ["Pida a su asesor legal el monto máximo y el plazo para avisar de un incidente.", "Cuéntenos su país en la solicitud y lo revisamos con usted."], "links": []},
    },
    "note": "Orientación según sus respuestas: no mide su empresa ni reemplaza a su asesor legal. Sus respuestas no salen de este navegador; solo el país pasa al formulario si solicita una auditoría. Información legal revisada el 26-12-2026.",
}


def render_eval():
    land = '<div class="land" aria-hidden="true">' + "".join(f'<img src="{asset(f"capa-{n}.svg")}" alt="" width="1600" height="1000">' for n in range(1, 7)) + "</div>"
    body = ('<section class="evq" id="evq">' + land + '<div class="wrap"><h1>¿Qué riesgo corre su empresa?</h1><p class="lead">Responda como gerente. No necesita saber de tecnología.</p>'
            '<div class="qcard" id="quiz"><noscript><p>Para responder necesita activar JavaScript. También puede <a href="/solicitar">escribirnos</a>.</p></noscript></div>'
            '<p class="priv">Sus respuestas no salen de este navegador.</p></div></section><section class="res" id="res" hidden><div class="wrap"></div></section>'
            f'<script type="application/json" id="ev">{json.dumps(EVAL, ensure_ascii=False).replace("<", chr(92) + "u003c")}</script><script src="{asset("eval.js")}"></script>')
    return _shell("Autoevaluación: el riesgo de su empresa con la IA y los datos personales", "Nueve preguntas para gerentes: cumplimiento, dinero y confianza de sus clientes.", body, page="ev")


FIELDS = (("nombre", "Nombre", "text", 80, True), ("empresa", "Empresa", "text", 100, True), ("correo", "Correo de trabajo", "email", 120, True), ("telefono", "Teléfono (opcional)", "tel", 40, False))
SIZES = ("", "Hasta 50 personas", "51 a 200", "201 a 1.000", "Más de 1.000")
PLACES = ("", "Chile", "Argentina", "Perú", "México", "Otro país")


def render_request(values=None, error="", sent=False):
    v = values or {}
    if sent:
        inner = '<div class="msg" role="status"><strong>Recibimos su solicitud.</strong> Le responderemos al correo que indicó.</div><p class="sub"><a href="/">Volver al inicio</a></p>'
    else:
        opts = lambda items, cur: "".join(f'<option value="{e(i, quote=True)}"{" selected" if i == cur else ""}>{e(i) or "Seleccione"}</option>' for i in items)
        auto = {"nombre": "name", "empresa": "organization", "correo": "email", "telefono": "tel"}
        inner = ((f'<div class="msg bad" role="alert">{e(error)}</div>' if error else "") + '<form class="form" method="post" action="/solicitar"><div class="fgrid">'
                 + "".join(f'<label>{n}<input type="{t}" name="{k}" maxlength="{m}" autocomplete="{auto[k]}" value="{e(v.get(k, ""), quote=True)}"{" required" if req else ""}></label>'
                           for k, n, t, m, req in FIELDS)
                 + f'<label>Tamaño de la empresa<select name="tamano">{opts(SIZES, v.get("tamano", ""))}</select></label>'
                 f'<label>País<select name="pais">{opts(PLACES, v.get("pais", ""))}</select></label>'
                 f'<label class="full">¿Qué le preocupa? (opcional)<textarea name="mensaje" rows="4" maxlength="1500">{e(v.get("mensaje", ""))}</textarea></label>'
                 '<div class="hp" aria-hidden="true"><label>No complete este campo<input type="text" name="sitio" tabindex="-1" autocomplete="off"></label></div>'
                 '<label class="full ck"><input type="checkbox" name="acepto" value="1" required><span>Acepto que usen estos datos para responder mi solicitud, según la '
                 '<a href="/privacidad">política de privacidad</a>.</span></label>'
                 '<div class="full"><button class="btn p" type="submit">Enviar solicitud</button></div></div></form>'
                 '<p class="meta">No incluya logs, contraseñas ni datos de empleados en este formulario.</p>')
    return _shell("Solicitar una auditoría · Shadow AI Audit", "Solicite una auditoría del uso de IA y los datos personales en su empresa.",
                  f'<section class="sec doc"><div class="wrap"><h1>Solicitar una auditoría</h1><p class="sub">Cuéntenos lo básico. No necesita preparar nada antes.</p>{inner}</div></section>')


def render_privacy(retention=30):
    op = operator()
    who = f'<strong>{e(op["name"])}</strong>{" (" + e(op["info"]) + ")" if op["info"] else ""}' if op["name"] else "el operador de Shadow AI Audit"
    how = f'escriba a <a href="mailto:{e(op["email"], quote=True)}">{e(op["email"])}</a>' if op["email"] else 'use el <a href="/solicitar">formulario de contacto</a>'
    parts = [
        ("Responsable", f"<p>El responsable de los datos de contacto y de las cuentas es {who}. Respecto de los registros de red que envía un cliente, el cliente decide para qué se usan y "
                        "nosotros los tratamos solo para generar su informe.</p>"),
        ("Qué datos tratamos", "<ul><li><strong>Formulario de contacto:</strong> nombre, empresa, correo, teléfono si lo entrega, lo que escriba y la dirección IP de envío.</li>"
                               "<li><strong>Cuentas:</strong> nombre de usuario, organización y una versión cifrada irreversible de la contraseña.</li>"
                               "<li><strong>Auditorías con agente:</strong> registros con códigos en lugar de usuarios, IP y equipos. Son datos seudonimizados: solo el cliente puede relacionarlos con personas.</li>"
                               "<li><strong>Carga directa:</strong> si un cliente elige subir logs originales desde el navegador, estos incluyen nombres e IP.</li>"
                               "<li><strong>Seguridad:</strong> ingresos, descargas y acciones en el portal, con fecha y dirección IP.</li></ul>"
                               "<p>En modo 100% local no recibimos ningún dato de sus logs.</p>"),
        ("Para qué", "<p>Para responder solicitudes, prestar el servicio y proteger el portal. No vendemos datos, no los usamos para publicidad ni para entrenar modelos de IA.</p>"),
        ("Cuánto tiempo", f"<ul><li>Registros enviados: se eliminan al iniciar el análisis.</li><li>Informes: {int(retention)} días, o antes si el cliente los borra.</li>"
                          "<li>Solicitudes de contacto: hasta 12 meses.</li><li>Registro de seguridad: hasta 400 días.</li></ul>"
                          "<p>La eliminación automática se ejecuta con el uso del portal. Las copias técnicas de la base de datos pueden conservar datos borrados por un período breve.</p>"),
        ("Quién más interviene", "<p>El portal se aloja en Vercel y la base de datos en Neon, ambos con servidores en Estados Unidos. Actúan como proveedores de infraestructura.</p>"),
        ("Cookies", "<p>Usamos una sola cookie, necesaria para mantener la sesión de los clientes. No hay cookies de publicidad ni de análisis.</p>"),
        ("Sus derechos", f"<p>Puede pedir acceso, rectificación o eliminación de sus datos: {how}. Si es empleado de una empresa auditada, diríjase primero a su empleador, que es quien puede identificarlo.</p>"),
    ]
    return _shell("Política de privacidad · Shadow AI Audit", "Qué datos trata Shadow AI Audit, para qué y por cuánto tiempo.",
                  '<section class="sec doc"><div class="wrap doc-t"><h1>Política de privacidad</h1><p class="meta">Vigente desde el 25 de diciembre de 2026</p>'
                  + "".join(f"<h2>{h}</h2>{b}" for h, b in parts) + "</div></section>")
