"""Public pages of the web portal, in Spanish: home, audit request form and privacy policy.

Layers and scroll effects use Scroll Craft by Nate Herk (static/scrollcraft.*, MIT, unmodified); the engine reads the data-sc-* attributes.
Without JavaScript the page shows every section, without motion.
"""
from __future__ import annotations

import hashlib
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
PROBLEM = [
    ("Nadie sabe qué herramientas de IA se usan. No figuran en el inventario de software.", "Reconoce 221 servicios de IA en los logs que usted ya tiene."),
    ("Salen datos hacia servicios externos y nadie mide cuántos.", "Mide el volumen enviado a cada servicio y destaca las transferencias grandes."),
    ("Auditar implica entregar a un tercero los logs con nombres e IP.", "Los nombres y las IP se reemplazan por códigos, o el análisis se hace por completo en su equipo."),
    ("La gerencia pide una respuesta y los logs son ilegibles.", "Entrega un informe ejecutivo con hallazgos y acciones recomendadas."),
]
RAW = [("10:42:07", "m.rojas", "10.20.4.118", "chatgpt.com", "48 KB"), ("10:42:09", "c.vega", "10.20.7.31", "claude.ai", "912 KB"),
       ("10:42:15", "p.soto", "10.20.4.92", "gemini.google.com", "31 KB"), ("10:42:21", "a.lagos", "10.20.9.54", "githubcopilot.com", "77 KB"),
       ("10:42:30", "j.mena", "10.20.7.12", "perplexity.ai", "12 KB")]
CODES = [("user-3fa9c1d0", "ip-81be20f4"), ("user-9be2047a", "ip-c05d77e1"), ("user-51d08c3e", "ip-2a94b6f0"), ("user-e7730ab2", "ip-f61c08d9"), ("user-06cf4d91", "ip-7730be15")]
AREAS = [("Finanzas", "ChatGPT"), ("Legal", "Claude"), ("Ventas", "Gemini"), ("TI", "GitHub Copilot"), ("Legal", "Perplexity")]
PAGES = [(1, "Resumen", "Nivel de exposición y cifras clave en la primera página."), (2, "Acciones", "Qué hacer primero y qué servicios se usan más."),
         (3, "Actividad", "Tipo de herramienta y uso día a día."), (5, "Propósito", "Para qué se usa la IA, con el nivel de confianza de cada estimación.")]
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
    "scrollcraft.js": "text/javascript; charset=utf-8", "scrollcraft.css": "text/css; charset=utf-8", "home.js": "text/javascript; charset=utf-8",
    "site.css": "text/css; charset=utf-8", "archivo.woff2": "font/woff2", "icon.svg": "image/svg+xml", "LICENSES.txt": "text/plain; charset=utf-8",
    **{f"informe-{n}.webp": "image/webp" for n in (1, 2, 3, 5)},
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


def _shell(title, desc, body, home=False):
    links = "" if not home else "".join(f'<a class="l" href="#{a}">{n}</a>' for a, n in (
        ("problema", "El problema"), ("como", "Cómo funciona"), ("demo", "Demostración"), ("limites", "Qué detecta")))
    op = operator()
    who = " · ".join(e(x) for x in (op["name"], op["info"]) if x)
    mail = f'<a href="mailto:{e(op["email"], quote=True)}">{e(op["email"])}</a>' if op["email"] else ""
    css = f'<link rel="stylesheet" href="{asset("scrollcraft.css")}">' if home else ""
    noscript = ('<noscript><style>[data-sc-cue],[data-sc-in],[data-sc-stagger]>*{opacity:1!important;transform:none!important}.act .says{height:auto}.act .say{position:static!important;margin:3rem 0}'
                '.rail{overflow-x:auto}.dash{display:none}</style></noscript>') if home else ""
    return (f'<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<link rel="icon" href="{asset("icon.svg")}"><title>{e(title)}</title><meta name="description" content="{e(desc, quote=True)}"><link rel="preload" href="{asset("archivo.woff2")}" as="font" type="font/woff2" crossorigin>'
            f'<style>@font-face{{font-family:Archivo;src:url({asset("archivo.woff2")}) format("woff2");font-weight:100 900;font-display:swap}}</style>'
            f'{css}<link rel="stylesheet" href="{asset("site.css")}">{noscript}</head><body>'
            f'<header class="nav"><div class="wrap"><a class="brand" href="/">Shadow AI Audit</a>{links}<a href="/app?lang=es">Ingresar</a><a class="btn p" href="/solicitar">Solicitar una auditoría</a></div></header>'
            f'<main>{body}</main>'
            f'<footer><div class="wrap"><p>{"<strong>" + who + "</strong><br>" if who else ""}Analizamos metadatos de red. No leemos el contenido de los mensajes.</p>'
            f'<nav><a href="/solicitar">Contacto</a><a href="/privacidad">Política de privacidad</a><a href="/app?lang=es">Clientes</a>{mail}</nav></div></footer></body></html>')


def render(origin="https://su-portal"):
    with open(os.path.join(HERE, "sample", "demo.json"), encoding="utf-8") as fh:
        data = fh.read().replace("<", "\\u003c")
    lst = lambda items: "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>"
    opt = lambda items: "".join(f'<option value="{v}">{n}</option>' for v, n in items)
    cta = '<a class="btn p" href="/solicitar">Solicitar una auditoría</a>'
    page = lambda n, alt="": f'<img src="{asset(f"informe-{n}.webp")}" width="911" height="1288" alt="{e(alt, quote=True)}" loading="{"eager" if n == 1 else "lazy"}">'
    out = []
    # hero: four planes that move at different rates; the copy scrolls normally
    far = "".join(f"<div>{t} src={ip} user={u} dst={d} action=allow</div>" for t, u, ip, d, _ in RAW * 5)
    out.append('<section class="hero" data-sc-act="flow"><div class="far" data-sc-parallax="-2.6" aria-hidden="true">' + far + '</div><div class="wrap"><div class="say1">'
               '<h1>Descubra qué herramientas de IA usa realmente su empresa.</h1>'
               '<p class="lead">Un informe ejecutivo hecho con los logs de su red. Puede procesarse <strong>por completo en su equipo</strong>, sin subir nada.</p>'
               f'<div class="ctas">{cta}<a class="btn g" href="#demo">Ver demostración</a></div>'
               '<a class="dl" href="/ejemplo/resumen-ejecutivo.pdf">Descargar informe de ejemplo (PDF)</a></div>'
               '<div class="scene" role="img" aria-label="Capas: el log original, el mismo log con códigos y la portada de un informe de ejemplo">'
               '<div class="pl a" data-sc-parallax="-1.5"><div class="sheet logs">' + "".join(f"<p>{t} <b>{u}</b> {d}</p>" for t, u, ip, d, _ in RAW) + '</div></div>'
               '<div class="pl b" data-sc-parallax="-.5"><div class="sheet codes">' + "".join(f"<p><b>{c[0]}</b> {r[3]}</p>" for c, r in zip(CODES, RAW)) + '</div></div>'
               f'<div class="pl c" data-sc-parallax=".9"><div class="paper">{page(1)}</div></div>'
               '<div class="pl d" data-sc-parallax="2.2"><div class="chip"><b>c.vega</b> · Legal<span>Claude, 912 KB enviados</span></div></div></div></div></section>')
    out.append('<section class="modes"><div class="wrap"><div><h2>100% local</h2><p>El análisis y el informe se hacen en su equipo. No se sube ningún dato.</p></div>'
               '<div><h2>Con portal</h2><p>Se envían datos de conexión con códigos en lugar de nombres e IP. El informe también queda disponible en línea.</p></div></div>'
               f'<p class="wrap works">Lee logs de {VENDORS}</p></section>')
    out.append('<section class="sec" id="problema"><div class="wrap"><h2 data-sc-in>El problema y cómo se resuelve</h2><div class="ps">'
               + "".join(f'<div class="r" data-sc-in><p>{e(a)}</p><p>{e(b)}</p></div>' for a, b in PROBLEM) + "</div></div></section>")
    # pinned act: a boundary crosses the log and turns names into codes, then the report rises with names restored
    raw = "".join(f"<tr><td>{t}</td><td><b>{u}</b></td><td class=x>{ip}</td><td>{d}</td></tr>" for t, u, ip, d, _ in RAW)
    cod = "".join(f"<tr><td>{r[0]}</td><td><b>{c[0]}</b></td><td class=x>{c[1]}</td><td>{r[3]}</td></tr>" for c, r in zip(CODES, RAW))
    fin = "".join(f"<tr><td><b>{r[1]}</b></td><td>{a}</td><td>{s}</td><td class=x>{r[4]}</td></tr>" for r, (a, s) in zip(RAW, AREAS))
    out.append('<section class="act" id="como" data-sc-act="pin" data-sc-span="3.4"><div data-sc-stage><div class="wrap"><div class="says">'
               '<div class="say" data-sc-cue="0 .3 0 .25"><h2>Sus logs se quedan en su red.</h2><p>TI ejecuta un solo archivo en un equipo que pueda leerlos.</p></div>'
               '<div class="say" data-sc-cue=".27 .68 .25 .2"><h2>Los nombres se vuelven códigos.</h2><p>Usuarios, IP y equipos se reemplazan antes de enviar. El portal recibe el log ya codificado.</p></div>'
               '<div class="say" data-sc-cue=".64 1 .3 0"><h2>Los nombres reales vuelven solo a usted.</h2><p>Su equipo descarga el resultado y arma el informe final.</p></div></div>'
               f'<div class="bench" aria-hidden="true"><div class="tab raw"><h3>Log original</h3><table>{raw}</table></div><div class="tab cod"><h3>Lo que recibe el portal</h3><table>{cod}</table></div>'
               f'<div class="edge"></div><div class="tab fin"><h3>Informe en su equipo</h3><table>{fin}</table></div></div></div></div></section>')
    out.append('<section class="sec tint" id="demo"><div class="wrap"><h2 data-sc-in>Explore un resultado de ejemplo</h2>'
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
    out.append('<section class="pages" id="informe" data-sc-act="pan" data-sc-span="3.4"><div data-sc-stage><div class="rail" data-sc-pan=".03">'
               '<div class="item t"><h2>El informe que recibe la gerencia</h2><p>Páginas reales del ejemplo, con datos ficticios.</p>'
               '<a class="btn p" href="/ejemplo/resumen-ejecutivo.pdf">Descargar resumen (PDF)</a></div>'
               + "".join(f'<figure class="item">{page(n, "Página del informe de ejemplo: " + h)}<figcaption><b>{h}</b> {e(c)}</figcaption></figure>' for n, h, c in PAGES)
               + '<div class="item t"><h3>¿Quiere verlo completo?</h3><p><a href="/ejemplo/informe-completo.pdf">Informe completo (PDF)</a></p><p><a href="/ejemplo/datos.xlsx">Datos de respaldo (Excel)</a></p></div></div></div></section>')
    out.append('<section class="sec" id="limites" data-sc-act="flow"><div class="wrap"><h2>Qué puede detectar y qué no</h2>'
               '<p class="sub">Los logs muestran conexiones, no contenido. El informe señala dónde investigar; no demuestra que se haya compartido información confidencial.</p>'
               f'<div class="two"><div class="yes"><h3>Sí detecta</h3>{lst(DETECTS)}</div><div class="no" data-sc-reveal="left" data-sc-reveal-at=".18 .42"><h3>No puede establecer</h3>{lst(CANNOT)}</div></div></div></section>')
    out.append('<section class="sec tint" id="privacidad"><div class="wrap"><h2 data-sc-in>Qué sale de su red</h2><p class="sub">En modo local, nada. Con el portal, solo códigos y datos de conexión:</p>'
               f'<div class="out" data-sc-in><div><h3>Se envía</h3>{lst(SENT)}</div><div><h3>Se queda con usted</h3>{lst(KEPT)}</div></div>'
               '<p class="meta">Excepción: si un servicio de IA usa una dirección con el nombre de su empresa, como empresa.ejemplo-ia.com, esa dirección se envía tal cual.</p>'
               '<div class="cmd"><b>Comando 100% local</b><code>python3 shadowai-agent.pyz --local /ruta/a/los/logs --lang es</code>'
               f'<b>Comando con portal</b><code>python3 shadowai-agent.pyz {e(origin)} /ruta/a/los/logs --user su-usuario --lang es</code></div></div></section>')
    out.append('<section class="sec" id="preguntas"><div class="wrap faq"><h2>Preguntas</h2><div>'
               + "".join(f"<details><summary>{e(q)}</summary><p>{e(a)}</p></details>" for q, a in FAQ) + "</div></div></section>")
    out.append(f'<section class="end"><div class="wrap"><h2 data-sc-in>Vea lo que sus logs ya saben</h2><p>Cuéntenos qué firewall o proxy usa y le diremos cómo empezar.</p>{cta.replace("btn p", "btn w")}</div></section>'
               f'<script type="application/json" id="dd">{data}</script><script src="{asset("scrollcraft.js")}"></script><script src="{asset("home.js")}"></script>')
    return _shell("Auditoría de Shadow AI: qué herramientas de IA usa su empresa",
                  "Informe ejecutivo del uso de IA a partir de sus logs de red. Con análisis 100% local o con identidades reemplazadas por códigos.", "".join(out), home=True)


FIELDS = (("nombre", "Nombre", "text", 80, True), ("empresa", "Empresa", "text", 100, True), ("correo", "Correo de trabajo", "email", 120, True), ("telefono", "Teléfono (opcional)", "tel", 40, False))
SIZES = ("", "Hasta 50 personas", "51 a 200", "201 a 1.000", "Más de 1.000")
MODES = ("No estoy seguro", "100% local", "Con portal")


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
                 f'<label>Modalidad<select name="modalidad">{opts(MODES, v.get("modalidad", MODES[0]))}</select></label>'
                 f'<label class="full">¿Qué firewall, proxy o DNS usa? (opcional)<textarea name="mensaje" rows="4" maxlength="1500">{e(v.get("mensaje", ""))}</textarea></label>'
                 '<div class="hp" aria-hidden="true"><label>No complete este campo<input type="text" name="sitio" tabindex="-1" autocomplete="off"></label></div>'
                 '<label class="full ck"><input type="checkbox" name="acepto" value="1" required><span>Acepto que usen estos datos para responder mi solicitud, según la '
                 '<a href="/privacidad">política de privacidad</a>.</span></label>'
                 '<div class="full"><button class="btn p" type="submit">Enviar solicitud</button></div></div></form>'
                 '<p class="meta">No incluya logs, contraseñas ni datos de empleados en este formulario.</p>')
    return _shell("Solicitar una auditoría · Shadow AI Audit", "Solicite una auditoría del uso de IA en su empresa.",
                  f'<section class="sec doc"><div class="wrap"><h1>Solicitar una auditoría</h1><p class="sub">Cuéntenos lo básico. No necesita tener los logs listos.</p>{inner}</div></section>')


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
