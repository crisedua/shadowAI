"""Public home page of the web portal: what the service is, how the process works, what leaves the client's network.

Plain HTML and CSS, no scripts and no external files. English and Spanish.
"""
from __future__ import annotations

from html import escape

T = {
    "en": {
        "title": "Shadow AI Audit: find the AI tools your company really uses",
        "desc": "An audit of AI tool usage from your firewall, proxy and DNS logs. Names and IP addresses never leave your network.",
        "nav": ["How it works", "The report", "Privacy", "Questions"], "signin": "Sign in", "other": "Español",
        "eyebrow": "Shadow AI audit",
        "h1": "Find out which AI tools your company really uses.",
        "h1b": "Without handing over who uses them.",
        "lead": "Your firewall, proxy and DNS logs already record every visit to ChatGPT, Claude, Gemini, Copilot, Grok and hundreds of "
                "other AI services. Shadow AI Audit turns those logs into a management report. Employee names and IP addresses are "
                "replaced with tokens before anything leaves your network.",
        "cta1": "See how it works", "cta2": "Sign in to the portal", "cta3": "Request access",
        "l1": "Your logs", "l1s": "stay in your network", "l2": "What we receive", "l2s": "tokens only",
        "l3": "Your report", "l3s": "real names, on your computer", "ex": "Illustration with invented data",
        "facts": [("221", "AI services recognised"), ("Any vendor", "firewall, proxy and DNS logs, mixed formats"),
                  ("0", "names or IP addresses sent to the portal"), ("EN / ES", "report in English or Spanish")],
        "why_h": "People adopt AI tools faster than any policy can follow",
        "why_p": "Someone pastes a contract into a chatbot. A team connects a no-code AI builder to company data. A developer uses a "
                 "coding assistant nobody approved. None of it appears in a software inventory, but all of it appears in your network logs.",
        "why": [("Which tools", "Every AI service in use, grouped by type: chat assistants, coding tools, image and video, no-code builders, APIs."),
                ("Who and where", "Users, devices and departments behind each service, and how use changes by day and hour."),
                ("How much data", "The volume uploaded to each service, and the transfers large enough to deserve a conversation.")],
        "how_h": "How it works", "how_p": "Five steps. Your IT team runs one command; everything else is automatic.",
        "in": "Inside your network", "out": "On the portal",
        "steps": [
            ("in", "Download the local agent", "Sign in to the portal and download the agent: one small file that runs on a computer that can read your logs."),
            ("in", "IT runs it on the logs", "The agent reads the log files where they are. It replaces every user, IP address and device with a token, and "
                                             "drops everything that is not related to AI."),
            ("out", "Only tokens are uploaded", "The agent sends the tokenised records to the portal over an encrypted connection. You can preview the exact file first."),
            ("out", "The portal builds the report", "It identifies the AI services, estimates what they are used for, measures data volume and scores the exposure. "
                                                    "The result appears on screen, still with tokens."),
            ("in", "Names come back, only for you", "The agent downloads the result and puts the real users and IP addresses back, on your computer. "
                                                    "You get the full report: who uses what."),
        ],
        "cmd": "The one command IT runs", "cmd_n": "Add --dry-run to see exactly what would be sent, without sending it.",
        "priv_h": "What leaves your network, and what never does",
        "priv_p": "The tokens are made with a secret key that is created on your computer and stays there. Without it, nobody can turn a token back into a person, including us.",
        "leaves_h": "Sent to the portal", "stays_h": "Stays with you",
        "leaves": ["Time of each connection", "A token in place of each user, IP address and device", "Bytes sent and received, allowed or blocked",
                   "For AI services only: the site name, the URL path without its parameters, and the client software",
                   "Department names, if you provide a directory"],
        "stays": ["The original log files", "User names, IP addresses and device names", "The key that produces the tokens",
                  "The table that links each token to a person", "Every site that is not an AI service"],
        "priv_n": "One thing to know: if an AI service uses an address that contains your company name, such as company.example-ai.com, that address is sent as it is.",
        "rep_h": "What the report tells you",
        "rep_p": "Written for management, with the detail your security team needs behind it.",
        "rep": [("Services in use", "Each AI service found, its category and risk level, and how many people use it."),
                ("Likely purpose", "What each tool is probably being used for: writing, coding, images, data analysis, automation."),
                ("Who uses what", "Per user, device and department. Shown with real names only on your side."),
                ("Data leaving", "Upload volume per service and the largest transfers."),
                ("Approved or not", "Tell it which tools you have approved; everything else is flagged as shadow AI."),
                ("Findings and actions", "An exposure score, the findings behind it, and recommended next steps.")],
        "fmt": "You receive it as a web report, an Excel workbook, a summary document and a data file.",
        "adv_h": "Why do it this way",
        "adv": [("Nothing to install on the network", "No sensors, no browser extensions, no agents on employee computers. It works from logs you already have."),
                ("Works with what you have", "FortiGate, Palo Alto, Cisco ASA, pfSense, Squid, Blue Coat, Zscaler-style exports, Suricata, Zeek, Windows DNS, "
                                             "BIND, Pi-hole, CEF, LEEF, JSON or CSV. Mixed files are fine."),
                ("Private by design", "The people in your logs stay anonymous to the portal. Only you can see who is behind each token."),
                ("Fast", "A typical run takes minutes, not a consulting project of weeks."),
                ("A report people read", "An overview for management first, then the evidence. In English or Spanish."),
                ("Your data does not linger", "Uploaded records are deleted when the analysis starts. Reports are deleted from the portal after 30 days.")],
        "need_h": "What you need",
        "need": ["Firewall, proxy or DNS logs covering the period you want to audit (two to four weeks works well)",
                 "A computer with Python 3.10 or newer that can read those logs", "An account on the portal"],
        "faq_h": "Questions",
        "faq": [("Can you see what people typed into the AI tools?",
                 "No. Network logs record which service was contacted, when, and how much data moved. They do not contain the conversations. "
                 "The purpose shown in the report is an estimate based on the service and the addresses used."),
                ("Can the portal find out who a token belongs to?",
                 "No. Tokens are produced with a key that is generated on your computer and never uploaded. The table linking tokens to people is written only on your side."),
                ("Which log formats are supported?",
                 "Common firewall, proxy and DNS formats are recognised line by line, so mixed and compressed files work. Unknown formats fall back to a general reader "
                 "that looks for addresses and site names."),
                ("How much can I send?", "Up to 100 MB of tokenised data per audit, which is far more log volume than that, because everything unrelated to AI is reduced "
                                         "to a few numbers. Very large sets may need to be split by date."),
                ("Do I need to install anything?", "Only Python on the computer that runs the agent. The agent itself is a single file and needs no installation."),
                ("Can I run it without the portal?", "Yes. The same analysis can run entirely on your own computer if you prefer that nothing is uploaded at all.")],
        "end_h": "See what your logs already know", "end_p": "Sign in, download the agent, and have a first report today.",
        "foot": "Shadow AI Audit analyses network metadata. It does not read message content and it is not a substitute for a security policy.",
    },
    "es": {
        "title": "Auditoría de Shadow AI: descubra qué herramientas de IA usa realmente su empresa",
        "desc": "Auditoría del uso de herramientas de IA a partir de sus logs de firewall, proxy y DNS. Los nombres y las direcciones IP nunca salen de su red.",
        "nav": ["Cómo funciona", "El informe", "Privacidad", "Preguntas"], "signin": "Ingresar", "other": "English",
        "eyebrow": "Auditoría de Shadow AI",
        "h1": "Descubra qué herramientas de IA usa realmente su empresa.",
        "h1b": "Sin entregar quién las usa.",
        "lead": "Sus logs de firewall, proxy y DNS ya registran cada visita a ChatGPT, Claude, Gemini, Copilot, Grok y cientos de otros "
                "servicios de IA. Shadow AI Audit convierte esos logs en un informe para la gerencia. Los nombres de los empleados y las "
                "direcciones IP se reemplazan por tokens antes de que algo salga de su red.",
        "cta1": "Ver cómo funciona", "cta2": "Ingresar al portal", "cta3": "Solicitar acceso",
        "l1": "Sus logs", "l1s": "se quedan en su red", "l2": "Lo que recibimos", "l2s": "solo tokens",
        "l3": "Su informe", "l3s": "nombres reales, en su computador", "ex": "Ilustración con datos inventados",
        "facts": [("221", "servicios de IA reconocidos"), ("Cualquier marca", "logs de firewall, proxy y DNS, formatos mezclados"),
                  ("0", "nombres o direcciones IP enviados al portal"), ("ES / EN", "informe en español o inglés")],
        "why_h": "La gente adopta herramientas de IA más rápido que cualquier política",
        "why_p": "Alguien pega un contrato en un chatbot. Un equipo conecta un constructor de IA sin código a datos de la empresa. Un desarrollador usa "
                 "un asistente de código que nadie aprobó. Nada de eso aparece en el inventario de software, pero todo aparece en los logs de su red.",
        "why": [("Qué herramientas", "Cada servicio de IA en uso, agrupado por tipo: asistentes de chat, código, imagen y video, constructores sin código, APIs."),
                ("Quién y dónde", "Usuarios, equipos y departamentos detrás de cada servicio, y cómo cambia el uso por día y hora."),
                ("Cuántos datos", "El volumen subido a cada servicio y las transferencias que ameritan una conversación.")],
        "how_h": "Cómo funciona", "how_p": "Cinco pasos. Su equipo de TI ejecuta un comando; el resto es automático.",
        "in": "Dentro de su red", "out": "En el portal",
        "steps": [
            ("in", "Descargue el agente local", "Ingrese al portal y descargue el agente: un archivo pequeño que se ejecuta en un computador con acceso a sus logs."),
            ("in", "TI lo ejecuta sobre los logs", "El agente lee los archivos donde están. Reemplaza cada usuario, dirección IP y equipo por un token, y "
                                                   "descarta todo lo que no tiene relación con IA."),
            ("out", "Solo se suben tokens", "El agente envía los registros con tokens al portal por una conexión cifrada. Antes puede revisar el archivo exacto."),
            ("out", "El portal genera el informe", "Identifica los servicios de IA, estima para qué se usan, mide el volumen de datos y califica la exposición. "
                                                   "El resultado aparece en pantalla, todavía con tokens."),
            ("in", "Los nombres vuelven, solo para usted", "El agente descarga el resultado y repone los usuarios y direcciones IP reales, en su computador. "
                                                           "Usted obtiene el informe completo: quién usa qué."),
        ],
        "cmd": "El único comando que ejecuta TI", "cmd_n": "Agregue --dry-run para ver exactamente qué se enviaría, sin enviarlo.",
        "priv_h": "Qué sale de su red y qué no sale nunca",
        "priv_p": "Los tokens se generan con una clave secreta que se crea en su computador y se queda ahí. Sin ella, nadie puede convertir un token en una persona, tampoco nosotros.",
        "leaves_h": "Se envía al portal", "stays_h": "Se queda con usted",
        "leaves": ["La hora de cada conexión", "Un token en lugar de cada usuario, dirección IP y equipo", "Bytes enviados y recibidos, permitido o bloqueado",
                   "Solo para servicios de IA: el nombre del sitio, la ruta de la URL sin parámetros y el software cliente",
                   "Nombres de departamentos, si usted entrega un directorio"],
        "stays": ["Los archivos de log originales", "Nombres de usuario, direcciones IP y nombres de equipos", "La clave que produce los tokens",
                  "La tabla que relaciona cada token con una persona", "Todo sitio que no sea un servicio de IA"],
        "priv_n": "Un punto a considerar: si un servicio de IA usa una dirección que contiene el nombre de su empresa, como empresa.ejemplo-ia.com, esa dirección se envía tal cual.",
        "rep_h": "Qué le dice el informe",
        "rep_p": "Escrito para la gerencia, con el detalle que su equipo de seguridad necesita como respaldo.",
        "rep": [("Servicios en uso", "Cada servicio de IA encontrado, su categoría y nivel de riesgo, y cuántas personas lo usan."),
                ("Uso probable", "Para qué se está usando probablemente cada herramienta: redacción, código, imágenes, análisis de datos, automatización."),
                ("Quién usa qué", "Por usuario, equipo y departamento. Con nombres reales solo de su lado."),
                ("Datos que salen", "Volumen subido por servicio y las transferencias más grandes."),
                ("Aprobado o no", "Indique qué herramientas aprobó; todo lo demás se marca como Shadow AI."),
                ("Hallazgos y acciones", "Una calificación de exposición, los hallazgos que la explican y los pasos recomendados.")],
        "fmt": "Lo recibe como informe web, libro de Excel, documento resumen y archivo de datos.",
        "adv_h": "Por qué hacerlo así",
        "adv": [("Nada que instalar en la red", "Sin sensores, sin extensiones de navegador, sin agentes en los computadores de los empleados. Funciona con los logs que ya tiene."),
                ("Funciona con lo que tiene", "FortiGate, Palo Alto, Cisco ASA, pfSense, Squid, Blue Coat, exportaciones tipo Zscaler, Suricata, Zeek, DNS de Windows, "
                                              "BIND, Pi-hole, CEF, LEEF, JSON o CSV. Se pueden mezclar archivos."),
                ("Privado por diseño", "Las personas de sus logs son anónimas para el portal. Solo usted puede ver quién está detrás de cada token."),
                ("Rápido", "Una ejecución típica toma minutos, no un proyecto de consultoría de semanas."),
                ("Un informe que se lee", "Primero un resumen para la gerencia, después la evidencia. En español o inglés."),
                ("Sus datos no se acumulan", "Los registros subidos se eliminan al iniciar el análisis. Los informes se eliminan del portal a los 30 días.")],
        "need_h": "Qué necesita",
        "need": ["Logs de firewall, proxy o DNS del período que quiere auditar (dos a cuatro semanas funciona bien)",
                 "Un computador con Python 3.10 o superior que pueda leer esos logs", "Una cuenta en el portal"],
        "faq_h": "Preguntas",
        "faq": [("¿Pueden ver lo que la gente escribió en las herramientas de IA?",
                 "No. Los logs de red registran qué servicio se contactó, cuándo y cuántos datos se movieron. No contienen las conversaciones. "
                 "El uso que muestra el informe es una estimación basada en el servicio y las direcciones utilizadas."),
                ("¿Puede el portal saber a quién corresponde un token?",
                 "No. Los tokens se producen con una clave que se genera en su computador y nunca se sube. La tabla que relaciona tokens con personas se escribe solo de su lado."),
                ("¿Qué formatos de log se aceptan?",
                 "Los formatos comunes de firewall, proxy y DNS se reconocen línea por línea, así que funcionan archivos mezclados y comprimidos. Los formatos desconocidos "
                 "pasan por un lector general que busca direcciones y nombres de sitios."),
                ("¿Cuánto puedo enviar?", "Hasta 100 MB de datos con tokens por auditoría, lo que equivale a mucho más volumen de logs, porque todo lo ajeno a IA se reduce "
                                          "a unos pocos números. Los conjuntos muy grandes pueden requerir dividirse por fecha."),
                ("¿Tengo que instalar algo?", "Solo Python en el computador que ejecuta el agente. El agente es un único archivo y no requiere instalación."),
                ("¿Puedo usarlo sin el portal?", "Sí. El mismo análisis puede ejecutarse completo en su propio computador si prefiere que no se suba nada.")],
        "end_h": "Vea lo que sus logs ya saben", "end_p": "Ingrese, descargue el agente y tenga un primer informe hoy.",
        "foot": "Shadow AI Audit analiza metadatos de red. No lee el contenido de los mensajes y no reemplaza una política de seguridad.",
    },
}

CSS = """
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;font:17px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1b2333;background:#fff}
a{color:inherit}.wrap{max-width:1120px;margin:0 auto;padding:0 24px}
h1,h2,h3{line-height:1.15;margin:0;letter-spacing:-.02em}h2{font-size:clamp(28px,4vw,40px)}h3{font-size:19px}
.sub{color:#5a6478;max-width:680px;margin:14px 0 0}
.dark{background:#0a0f1f;color:#e8ecf6;position:relative;overflow:hidden}
.dark:before{content:"";position:absolute;inset:-20% -10% auto auto;width:760px;height:760px;border-radius:50%;
 background:radial-gradient(closest-side,rgba(64,196,190,.30),rgba(64,196,190,0));pointer-events:none}
.dark:after{content:"";position:absolute;inset:auto auto -45% -15%;width:820px;height:820px;border-radius:50%;
 background:radial-gradient(closest-side,rgba(99,102,241,.32),rgba(99,102,241,0));pointer-events:none}
.dark>*{position:relative;z-index:1}
nav{display:flex;align-items:center;gap:26px;padding:20px 0;font-size:15px;white-space:nowrap}
nav .brand{font-weight:700;font-size:18px;margin-right:auto;text-decoration:none;display:flex;align-items:center;gap:10px}
.logo{width:26px;height:26px;border-radius:8px;background:linear-gradient(135deg,#40c4be,#6366f1);box-shadow:0 6px 18px rgba(64,196,190,.45)}
nav a{text-decoration:none;color:#b9c2d8}nav a:hover{color:#fff}
.btn{display:inline-block;padding:13px 22px;border-radius:10px;font-weight:600;text-decoration:none;font-size:16px;border:1px solid transparent}
.btn.p{background:#40c4be;color:#06222a;box-shadow:0 10px 30px rgba(64,196,190,.35)}.btn.p:hover{background:#5fd6d0}
.btn.g{border-color:rgba(255,255,255,.28);color:#fff}.btn.g:hover{background:rgba(255,255,255,.08)}
nav .btn{padding:9px 16px;font-size:15px;color:#fff}
.hero{display:grid;grid-template-columns:1.1fr .9fr;gap:48px;align-items:center;padding:40px 0 96px}
.eyebrow{font-size:13px;letter-spacing:.14em;text-transform:uppercase;color:#40c4be;font-weight:700}
h1{font-size:clamp(34px,4.4vw,50px);margin-top:16px}h1 span{display:block;color:#8fe3de}
.lead{font-size:19px;color:#c3cbe0;margin:22px 0 30px;max-width:560px}.ctas{display:flex;gap:14px;flex-wrap:wrap}
.stack{position:relative;height:440px;perspective:1400px}
.layer{position:absolute;width:78%;border-radius:16px;padding:18px 20px;font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
 border:1px solid rgba(255,255,255,.14);backdrop-filter:blur(6px)}
.layer b{display:block;font:700 13px system-ui,sans-serif;letter-spacing:.04em;margin-bottom:2px}
.layer i{display:block;font:12px system-ui,sans-serif;font-style:normal;opacity:.72;margin-bottom:10px}
.la{top:0;left:0;background:rgba(30,38,66,.78);color:#8c97b5;transform:rotateY(14deg) rotateX(6deg) translateZ(-80px);box-shadow:0 30px 60px rgba(0,0,0,.45)}
.lb{top:118px;left:11%;background:rgba(36,52,92,.9);color:#b8c6ee;transform:rotateY(9deg) rotateX(4deg);box-shadow:0 34px 70px rgba(0,0,0,.5)}
.lc{top:236px;left:22%;background:#fff;color:#1b2333;border-color:#fff;transform:rotateY(4deg) rotateX(2deg) translateZ(60px);box-shadow:0 40px 90px rgba(0,0,0,.55)}
.lc i{color:#5a6478;opacity:1}.tok{color:#40c4be}.nm{color:#4f46e5;font-weight:700}
.row{display:flex;justify-content:space-between;gap:10px;padding:5px 0;border-top:1px solid #e9edf5;font-family:system-ui,sans-serif;font-size:13.5px}
.cap{position:absolute;right:0;bottom:-28px;font-size:12px;color:#8c97b5}
.facts{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:rgba(255,255,255,.12);border-top:1px solid rgba(255,255,255,.12)}
.facts div{background:#0a0f1f;padding:26px 24px}.facts strong{display:block;font-size:26px;color:#fff;letter-spacing:-.02em}.facts span{color:#9aa5c0;font-size:14.5px}
section{padding:92px 0}.alt{background:#f5f7fb}
.g3{display:grid;grid-template-columns:repeat(3,1fr);gap:22px;margin-top:40px}
.card{background:#fff;border:1px solid #e3e8f1;border-radius:16px;padding:26px;box-shadow:0 1px 2px rgba(16,24,40,.04),0 12px 32px -18px rgba(16,24,40,.25)}
.card p{margin:10px 0 0;color:#5a6478;font-size:16px}
.num{display:inline-flex;width:34px;height:34px;border-radius:10px;align-items:center;justify-content:center;font-weight:700;font-size:15px;margin-bottom:14px}
.flow{margin-top:44px;display:grid;gap:18px;position:relative}
.step{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.step .card{position:relative}.step.in .card{grid-column:1;border-left:4px solid #6366f1}.step.out .card{grid-column:2;border-left:4px solid #40c4be}
.step.in .num{background:#eceefe;color:#4338ca}.step.out .num{background:#dcf6f4;color:#0b6f6a}
.where{font-size:12px;letter-spacing:.1em;text-transform:uppercase;font-weight:700;float:right;margin-top:8px}
.step.in .where{color:#4338ca}.step.out .where{color:#0b6f6a}
.lanes{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:40px;font-weight:700;font-size:14px;letter-spacing:.08em;text-transform:uppercase}
.lanes div{padding:12px 18px;border-radius:12px}.lanes .a{background:#eceefe;color:#4338ca}.lanes .b{background:#dcf6f4;color:#0b6f6a}
.cmd{margin-top:34px;background:#0a0f1f;color:#d7def0;border-radius:16px;padding:22px 24px;box-shadow:0 30px 60px -30px rgba(10,15,31,.7)}
.cmd b{display:block;font-size:13px;letter-spacing:.1em;text-transform:uppercase;color:#40c4be;margin-bottom:10px}
.cmd code{display:block;font:14.5px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-x:auto;white-space:pre}
.cmd small{display:block;margin-top:12px;color:#9aa5c0;font-size:14px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:22px;margin-top:40px}
.two ul{list-style:none;margin:16px 0 0;padding:0}.two li{padding:11px 0 11px 30px;border-top:1px solid #e9edf5;position:relative;font-size:16px}
.two li:before{position:absolute;left:0;top:11px;font-weight:700}.sent li:before{content:"\\2192";color:#0b6f6a}.kept li:before{content:"\\2715";color:#4338ca}
.kept{background:#11183a;color:#e8ecf6;border-color:#11183a}.kept li{border-color:rgba(255,255,255,.12)}.kept li:before{color:#a5b4fc}
.note{margin-top:22px;padding:16px 20px;border-radius:12px;background:#fff7e6;border:1px solid #f1d9a3;color:#5c4510;font-size:15.5px}
.need{margin:26px 0 0;padding:0;list-style:none;counter-reset:n}.need li{counter-increment:n;padding:14px 0 14px 46px;position:relative;border-top:1px solid #e3e8f1}
.need li:before{content:counter(n);position:absolute;left:0;top:12px;width:30px;height:30px;border-radius:50%;background:#0a0f1f;color:#fff;font-weight:700;font-size:14px;
 display:flex;align-items:center;justify-content:center}
details{border-top:1px solid #e3e8f1;padding:18px 0}details:last-child{border-bottom:1px solid #e3e8f1}
summary{cursor:pointer;font-weight:600;font-size:18px;list-style:none;display:flex;justify-content:space-between;gap:16px}
summary::-webkit-details-marker{display:none}summary:after{content:"+";color:#6366f1;font-size:22px;line-height:1}details[open] summary:after{content:"\\2212"}
details p{margin:12px 0 0;color:#5a6478;max-width:760px}
.end{text-align:center;padding:96px 0}.end p{color:#c3cbe0;margin:14px auto 28px;max-width:520px}.end .ctas{justify-content:center}
footer{background:#070b17;color:#8c97b5;font-size:14px;padding:26px 0}
@media (max-width:900px){nav a.l{display:none}.hero{grid-template-columns:1fr;padding:32px 0 72px;gap:44px}.stack{height:400px}.layer{width:86%}
 .facts{grid-template-columns:1fr 1fr}.g3,.two{grid-template-columns:1fr}.step{grid-template-columns:1fr}.step.out .card{grid-column:1}.lanes{display:none}section{padding:68px 0}}
@media (max-width:520px){nav{gap:14px}nav .brand{font-size:16px}nav .btn{padding:8px 12px}.layer{font-size:11.5px;padding:14px}.lb{left:7%}.lc{left:14%}.cmd code{font-size:12.5px}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
"""


def render(lang="en", contact="", origin="https://your-portal"):
    """The home page as one HTML string. `contact` is an optional https or mailto link for people without an account."""
    lang = "es" if lang == "es" else "en"
    t, e = T[lang], escape
    other = "en" if lang == "es" else "es"
    ask = f'<a class="btn g" href="{e(contact, quote=True)}" rel="noopener">{t["cta3"]}</a>' if contact else ""
    anchors = ("how", "report", "privacy", "faq")
    out = [f'<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
           f'<title>{e(t["title"])}</title><meta name="description" content="{e(t["desc"], quote=True)}"><style>{CSS}</style></head><body>',
           '<header class="dark"><div class="wrap"><nav><a class="brand" href="/"><span class="logo"></span>Shadow AI Audit</a>']
    out += [f'<a class="l" href="#{a}">{e(n)}</a>' for a, n in zip(anchors, t["nav"])]
    out.append(f'<a href="/?lang={other}">{t["other"]}</a><a class="btn g" href="/app">{t["signin"]}</a></nav>')
    out.append(f'<div class="hero"><div><div class="eyebrow">{t["eyebrow"]}</div><h1>{e(t["h1"])}<span>{e(t["h1b"])}</span></h1>'
               f'<p class="lead">{e(t["lead"])}</p><div class="ctas"><a class="btn p" href="#how">{t["cta1"]}</a>'
               f'<a class="btn g" href="/app">{t["cta2"]}</a>{ask}</div></div>')
    out.append(f'<div class="stack" role="img" aria-label="{e(t["ex"], quote=True)}">'
               f'<div class="layer la"><b>1 · {t["l1"]}</b><i>{t["l1s"]}</i>10:42:07 src=10.20.4.118 user=m.rojas<br>dst=chatgpt.com sent=48210 action=allow<br>'
               '10:42:09 src=10.20.7.31 user=c.vega<br>dst=claude.ai sent=912004 action=allow</div>'
               f'<div class="layer lb"><b>2 · {t["l2"]}</b><i>{t["l2s"]}</i>10:42:07 <span class="tok">user-3fa9c1d07b2e</span><br>chatgpt.com sent=48210 allow<br>'
               '10:42:09 <span class="tok">user-9be2047ac5f1</span><br>claude.ai sent=912004 allow</div>'
               f'<div class="layer lc"><b>3 · {t["l3"]}</b><i>{t["l3s"]}</i>'
               '<div class="row"><span><span class="nm">m.rojas</span> · Finance</span><span>ChatGPT</span></div>'
               '<div class="row"><span><span class="nm">c.vega</span> · Legal</span><span>Claude · 0.9 MB</span></div>'
               '<div class="row"><span><span class="nm">10.20.9.54</span> · IT</span><span>GitHub Copilot</span></div></div>'
               f'<div class="cap">{t["ex"]}</div></div></div></div>')
    out.append('<div class="facts">' + "".join(f"<div><strong>{e(a)}</strong><span>{e(b)}</span></div>" for a, b in t["facts"]) + "</div></header>")

    def cards(items):
        return '<div class="g3">' + "".join(f'<div class="card"><h3>{e(a)}</h3><p>{e(b)}</p></div>' for a, b in items) + "</div>"

    out.append(f'<section><div class="wrap"><h2>{e(t["why_h"])}</h2><p class="sub">{e(t["why_p"])}</p>{cards(t["why"])}</div></section>')
    out.append(f'<section class="alt" id="how"><div class="wrap"><h2>{t["how_h"]}</h2><p class="sub">{e(t["how_p"])}</p>'
               f'<div class="lanes"><div class="a">{t["in"]}</div><div class="b">{t["out"]}</div></div><div class="flow">')
    for n, (side, head, body) in enumerate(t["steps"], 1):
        out.append(f'<div class="step {side}"><div class="card"><span class="where">{t[side]}</span><span class="num">{n}</span>'
                   f'<h3>{e(head)}</h3><p>{e(body)}</p></div></div>')
    out.append(f'</div><div class="cmd"><b>{t["cmd"]}</b><code>python3 shadowai-agent.pyz {e(origin)} /path/to/logs --user your-user</code>'
               f'<small>{e(t["cmd_n"])}</small></div></div></section>')
    lst = lambda items: "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>"
    out.append(f'<section id="privacy"><div class="wrap"><h2>{e(t["priv_h"])}</h2><p class="sub">{e(t["priv_p"])}</p><div class="two">'
               f'<div class="card sent"><h3>{t["leaves_h"]}</h3>{lst(t["leaves"])}</div><div class="card kept"><h3>{t["stays_h"]}</h3>{lst(t["stays"])}</div></div>'
               f'<div class="note">{e(t["priv_n"])}</div></div></section>')
    out.append(f'<section class="alt" id="report"><div class="wrap"><h2>{e(t["rep_h"])}</h2><p class="sub">{e(t["rep_p"])}</p>{cards(t["rep"])}'
               f'<p class="sub" style="margin-top:28px">{e(t["fmt"])}</p></div></section>')
    out.append(f'<section><div class="wrap"><h2>{e(t["adv_h"])}</h2>{cards(t["adv"])}</div></section>')
    out.append(f'<section class="alt"><div class="wrap"><h2>{t["need_h"]}</h2><ol class="need">' + "".join(f"<li>{e(i)}</li>" for i in t["need"]) + "</ol></div></section>")
    out.append(f'<section id="faq"><div class="wrap"><h2>{t["faq_h"]}</h2><div style="margin-top:32px">'
               + "".join(f"<details><summary>{e(q)}</summary><p>{e(a)}</p></details>" for q, a in t["faq"]) + "</div></div></section>")
    out.append(f'<div class="dark"><div class="wrap end"><h2>{e(t["end_h"])}</h2><p>{e(t["end_p"])}</p><div class="ctas">'
               f'<a class="btn p" href="/app">{t["cta2"]}</a>{ask}</div></div></div>'
               f'<footer><div class="wrap">{e(t["foot"])}</div></footer></body></html>')
    return "".join(out)
