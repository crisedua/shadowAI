"""Public home page of the web portal: what the service is, how the process works, what leaves the client's network.

Plain HTML and CSS, no scripts and no external files. Spanish (an English text is kept in T for later use).
The scroll effects use CSS scroll-driven animations; browsers without them show the same page without motion.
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
        "nav": ["El problema", "Cómo funciona", "El informe", "Privacidad", "Preguntas"], "signin": "Ingresar", "other": "English",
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

T["en"].update({
    "works": "Reads logs from", "scroll": "Scroll to follow one log line through the process",
    "docs": ["agent", "logs → tokens", "tokens only", "report · tokens", "report · real names"],
    "tag": ["stays in your network", "sent to the portal", "back on your computer"],
})
T["es"].update({
    "works": "Lee logs de", "scroll": "Baje para seguir una línea de log por todo el proceso",
    "docs": ["agente", "logs → tokens", "solo tokens", "informe · tokens", "informe · nombres reales"],
    "tag": ["se queda en su red", "se envía al portal", "vuelve a su computador"],
})
PROBLEM = {
    "h": "El problema y cómo se resuelve",
    "p": "La IA ya se usa en su empresa, con o sin autorización. La pregunta es si usted puede verlo.",
    "a": "El problema", "b": "Cómo lo resuelve Shadow AI Audit",
    "rows": [
        ("Nadie sabe qué herramientas de IA se usan realmente. No aparecen en el inventario de software.",
         "Lee los logs de red que usted ya tiene y reconoce 221 servicios de IA, incluidos los que nadie aprobó."),
        ("Información de la empresa sale hacia servicios externos sin que nadie lo mida.",
         "Mide cuántos datos se suben a cada servicio y señala las transferencias grandes."),
        ("Para auditar habría que entregar a un tercero los logs, con nombres y direcciones IP de los empleados.",
         "Un agente local reemplaza nombres y direcciones IP por tokens antes de enviar. Solo usted ve quién es quién."),
        ("La gerencia pide una respuesta clara y los logs son millones de líneas ilegibles.",
         "Entrega un informe para la gerencia: servicios, uso probable, nivel de exposición y acciones recomendadas."),
        ("Instalar sensores o agentes en cada computador toma meses y presupuesto.",
         "No se instala nada en la red. TI ejecuta un comando sobre archivos existentes y el resultado está en minutos."),
    ],
}
VENDORS = "FortiGate · Palo Alto · Cisco ASA · pfSense · Squid · Blue Coat · Suricata · Zeek · Windows DNS · BIND · Pi-hole · CEF · LEEF · JSON · CSV"

CSS = """
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;font:17px/1.65 "Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",sans-serif;color:#122042;background:#fff}
a{color:inherit}.wrap{max-width:1140px;margin:0 auto;padding:0 28px}
h1,h2,h3{margin:0;color:#0c1a3a}h1,h2{font-family:Georgia,"Iowan Old Style","Times New Roman",serif;font-weight:400;line-height:1.12;letter-spacing:-.015em}
h2{font-size:clamp(30px,3.6vw,44px);max-width:760px}h3{font-size:18px;line-height:1.3}
.sub{color:#4c5b78;max-width:640px;margin:16px 0 0;font-size:18px}
.top{background:#eef4fd;border-bottom:1px solid #d6e2f5;position:relative;overflow:hidden}
nav{display:flex;align-items:center;gap:28px;padding:22px 0;font-size:15px;white-space:nowrap}
nav .brand{font-weight:700;font-size:17px;margin-right:auto;text-decoration:none;color:#0c1a3a;display:flex;align-items:center;gap:10px}
.mark{width:22px;height:22px;position:relative}.mark:before,.mark:after{content:"";position:absolute;width:15px;height:15px;border-radius:3px}
.mark:before{left:0;top:0;background:#a9c6f7}.mark:after{right:0;bottom:0;background:#1657d9}
nav a{text-decoration:none;color:#3c4c6c}nav a:hover{color:#1657d9}
.btn{display:inline-block;padding:14px 24px;border-radius:6px;font-weight:600;text-decoration:none;font-size:16px;border:1.5px solid #1657d9}
.btn.p{background:#1657d9;color:#fff}.btn.p:hover{background:#0f46b5;border-color:#0f46b5}
.btn.g{color:#1657d9;background:#fff}.btn.g:hover{background:#e3edfd}
nav .btn{padding:9px 18px;font-size:15px;color:#1657d9}
.hero{display:grid;grid-template-columns:1fr 1fr;gap:40px;align-items:center;padding:44px 0 0;min-height:600px}
h1{font-size:clamp(38px,5vw,62px)}h1 em{font-style:italic;color:#1657d9;display:block}
.lead{font-size:19px;color:#3c4c6c;margin:24px 0 32px;max-width:520px}.ctas{display:flex;gap:12px;flex-wrap:wrap}
.hint{margin-top:34px;font-size:14px;color:#5d6d8c;display:flex;align-items:center;gap:10px}
.hint:before{content:"";width:1.5px;height:30px;background:#1657d9}
.stack{position:relative;height:520px;align-self:end}
.sheet{position:absolute;border-radius:8px;padding:18px 20px;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;width:74%}
.sheet b{display:flex;justify-content:space-between;gap:10px;font:600 12.5px "Segoe UI",system-ui,sans-serif;margin-bottom:10px;padding-bottom:9px;border-bottom:1px solid}
.sheet b span{font-weight:400;opacity:.85}
.s1{left:0;top:26px;background:#dbe7fa;color:#56688a;transform:rotate(-3deg);box-shadow:0 2px 0 #c3d4ef}.s1 b{color:#31456c;border-color:#bccfec}
.s2{left:13%;top:150px;background:#1657d9;color:#d5e3ff;transform:rotate(1.5deg);box-shadow:0 18px 40px -14px rgba(13,48,125,.55)}.s2 b{color:#fff;border-color:rgba(255,255,255,.3)}
.s2 u{text-decoration:none;color:#fff;background:rgba(255,255,255,.16);padding:1px 5px;border-radius:3px}
.s3{left:26%;top:290px;background:#fff;color:#122042;transform:rotate(-1deg);box-shadow:0 1px 0 #d6e2f5,0 30px 60px -20px rgba(13,48,125,.4);border:1px solid #d6e2f5}
.s3 b{color:#0c1a3a;border-color:#e3ebf7}
.rw{display:flex;justify-content:space-between;gap:10px;padding:6px 0;border-bottom:1px solid #eef3fa;font:14px "Segoe UI",system-ui,sans-serif}
.rw:last-of-type{border:0}.rw strong{color:#1657d9}
.cap{position:absolute;right:0;top:0;font-size:12px;color:#6c7b98}
.works{padding:20px 0;font-size:14.5px;color:#4c5b78;border-top:1px solid #d6e2f5;margin-top:0;background:#fff}
.works b{color:#0c1a3a;margin-right:12px}
section{padding:104px 0}.tint{background:#f4f8fe}
.ps{margin-top:48px;border-top:2px solid #0c1a3a}
.ps .hd,.ps .r{display:grid;grid-template-columns:1fr 44px 1fr;align-items:center}
.ps .hd{font-size:12.5px;letter-spacing:.09em;text-transform:uppercase;font-weight:700;padding:14px 0;color:#4c5b78}.ps .hd span:last-child{color:#1657d9}
.ps .r{border-top:1px solid #d6e2f5;padding:24px 0}.ps .r>span:first-child{color:#4c5b78;padding-right:20px}
.ps .r>span:last-child{color:#0c1a3a;font-weight:600;background:#eef4fd;border-left:3px solid #1657d9;padding:16px 20px;border-radius:0 6px 6px 0}
.ps .ar{color:#1657d9;font-size:22px;text-align:center}
.cols{display:grid;grid-template-columns:repeat(3,1fr);gap:0;margin-top:48px;border-top:2px solid #0c1a3a}
.cols div{padding:26px 28px 0 0}.cols div+div{padding-left:28px;border-left:1px solid #d6e2f5}.cols p{margin:8px 0 0;color:#4c5b78;font-size:16px}
.story{display:grid;grid-template-columns:1fr 1fr;gap:64px;margin-top:56px;align-items:start}
.stage{position:sticky;top:12vh;height:76vh;max-height:620px;min-height:440px;display:grid;grid-template-rows:1fr 1fr;gap:14px}
.zone{border-radius:10px;padding:16px 18px;position:relative;font-size:12.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.zone.net{background:#f4f8fe;border:1.5px solid #0c1a3a;color:#0c1a3a}.zone.cloud{background:#e3edfd;border:1.5px dashed #1657d9;color:#1657d9}
.doc{position:absolute;left:0;top:0;width:46%;padding:12px 14px;border-radius:6px;font:600 14px "Segoe UI",system-ui,sans-serif;letter-spacing:0;text-transform:none;
 box-shadow:0 14px 30px -14px rgba(13,48,125,.5)}
.doc small{display:block;font:11.5px ui-monospace,Menlo,Consolas,monospace;opacity:.8;margin-top:5px;font-weight:400}
.doc i{font-style:normal;display:inline-flex;width:22px;height:22px;border-radius:50%;align-items:center;justify-content:center;font-size:12px;margin-right:8px}
.d1,.d2,.d5{background:#0c1a3a;color:#fff}.d1 i,.d2 i,.d5 i{background:#fff;color:#0c1a3a}
.d3,.d4{background:#1657d9;color:#fff}.d3 i,.d4 i{background:#fff;color:#1657d9}
.d1{left:6%;top:34%}.d2{left:49%;top:50%}.d3{left:6%;top:30%}.d4{left:49%;top:46%}.d5{left:27%;top:24%;width:52%}
.steps{list-style:none;margin:0;padding:0}.steps li{padding:9vh 0;border-bottom:1px solid #d6e2f5;min-height:44vh}
.steps li:first-child{padding-top:0;min-height:36vh}.steps li:last-child{border:0}
.n{font:400 54px/1 Georgia,serif;color:#1657d9}.steps li.in .n{color:#0c1a3a}
.where{display:inline-block;font-size:12px;letter-spacing:.09em;text-transform:uppercase;font-weight:700;margin:14px 0 8px;padding:3px 9px;border-radius:3px}
.in .where{background:#0c1a3a;color:#fff}.out .where{background:#e3edfd;color:#1657d9}
.steps h3{font-size:24px;font-family:Georgia,serif;font-weight:400}.steps p{color:#4c5b78;margin:10px 0 0;max-width:440px}
.cmd{margin-top:20px;background:#0c1a3a;color:#dfe8fa;border-radius:8px;padding:22px 26px}
.cmd b{display:block;font-size:13px;color:#9dbdf5;margin-bottom:10px;font-weight:600}
.cmd code{display:block;font:14.5px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-x:auto;white-space:pre}
.cmd small{display:block;margin-top:12px;color:#a8b6d3;font-size:14px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:0;margin-top:48px;border:1.5px solid #0c1a3a;border-radius:10px;overflow:hidden}
.two>div{padding:30px 32px}.two ul{list-style:none;margin:16px 0 0;padding:0}.two li{padding:12px 0;border-top:1px solid #d6e2f5;font-size:16px}
.kept{background:#0c1a3a;color:#e6edfb}.kept h3{color:#fff}.kept li{border-color:rgba(255,255,255,.14)}
.sent{background:#e3edfd}.sent li{border-color:#c5d7f5}
.note{margin-top:20px;padding:14px 18px;border-left:3px solid #d99a16;background:#fdf7e8;color:#5a4310;font-size:15.5px}
.rep{display:grid;grid-template-columns:.9fr 1.1fr;gap:64px;margin-top:52px;align-items:start}
.paper{background:#fff;border:1px solid #d6e2f5;border-radius:8px;padding:26px;box-shadow:10px 10px 0 #dbe7fa,20px 20px 0 #eaf1fc;position:sticky;top:14vh}
.paper h4{margin:0 0 4px;font:400 22px Georgia,serif;color:#0c1a3a}.paper .m{font-size:13px;color:#6c7b98;margin-bottom:16px}
.bar{display:grid;grid-template-columns:118px 1fr 34px;gap:10px;align-items:center;font-size:13.5px;padding:5px 0}
.bar span:nth-child(2){height:9px;background:#e3edfd;border-radius:2px;overflow:hidden}.bar span span{display:block;height:100%;background:#1657d9;border-radius:2px}
.bar span:last-child{text-align:right;color:#4c5b78}
.paper .x{margin-top:14px;padding-top:12px;border-top:1px solid #e3ebf7;font-size:12px;color:#6c7b98}
dl{margin:0}dt{font-weight:700;color:#0c1a3a;padding-top:18px;border-top:1px solid #d6e2f5}dt:first-child{border:0;padding-top:0}dd{margin:4px 0 18px;color:#4c5b78}
.adv{display:grid;grid-template-columns:1fr 1fr;gap:0 64px;margin-top:44px}
.adv div{padding:22px 0;border-top:1px solid #d6e2f5}.adv p{margin:6px 0 0;color:#4c5b78;font-size:16px}
.need{margin:30px 0 0;padding:0;list-style:none;counter-reset:n;max-width:760px}.need li{counter-increment:n;padding:16px 0 16px 52px;position:relative;border-top:1px solid #d6e2f5}
.need li:before{content:counter(n);position:absolute;left:0;top:8px;font:400 32px Georgia,serif;color:#1657d9}
details{border-top:1px solid #d6e2f5;padding:20px 0;max-width:820px}details:last-child{border-bottom:1px solid #d6e2f5}
summary{cursor:pointer;font-weight:600;font-size:18px;list-style:none;display:flex;justify-content:space-between;gap:16px;color:#0c1a3a}
summary::-webkit-details-marker{display:none}summary:after{content:"+";color:#1657d9;font-size:22px;line-height:1}details[open] summary:after{content:"\\2212"}
details p{margin:12px 0 0;color:#4c5b78}
.end{background:#1657d9;color:#fff;padding:92px 0}.end h2{color:#fff}.end p{color:#d5e3ff;margin:14px 0 28px;max-width:520px;font-size:18px}
.end .btn.p{background:#fff;color:#1657d9;border-color:#fff}.end .btn.g{background:transparent;color:#fff;border-color:#fff}
footer{background:#0c1a3a;color:#a8b6d3;font-size:14px;padding:26px 0}
@media (max-width:900px){nav a.l{display:none}.ps .hd{display:none}.ps .r{grid-template-columns:1fr;gap:12px}.ps .ar{display:none}.ps .r>span:first-child{padding:0}.hero{grid-template-columns:1fr;gap:28px;padding-top:24px}.stack{height:470px}.sheet{width:84%}.s2{left:8%}.s3{left:14%}
 .cols,.two,.rep,.adv,.story{grid-template-columns:1fr}.cols div+div{border-left:0;padding-left:0;border-top:1px solid #d6e2f5}.cols div{padding:22px 0}
 .stage{display:none}.steps li,.steps li:first-child{min-height:0;padding:34px 0}.paper{position:static;margin-right:20px}.rep{gap:44px}section{padding:72px 0}.hint{display:none}}
@media (max-width:520px){nav{gap:14px}nav .btn{padding:8px 12px}.sheet{font-size:11.5px;padding:14px}.cmd code{font-size:12.5px}.bar{grid-template-columns:96px 1fr 30px}}
@media (prefers-reduced-motion:no-preference){@supports (animation-timeline:view()){
 .s1{animation:up1 linear both;animation-timeline:scroll(root);animation-range:0 620px}
 .s2{animation:up2 linear both;animation-timeline:scroll(root);animation-range:0 620px}
 .s3{animation:up3 linear both;animation-timeline:scroll(root);animation-range:0 620px}
 @keyframes up1{to{transform:translate(-18px,-70px) rotate(-7deg)}}
 @keyframes up2{to{transform:translate(8px,-18px) rotate(3deg)}}
 @keyframes up3{to{transform:translate(26px,44px) rotate(-2deg)}}
 .rise{animation:rise linear both;animation-timeline:view();animation-range:entry 0% entry 38%}
 @keyframes rise{from{opacity:0;transform:translateY(34px)}}
 .story{view-timeline-name:--how;view-timeline-axis:block}
 .doc{animation:linear both;animation-timeline:--how}
 .d1{animation-name:d1;animation-range:contain 0% contain 22%}
 .d2{animation-name:d2;animation-range:contain 16% contain 44%}
 .d3{animation-name:d3;animation-range:contain 38% contain 64%}
 .d4{animation-name:d4;animation-range:contain 58% contain 84%}
 .d5{animation-name:d5;animation-range:contain 78% contain 100%}
 @keyframes d1{0%{opacity:0;transform:translateY(-40px)}45%{opacity:1;transform:none}100%{opacity:.25;transform:none}}
 @keyframes d2{0%{opacity:0;transform:translateX(-70%)}45%{opacity:1;transform:none}100%{opacity:.25;transform:none}}
 @keyframes d3{0%{opacity:0;transform:translateY(-150%)}55%{opacity:1;transform:none}100%{opacity:.25;transform:none}}
 @keyframes d4{0%{opacity:0;transform:translateX(-70%)}45%{opacity:1;transform:none}100%{opacity:.25;transform:none}}
 @keyframes d5{0%{opacity:0;transform:translateY(190%)}70%,100%{opacity:1;transform:none}}
 .bar span span{animation:grow linear both;animation-timeline:view();animation-range:entry 20% cover 45%;transform-origin:left}
 @keyframes grow{from{transform:scaleX(0)}}
}}
"""


def render(lang="es", contact="", origin="https://your-portal"):
    """The home page as one HTML string. `contact` is an optional https or mailto link for people without an account."""
    lang = "es" if lang == "es" else "en"
    t, e = T[lang], escape
    other = "en" if lang == "es" else "es"
    ask = f'<a class="btn g" href="{e(contact, quote=True)}" rel="noopener">{t["cta3"]}</a>' if contact else ""
    anchors = ("problem", "how", "report", "privacy", "faq") if lang == "es" else ("how", "report", "privacy", "faq")
    out = [f'<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
           f'<title>{e(t["title"])}</title><meta name="description" content="{e(t["desc"], quote=True)}"><style>{CSS}</style></head><body>',
           '<header class="top"><div class="wrap"><nav><a class="brand" href="/"><span class="mark"></span>Shadow AI Audit</a>']
    out += [f'<a class="l" href="#{a}">{e(n)}</a>' for a, n in zip(anchors, t["nav"])]
    out.append(f'<a class="btn g" href="/app">{t["signin"]}</a></nav>')
    out.append(f'<div class="hero"><div><h1>{e(t["h1"])}<em>{e(t["h1b"])}</em></h1>'
               f'<p class="lead">{e(t["lead"])}</p><div class="ctas"><a class="btn p" href="/app">{t["cta2"]}</a>'
               f'<a class="btn g" href="#how">{t["cta1"]}</a>{ask}</div><div class="hint">{e(t["scroll"])}</div></div>')
    out.append(f'<div class="stack" role="img" aria-label="{e(t["ex"], quote=True)}"><div class="cap">{t["ex"]}</div>'
               f'<div class="sheet s1"><b>1 · {t["l1"]}<span>{t["tag"][0]}</span></b>10:42:07 src=10.20.4.118 user=m.rojas<br>dst=chatgpt.com sent=48210 action=allow<br>'
               '10:42:09 src=10.20.7.31 user=c.vega<br>dst=claude.ai sent=912004 action=allow</div>'
               f'<div class="sheet s2"><b>2 · {t["l2"]}<span>{t["tag"][1]}</span></b>10:42:07 <u>user-3fa9c1d07b2e</u><br>chatgpt.com sent=48210 allow<br>'
               '10:42:09 <u>user-9be2047ac5f1</u><br>claude.ai sent=912004 allow</div>'
               f'<div class="sheet s3"><b>3 · {t["l3"]}<span>{t["tag"][2]}</span></b>'
               '<div class="rw"><span><strong>m.rojas</strong> · Finanzas</span><span>ChatGPT</span></div>'
               '<div class="rw"><span><strong>c.vega</strong> · Legal</span><span>Claude · 0.9 MB</span></div>'
               '<div class="rw"><span><strong>10.20.9.54</strong> · TI</span><span>GitHub Copilot</span></div></div></div></div></div>'
               f'<div class="works"><div class="wrap"><b>{t["works"]}</b>{VENDORS}</div></div></header>')

    def cols(items):
        return '<div class="cols rise">' + "".join(f"<div><h3>{e(a)}</h3><p>{e(b)}</p></div>" for a, b in items) + "</div>"

    out.append(f'<section><div class="wrap"><h2 class="rise">{e(t["why_h"])}</h2><p class="sub rise">{e(t["why_p"])}</p>{cols(t["why"])}</div></section>')
    if lang == "es":
        q = PROBLEM
        out.append(f'<section class="tint" id="problem"><div class="wrap"><h2 class="rise">{q["h"]}</h2><p class="sub rise">{q["p"]}</p><div class="ps">'
                   f'<div class="hd"><span>{q["a"]}</span><span></span><span>{q["b"]}</span></div>'
                   + "".join(f'<div class="r rise"><span>{e(a)}</span><span class="ar">&rarr;</span><span>{e(b)}</span></div>' for a, b in q["rows"])
                   + "</div></div></section>")
    d = t["docs"]
    out.append(f'<section id="how"><div class="wrap"><h2 class="rise">{t["how_h"]}</h2><p class="sub rise">{e(t["how_p"])}</p><div class="story">'
               f'<div class="stage" aria-hidden="true"><div class="zone net">{t["in"]}'
               f'<div class="doc d1"><i>1</i>{e(d[0])}<small>shadowai-agent.pyz</small></div>'
               f'<div class="doc d2"><i>2</i>{e(d[1])}<small>m.rojas → user-3fa9c1…</small></div>'
               f'<div class="doc d5"><i>5</i>{e(d[4])}<small>m.rojas · Finanzas · ChatGPT</small></div></div>'
               f'<div class="zone cloud">{t["out"]}'
               f'<div class="doc d3"><i>3</i>{e(d[2])}<small>user-3fa9c1… chatgpt.com</small></div>'
               f'<div class="doc d4"><i>4</i>{e(d[3])}<small>user-3fa9c1… · ChatGPT</small></div></div></div><ol class="steps">')
    for n, (side, head, body) in enumerate(t["steps"], 1):
        out.append(f'<li class="{side}"><div class="n">{n}</div><span class="where">{t[side]}</span><h3>{e(head)}</h3><p>{e(body)}</p></li>')
    out.append(f'</ol></div><div class="cmd rise"><b>{t["cmd"]}</b><code>python3 shadowai-agent.pyz {e(origin)} /path/to/logs --user your-user</code>'
               f'<small>{e(t["cmd_n"])}</small></div></div></section>')
    lst = lambda items: "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>"
    out.append(f'<section class="tint" id="privacy"><div class="wrap"><h2 class="rise">{e(t["priv_h"])}</h2><p class="sub rise">{e(t["priv_p"])}</p><div class="two rise">'
               f'<div class="sent"><h3>{t["leaves_h"]}</h3>{lst(t["leaves"])}</div><div class="kept"><h3>{t["stays_h"]}</h3>{lst(t["stays"])}</div></div>'
               f'<div class="note">{e(t["priv_n"])}</div></div></section>')
    bars = "".join(f'<div class="bar"><span>{n}</span><span><span style="width:{w}%"></span></span><span>{v}</span></div>'
                   for n, w, v in (("ChatGPT", 100, 41), ("Microsoft Copilot", 68, 28), ("Claude", 46, 19), ("Gemini", 34, 14), ("GitHub Copilot", 22, 9)))
    out.append(f'<section id="report"><div class="wrap"><h2 class="rise">{e(t["rep_h"])}</h2><p class="sub rise">{e(t["rep_p"])}</p><div class="rep">'
               f'<div class="paper"><h4>{e(t["rep"][0][0])}</h4><div class="m">{e(t["rep"][2][0])}</div>{bars}<div class="x">{t["ex"]}</div></div><dl>'
               + "".join(f"<dt>{e(a)}</dt><dd>{e(b)}</dd>" for a, b in t["rep"]) + f'<dt>{e(t["fmt"])}</dt></dl></div></div></section>')
    out.append(f'<section class="tint"><div class="wrap"><h2 class="rise">{e(t["adv_h"])}</h2><div class="adv">'
               + "".join(f"<div><h3>{e(a)}</h3><p>{e(b)}</p></div>" for a, b in t["adv"]) + "</div></div></section>")
    out.append(f'<section><div class="wrap"><h2 class="rise">{t["need_h"]}</h2><ol class="need">' + "".join(f"<li>{e(i)}</li>" for i in t["need"]) + "</ol></div></section>")
    out.append(f'<section class="tint" id="faq"><div class="wrap"><h2 class="rise">{t["faq_h"]}</h2><div style="margin-top:36px">'
               + "".join(f"<details><summary>{e(q)}</summary><p>{e(a)}</p></details>" for q, a in t["faq"]) + "</div></div></section>")
    out.append(f'<div class="end"><div class="wrap"><h2>{e(t["end_h"])}</h2><p>{e(t["end_p"])}</p><div class="ctas">'
               f'<a class="btn p" href="/app">{t["cta2"]}</a>{ask}</div></div></div>'
               f'<footer><div class="wrap">{e(t["foot"])}</div></footer></body></html>')
    return "".join(out)
