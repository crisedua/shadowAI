"""Risk findings, executive key points and recommended actions (EN / ES)."""
from __future__ import annotations

from .i18n import T

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_WEIGHT = {"critical": 30, "high": 16, "medium": 7, "low": 2, "info": 0}


def _names(rows, n=6, key="name"):
    names = [r[key] for r in rows[:n]]
    return ", ".join(names) + (f" (+{len(rows) - n})" if len(rows) > n else "")


def build_findings(res: dict, lang: str = "en"):
    t = T(lang)
    es = t.lang == "es"
    L = lambda en, sp: sp if es else en
    k, svcs, ids, pairs = res["kpis"], res["services"], res["identities"], res["pairs"]
    out = []

    def add(fid, sev, title, detail, evidence, action):
        out.append({"id": fid, "severity": sev, "title": title, "detail": detail,
                    "evidence": [e for e in evidence if e], "action": action})

    if not svcs:
        return out
    by_cat = lambda c: [s for s in svcs if s["category"] == c]
    live = lambda rows: [s for s in rows if s["allowed"] > 0]

    # 1 -- high-risk jurisdiction ----------------------------------------------------------
    prc = live([s for s in svcs if s["reason"] == "prc"])
    if prc:
        users = len({p["identity"] for p in pairs if p["service"] in {s["name"] for s in prc} and p["allowed"]})
        sent = sum(s["bytes_out"] for s in prc)
        sev = "critical" if (users >= 10 or sent >= 50e6) else "high"
        add("jurisdiction", sev,
            L("AI services under PRC jurisdiction are in use", "Se usan servicios de IA bajo jurisdicción de la R.P. China"),
            L(f"{len(prc)} service(s) ({_names(prc)}) were reached by {users} people/devices. Prompts and files sent to these services are processed and stored outside the reach of your contractual and regulatory safeguards.",
              f"{len(prc)} servicio(s) ({_names(prc)}) fueron utilizados por {users} personas/equipos. Los prompts y archivos enviados a estos servicios se procesan y almacenan fuera del alcance de sus resguardos contractuales y regulatorios."),
            [L(f"{t.bytes(sent)} sent", f"{t.bytes(sent)} enviados") if sent else "",
             L(f"{sum(s['events'] for s in prc):,} records", f"{sum(s['events'] for s in prc):,} registros")],
            L("Block these services at the firewall unless a documented business case exists, and offer an approved alternative to the people using them.",
              "Bloquee estos servicios en el firewall salvo que exista un caso de negocio documentado, y ofrezca una alternativa aprobada a quienes los usan."))

    # 2 -- bulk uploads --------------------------------------------------------------------
    big = [p for p in pairs if p["max_day_bytes_out"] >= 10e6 and p["top_activity"] != "model_download"]
    if big:
        big.sort(key=lambda p: -p["max_day_bytes_out"])
        top = big[0]
        sev = "critical" if top["max_day_bytes_out"] >= 250e6 else ("high" if top["max_day_bytes_out"] >= 50e6 or len(big) >= 5 else "medium")
        add("bulk_upload", sev,
            L("Large volumes of data were uploaded to AI services", "Se cargaron grandes volúmenes de datos a servicios de IA"),
            L(f"{len(big)} person/service combinations sent more than 10 MB to an AI service in a single day. Volumes of this size indicate documents, datasets, recordings or source code rather than typed prompts.",
              f"{len(big)} combinaciones persona/servicio enviaron más de 10 MB a un servicio de IA en un solo día. Volúmenes de este tamaño indican documentos, bases de datos, grabaciones o código fuente, no prompts escritos a mano."),
            [f"{p['identity']} → {p['service']}: {t.bytes(p['max_day_bytes_out'])} ({p['max_day']})" for p in big[:5]],
            L("Interview the top uploaders to establish what was shared, and add DLP or upload-size controls for AI destinations.",
              "Entreviste a quienes más cargaron para establecer qué se compartió, y agregue controles DLP o de tamaño de carga para destinos de IA."))

    # 3 -- unsanctioned breadth -------------------------------------------------------------
    unsanc = live([s for s in svcs if not s["sanctioned"]])
    if k["sanctioned_defined"]:
        if unsanc:
            pct = k["unsanctioned_event_pct"]
            sev = "high" if (pct >= 50 or len(unsanc) >= 15) else "medium"
            add("unsanctioned", sev,
                L(f"{len(unsanc)} AI services outside the approved list are in use", f"Se usan {len(unsanc)} servicios de IA fuera de la lista aprobada"),
                L(f"{pct}% of AI activity goes to services that have not been approved. Most used: {_names(unsanc)}.",
                  f"El {pct}% de la actividad de IA va a servicios que no han sido aprobados. Más usados: {_names(unsanc)}."),
                [],
                L("Decide service by service: approve with conditions, replace with an approved equivalent, or block.",
                  "Decida servicio por servicio: aprobar con condiciones, reemplazar por un equivalente aprobado o bloquear."))
    else:
        sev = "high" if len(unsanc) >= 10 else "medium"
        add("no_approved_list", sev,
            L(f"{len(unsanc)} AI services in use with no approved list to compare against", f"{len(unsanc)} servicios de IA en uso sin una lista aprobada contra la cual comparar"),
            L(f"No list of approved AI tools was supplied for this audit, so every service is treated as unreviewed. Most used: {_names(unsanc)}.",
              f"No se entregó una lista de herramientas de IA aprobadas para esta auditoría, por lo que todos los servicios se tratan como no revisados. Más usados: {_names(unsanc)}."),
            [],
            L("Publish an approved-tools list and an acceptable-use policy, then re-run this audit with --sanctioned to measure the real gap.",
              "Publique una lista de herramientas aprobadas y una política de uso aceptable, y repita esta auditoría con --sanctioned para medir la brecha real."))

    # 4/5 -- meeting recorders, browser extensions ------------------------------------------
    for cat, fid, title, detail, action in (
        ("meeting", "meeting_recorders",
         L("AI meeting recorders are capturing conversations", "Grabadores de reuniones con IA están capturando conversaciones"),
         L("These tools join or listen to meetings and keep audio and transcripts on third-party servers, often including clients and external participants who have not consented.",
           "Estas herramientas se unen o escuchan reuniones y guardan audio y transcripciones en servidores de terceros, a menudo incluyendo clientes y participantes externos que no han dado su consentimiento."),
         L("Define which recorder (if any) is permitted, require participant consent, and block the rest.",
           "Defina qué grabador (si alguno) está permitido, exija consentimiento de los participantes y bloquee el resto.")),
        ("extension", "browser_extensions",
         L("AI browser extensions with access to page content are installed", "Hay extensiones de navegador con IA con acceso al contenido de las páginas"),
         L("AI sidebar extensions can read every page the user opens, including internal systems, webmail and customer records, and send that content to their own servers.",
           "Las extensiones de IA tipo barra lateral pueden leer cada página que abre el usuario, incluidos sistemas internos, correo web y registros de clientes, y enviar ese contenido a sus propios servidores."),
         L("Restrict browser extensions to an allow-list through browser management policy and remove these from managed devices.",
           "Restrinja las extensiones a una lista permitida mediante la política de gestión del navegador y elimínelas de los equipos administrados.")),
    ):
        rows = live(by_cat(cat))
        if rows:
            add(fid, "high", title, detail,
                [f"{s['name']}: {s['identities']} {t('users')}, {s['events']:,} {t('records')}" for s in rows[:5]], action)

    # 6 -- direct API use -------------------------------------------------------------------
    api_pairs = [p for p in pairs if p["activities"].get("api", 0) >= 5 and p["allowed"] and p["category"] not in ("cloud_ai",)]
    if api_pairs:
        users = sorted({p["identity"] for p in api_pairs})
        add("api_usage", "high" if len(users) >= 5 else "medium",
            L("AI APIs are being called directly from the network", "Se llama directamente a APIs de IA desde la red"),
            L(f"{len(users)} people/devices are making programmatic calls to AI model APIs. This means scripts, integrations or applications are sending company data using API keys that are probably personal or unmanaged.",
              f"{len(users)} personas/equipos hacen llamadas programáticas a APIs de modelos de IA. Esto implica scripts, integraciones o aplicaciones que envían datos de la empresa con llaves de API probablemente personales o no gestionadas."),
            [f"{p['identity']} → {p['service']}: {p['activities'].get('api', 0):,} {t('records')}" for p in sorted(api_pairs, key=lambda p: -p['activities'].get('api', 0))[:5]],
            L("Inventory these integrations with their owners, move them to company-owned API accounts with spending and data controls, and route them through an approved gateway.",
              "Inventaríe estas integraciones con sus responsables, muévalas a cuentas de API de la empresa con controles de gasto y de datos, y enrútelas por un gateway aprobado."))

    # 7 -- coding assistants ----------------------------------------------------------------
    code = live([s for s in by_cat("coding") if not s["sanctioned"]])
    if code:
        users = len({p["identity"] for p in pairs if p["category"] == "coding" and p["allowed"]})
        add("coding_assistants", "high" if users >= 5 else "medium",
            L("Unapproved coding assistants have access to source code", "Asistentes de programación no aprobados tienen acceso al código fuente"),
            L(f"{users} people/devices use {len(code)} coding assistants ({_names(code)}). These tools upload file contents and repository context continuously while the developer works.",
              f"{users} personas/equipos usan {len(code)} asistentes de programación ({_names(code)}). Estas herramientas suben contenido de archivos y contexto del repositorio de forma continua mientras el desarrollador trabaja."),
            [],
            L("Standardise on one coding assistant under a business plan with code-retention and training opt-outs, and exclude repositories that hold secrets or regulated data.",
              "Estandarice un asistente de programación bajo un plan empresarial con exclusión de retención y entrenamiento, y excluya los repositorios con secretos o datos regulados."))

    # 8 -- circumvention --------------------------------------------------------------------
    circ = [i for i in ids if i["blocked"] >= 3 and i["allowed"] >= 3 and i["n_services"] >= 2]
    if circ:
        circ.sort(key=lambda i: -i["blocked"])
        add("circumvention", "high" if len(circ) >= 5 else "medium",
            L("People who are blocked switch to other AI tools", "Las personas bloqueadas cambian a otras herramientas de IA"),
            L(f"{len(circ)} people/devices had AI requests blocked and also used other AI services successfully. Blocking individual tools without offering an approved option moves usage to places you monitor less.",
              f"{len(circ)} personas/equipos tuvieron solicitudes de IA bloqueadas y además usaron otros servicios de IA con éxito. Bloquear herramientas puntuales sin ofrecer una opción aprobada desplaza el uso hacia lugares que usted monitorea menos."),
            [L(f"{i['id']}: {i['blocked']:,} blocked, {i['allowed']:,} allowed across {i['n_services']} services",
               f"{i['id']}: {i['blocked']:,} bloqueados, {i['allowed']:,} permitidos en {i['n_services']} servicios") for i in circ[:5]],
            L("Pair every block with an approved alternative and apply category-based rules instead of blocking single domains.",
              "Acompañe cada bloqueo con una alternativa aprobada y aplique reglas por categoría en lugar de bloquear dominios individuales."))

    # 9 -- inconsistent enforcement ---------------------------------------------------------
    mixed = [s for s in svcs if s["events"] >= 20 and 0.05 <= s["blocked"] / s["events"] <= 0.95]
    if mixed:
        add("inconsistent_policy", "medium",
            L("The same AI services are blocked for some traffic and allowed for other", "Los mismos servicios de IA se bloquean en parte del tráfico y se permiten en otra"),
            L(f"{len(mixed)} services show both allowed and blocked traffic ({_names(mixed)}). Rules differ between firewalls, network segments or user groups, so the policy is not applied uniformly.",
              f"{len(mixed)} servicios muestran tráfico permitido y bloqueado a la vez ({_names(mixed)}). Las reglas difieren entre firewalls, segmentos de red o grupos de usuarios, por lo que la política no se aplica de manera uniforme."),
            [L(f"{s['name']}: {s['allowed']:,} allowed / {s['blocked']:,} blocked", f"{s['name']}: {s['allowed']:,} permitidos / {s['blocked']:,} bloqueados") for s in mixed[:5]],
            L("Review the rule base for these destinations and align it across all enforcement points.",
              "Revise las reglas para estos destinos y alinéelas en todos los puntos de control."))

    # 10..12 -- no-code, local models, integrity tools --------------------------------------
    for cat, fid, sev, title, detail, action in (
        ("nocode", "nocode_builders", "medium",
         L("Business applications are being built on no-code AI platforms", "Se están creando aplicaciones de negocio en plataformas no-code con IA"),
         L("No-code AI builders produce working apps, chatbots and automations hosted by the vendor. These often connect to company data and are published without security review, ownership or backup.",
           "Los constructores no-code con IA generan apps, chatbots y automatizaciones funcionales alojados por el proveedor. A menudo se conectan a datos de la empresa y se publican sin revisión de seguridad, responsable ni respaldo."),
         L("Ask the users what they built and what data it touches; register these apps and bring the useful ones under IT ownership.",
           "Pregunte a los usuarios qué construyeron y qué datos toca; registre estas apps y lleve las útiles bajo responsabilidad de TI.")),
        ("local_models", "local_models", "medium",
         L("Model files are being downloaded to run AI locally", "Se descargan archivos de modelos para ejecutar IA localmente"),
         L("Local model tooling and model repositories were reached. Locally run models avoid network controls entirely and their weights are unvetted software.",
           "Se accedió a herramientas de modelos locales y repositorios de modelos. Los modelos ejecutados localmente evitan por completo los controles de red y sus pesos son software sin validar."),
         L("Confirm these are legitimate engineering uses and apply the same software-approval process used for other downloads.",
           "Confirme que son usos legítimos de ingeniería y aplique el mismo proceso de aprobación de software que para otras descargas.")),
        ("integrity", "integrity_tools", "low",
         L("AI detectors or 'humanizer' tools are in use", "Se usan detectores de IA o herramientas 'humanizadoras'"),
         L("These tools are used to check whether text reads as AI-written or to disguise that it is. Their use suggests AI-generated content is being submitted as original work.",
           "Estas herramientas se usan para verificar si un texto parece escrito por IA o para disimularlo. Su uso sugiere que se está entregando contenido generado por IA como trabajo original."),
         L("Clarify in the acceptable-use policy when AI-assisted work must be disclosed.",
           "Aclare en la política de uso aceptable cuándo debe declararse el trabajo asistido por IA.")),
    ):
        rows = live(by_cat(cat))
        if cat == "local_models":
            rows += [s for s in svcs if s["activities"].get("model_download") and s not in rows]
        if rows:
            add(fid, sev, title, detail,
                [f"{s['name']}: {s['identities']} {t('users')}, {s['events']:,} {t('records')}" for s in rows[:5]], action)

    # 13 -- always-on automation ------------------------------------------------------------
    auto = [p for p in pairs if p["hours_active"] >= 20 and p["events"] >= 300 and p["allowed"]
            and p["offhours"] >= 0.35 * p["events"]]
    if auto:
        add("automation", "medium",
            L("Round-the-clock AI traffic points to unattended automation", "Tráfico de IA a toda hora apunta a automatización desatendida"),
            L(f"{len(auto)} person/service combinations are active in 20 or more hours of the day. A person does not work that pattern; a script, agent or server integration does.",
              f"{len(auto)} combinaciones persona/servicio están activas en 20 o más horas del día. Una persona no trabaja con ese patrón; un script, agente o integración de servidor sí."),
            [f"{p['identity']} → {p['service']}: {p['events']:,} {t('records')}, {p['hours_active']}/24 h" for p in auto[:5]],
            L("Identify the system and its owner, and confirm what data it sends and under which account.",
              "Identifique el sistema y su responsable, y confirme qué datos envía y bajo qué cuenta."))

    # 14 -- off-hours -----------------------------------------------------------------------
    if k["offhours_pct"] >= 30 and k["ai_events"] >= 200:
        add("off_hours", "low",
            L(f"{k['offhours_pct']}% of AI activity happens outside working hours", f"El {k['offhours_pct']}% de la actividad de IA ocurre fuera del horario laboral"),
            L("A high share of evening and weekend activity usually reflects automation, shared devices, or personal use on company equipment.",
              "Una proporción alta de actividad nocturna y de fin de semana suele reflejar automatización, equipos compartidos o uso personal en equipos de la empresa."),
            [], L("Review the off-hours heatmap with team leads before drawing conclusions.", "Revise el mapa de calor fuera de horario con las jefaturas antes de sacar conclusiones."))

    # 15 -- tool sprawl ---------------------------------------------------------------------
    chat = live(by_cat("chat"))
    if len(chat) >= 4:
        add("tool_sprawl", "low",
            L(f"{len(chat)} different general-purpose assistants are in use", f"Se usan {len(chat)} asistentes de propósito general distintos"),
            L(f"People are solving the same need with different tools ({_names(chat)}). This multiplies vendors holding company data and usually means paying for overlapping personal subscriptions.",
              f"Las personas resuelven la misma necesidad con herramientas distintas ({_names(chat)}). Esto multiplica los proveedores con datos de la empresa y suele implicar pagar suscripciones personales que se traslapan."),
            [], L("Select one or two assistants, license them centrally and redirect usage to them.", "Seleccione uno o dos asistentes, licéncielos de forma central y redirija el uso hacia ellos."))

    # 16 -- adoption ------------------------------------------------------------------------
    if k["adoption_pct"] >= 25 and k["total_identities"] >= 8:
        add("adoption", "info",
            L(f"AI is already part of daily work for {k['adoption_pct']}% of active users", f"La IA ya es parte del trabajo diario del {k['adoption_pct']}% de los usuarios activos"),
            L("Usage at this level will not be reversed by prohibition. The practical choice is between governed and ungoverned use.",
              "Un uso de este nivel no se revierte con prohibiciones. La decisión práctica es entre uso gobernado y uso sin gobierno."),
            [], L("Treat AI enablement as a managed programme with an owner, budget and training plan.", "Trate la habilitación de IA como un programa gestionado, con responsable, presupuesto y plan de capacitación."))

    # 17 -- uncatalogued --------------------------------------------------------------------
    dyn = [s for s in svcs if s["dynamic"]]
    if dyn:
        add("uncatalogued", "low",
            L(f"{len(dyn)} AI destinations flagged by the firewall are not in the catalog", f"{len(dyn)} destinos de IA marcados por el firewall no están en el catálogo"),
            L("The firewall vendor categorises these as AI. They are included in the totals but have not been assessed.",
              "El fabricante del firewall los clasifica como IA. Están incluidos en los totales, pero no han sido evaluados."),
            [s["name"] for s in dyn[:8]], L("Review each one and classify it.", "Revise cada uno y clasifíquelo."))

    # 18 -- visibility gaps -----------------------------------------------------------------
    cov = res["coverage"]
    gaps = []
    if cov["user"] < 50:
        gaps.append(L(f"authenticated user present in only {cov['user']}% of records", f"usuario autenticado presente solo en el {cov['user']}% de los registros"))
    if cov["bytes"] < 20:
        gaps.append(L(f"byte counters present in only {cov['bytes']}% of records", f"contadores de bytes presentes solo en el {cov['bytes']}% de los registros"))
    if cov["host"] < 50:
        gaps.append(L(f"destination hostname present in only {cov['host']}% of records", f"host de destino presente solo en el {cov['host']}% de los registros"))
    if gaps:
        add("visibility", "medium" if len(gaps) >= 2 else "low",
            L("Logging gaps limit what this audit can see", "Brechas en el registro limitan lo que esta auditoría puede ver"),
            L("The logs supplied are missing fields needed to attribute and size AI usage, so real usage is likely higher than reported.",
              "Los registros entregados carecen de campos necesarios para atribuir y dimensionar el uso de IA, por lo que el uso real probablemente es mayor al informado."),
            gaps,
            L("Enable user identification (directory integration), URL/SNI logging and session byte counts on the firewall or proxy, and include DNS logs in the next audit.",
              "Active la identificación de usuarios (integración con directorio), el registro de URL/SNI y los bytes por sesión en el firewall o proxy, e incluya logs de DNS en la próxima auditoría."))

    out.sort(key=lambda f: SEV_ORDER[f["severity"]])
    return out


def exposure(findings):
    score = min(100, sum(SEV_WEIGHT[f["severity"]] for f in findings))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    level = "critical" if (score >= 85 or counts["critical"] >= 2) else "high" if (score >= 45 or counts["critical"]) else \
        "moderate" if score >= 18 else "low"
    return {"score": score, "level": level, "counts": counts}


def key_points(res: dict, lang="en"):
    t = T(lang)
    L = lambda en, sp: sp if t.lang == "es" else en
    k, svcs = res["kpis"], res["services"]
    if not svcs:
        return [t("no_ai")]
    pts = []
    top = ", ".join(s["name"] for s in svcs[:3])
    pts.append(L(f"{k['ai_identities']} of {k['total_identities']} active people/devices ({k['adoption_pct']}%) used {k['services']} different AI services from {k['vendors']} vendors. The most used are {top}.",
                 f"{k['ai_identities']} de {k['total_identities']} personas/equipos activos ({k['adoption_pct']}%) usaron {k['services']} servicios de IA distintos de {k['vendors']} proveedores. Los más usados son {top}."))
    acts = [a for a in res["activities"] if a["key"] not in ("background", "auth", "browse", "unknown")][:3]
    if acts:
        names = "; ".join(t.sub("activity", a["key"]).split(" (")[0] for a in acts)
        pts.append(L(f"The main uses inferred from the traffic are: {names}.", f"Los principales usos inferidos del tráfico son: {names}."))
    if k["bytes_out"]:
        pts.append(L(f"{t.bytes(k['bytes_out'])} of data was sent to AI services during the period.", f"Se enviaron {t.bytes(k['bytes_out'])} de datos a servicios de IA durante el período."))
    if k["high_risk_services"]:
        pts.append(L(f"{k['high_risk_services']} of the services are rated high risk, involving {k['high_risk_identities']} people/devices.",
                     f"{k['high_risk_services']} de los servicios se califican de alto riesgo, con {k['high_risk_identities']} personas/equipos involucrados."))
    if k["sanctioned_defined"]:
        pts.append(L(f"{k['unsanctioned_event_pct']}% of AI activity goes to {k['unsanctioned_services']} services outside the approved list.",
                     f"El {k['unsanctioned_event_pct']}% de la actividad de IA va a {k['unsanctioned_services']} servicios fuera de la lista aprobada."))
    if k["blocked_events"]:
        pts.append(L(f"Existing controls blocked {k['blocked_pct']}% of AI requests; the rest went through.", f"Los controles actuales bloquearon el {k['blocked_pct']}% de las solicitudes de IA; el resto pasó."))
    else:
        pts.append(L("No AI request was blocked: there is no effective technical control on AI use today.", "Ninguna solicitud de IA fue bloqueada: hoy no existe un control técnico efectivo sobre el uso de IA."))
    return pts


def recommendations(findings, res, lang="en"):
    """Deduplicated action list: finding-specific actions first, then standing governance steps."""
    L = lambda en, sp: sp if lang == "es" else en
    recs = [{"priority": f["severity"], "title": f["title"], "action": f["action"]}
            for f in findings if f["severity"] in ("critical", "high", "medium")]
    if res["services"]:
        recs.append({"priority": "medium", "title": L("Governance baseline", "Base de gobierno"),
                     "action": L("Assign an owner for AI use, publish a one-page acceptable-use policy (what may never be pasted into AI tools), and brief all staff.",
                                 "Asigne un responsable del uso de IA, publique una política de uso aceptable de una página (qué nunca debe pegarse en herramientas de IA) y comuníquela a todo el personal.")})
        recs.append({"priority": "low", "title": L("Continuous monitoring", "Monitoreo continuo"),
                     "action": L("Repeat this audit quarterly with the same log sources and track people using AI, unapproved services and data volume as trend indicators.",
                                 "Repita esta auditoría trimestralmente con las mismas fuentes de logs y siga como indicadores de tendencia: personas que usan IA, servicios no aprobados y volumen de datos.")})
    return recs
