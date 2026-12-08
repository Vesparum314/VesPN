"""What the «Парк» page shows besides raw rows: gate state from the journal, the
health and setup readiness of each route, and the «требует внимания» list — facts
paired with the action that fixes them. Pure read-side helpers, no node calls."""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import (
    HIST_HUB,
    PROTO_NAIVE,
    GatePool,
    GateSample,
    NaiveCert,
    Node,
    NodeStatusHistory,
    Route,
)


def _when(t) -> str:
    return t.strftime("%d.%m %H:%M") + " UTC" if t else ""


def gate_states(db: Session) -> dict[int, dict]:
    """{gate id: {live, abroad, since, clients}} from the gate journal. `live` =
    the Hub still reaches it (the same rule DNS uses); `abroad` = the last probe
    from abroad (None = no vantage point); `since` = when it went down from RU."""
    from . import journal

    live = journal.live_gate_ids(db)
    out: dict[int, dict] = {}
    for g in db.query(Node).filter(Node.role == "gate").all():
        last = (db.query(GateSample).filter(GateSample.node_id == g.id)
                .order_by(GateSample.at.desc(), GateSample.id.desc()).first())
        since = None
        if g.id not in live:
            flip = (db.query(NodeStatusHistory)
                    .filter(NodeStatusHistory.node_id == g.id, NodeStatusHistory.kind == HIST_HUB,
                            NodeStatusHistory.up.is_(False))
                    .order_by(NodeStatusHistory.at.desc()).first())
            since = flip.at if flip else (last.at if last else None)
        out[g.id] = {
            "live": g.id in live,
            "abroad": last.abroad_ok if last else None,
            "since": _when(since),
            "clients": last.clients if last else None,
            "probed": last is not None,
        }
    return out


def gate_tip(g: Node, st: dict) -> str:
    if not st or not st.get("probed"):
        return f"{g.public_host} · журнал ещё не проверял"
    if st["live"]:
        c = st.get("clients")
        return f"{g.public_host} · отвечает" + (f" · клиентов сейчас: {c}" if c is not None else "")
    tip = f"{g.public_host} · не отвечает из РФ" + (f" с {st['since']}" if st["since"] else "")
    if st.get("abroad"):
        tip += ", из-за рубежа доступен"
    return tip


def certs(db: Session, routes: list[Route]) -> dict[int, NaiveCert | None]:
    """{route protocol id: certificate} for NaiveProxy protocols with a hostname."""
    out = {}
    for r in routes:
        rp = r.proto(PROTO_NAIVE)
        if rp is not None and rp.client_host:
            out[rp.id] = db.get(NaiveCert, rp.client_host.lower())
    return out


def route_health(r: Route, gst: dict[int, dict], crt: dict) -> dict:
    """state: ok | warn | bad | off, plus what's wrong in words."""
    gates = r.gates
    live = [g for g in gates if gst.get(g.id, {}).get("live", True)]
    servers = r.pool.members if r.pool else []
    deployed = [s for s in servers if s.sync_state == "synced"]
    probs: list[str] = []
    if r.pool is None:
        probs.append("нет пула выходов")
    if r.chain_problem:
        probs.append(r.chain_problem)
    if not r.is_direct and not gates:
        probs.append("в пуле гейтов нет гейтов")
    elif not r.is_direct and not live:
        probs.append("вход недоступен из РФ — ни один гейт пула не отвечает")
    if r.pool is not None and not deployed:
        probs.append("нет развёрнутых выходов")
    if not r.protos:
        probs.append("не включён ни один протокол")
    elif not r.active_protocols:
        probs.append("все протоколы на паузе")
    for rp in r.protos_sorted:
        if rp.enabled and rp.protocol == PROTO_NAIVE:
            if not rp.client_host:
                probs.append("у NaiveProxy не задано имя хоста")
            elif not crt.get(rp.id):
                probs.append("NaiveProxy без сертификата")
    if not r.groups:
        probs.append("доступ никому не открыт")
    hard = (r.pool is None or (not r.is_direct and not live) or (r.pool is not None and not deployed)
            or not r.active_protocols or bool(r.chain_problem))
    state = "off" if not r.enabled else ("bad" if hard else ("warn" if probs else "ok"))
    return {"state": state, "probs": probs, "live": len(live), "gates": len(gates),
            "deployed": len(deployed), "servers": len(servers)}


def readiness(r: Route, crt: dict, relay_problem: str) -> list[dict]:
    """The route's setup sequence, each step done or not, with what's left."""
    servers = r.pool.members if r.pool else []
    deployed = [s for s in servers if s.sync_state == "synced"]
    steps = [
        {"t": "Серверы в пуле выходов", "ok": bool(servers),
         "d": f"{len(servers)} в пуле «{r.pool.name}»" if r.pool else "пул не выбран"},
        {"t": "Серверы развёрнуты", "ok": bool(servers) and len(deployed) == len(servers),
         "d": f"{len(deployed)} из {len(servers)}" + (" — «Применить» доставит недостающее"
                                                      if len(deployed) < len(servers) else "")},
    ]
    if r.chain:
        ts = r.transits
        tp = r.transit_pool
        steps.append({"t": "Серверы в пуле транзита", "ok": bool(ts),
                      "d": (", ".join(t.name for t in ts) or f"в «{tp.name}» нет подходящих")
                           + (f" — «{tp.name}»" if ts else "")})
        if r.chain_pinned:
            pg, pt = r.pin_gate, r.pin_transit
            steps.append({"t": "Маршрут закреплён", "ok": bool(r.gates) and bool(r.active_transits),
                          "d": f"{pg.name if pg else '?'} → {pt.name if pt else '?'} → пул «{r.pool.name if r.pool else '?'}»"})
        ports = [f"{rp.label}: {rp.chain_port}" for rp in r.protos_sorted if rp.chain_port]
        steps.append({"t": "Порты транзита", "ok": not any(rp.chain_port is None for rp in r.protos),
                      "d": " · ".join(ports) or "—"})
    if r.is_direct:
        steps.append({"t": "Вход", "ok": True, "d": "напрямую — клиенты идут на серверы пула"})
    else:
        steps.append({"t": "Гейты в пуле, релей собирается", "ok": bool(r.gates) and not relay_problem,
                      "d": relay_problem or f"{len(r.gates)} гейт. в пуле «{r.gate_pool.name}»"})
    return steps + _proto_steps(r, crt)


def _proto_steps(r: Route, crt: dict) -> list[dict]:
    steps: list[dict] = []
    act = [rp for rp in r.protos_sorted if rp.enabled]
    steps.append({"t": "Включён протокол", "ok": bool(act),
                  "d": ", ".join(rp.label for rp in act) or "все выключены"})
    addr_ok = all(rp.client_host or rp.protocol != PROTO_NAIVE for rp in act)
    steps.append({"t": "Адреса протоколов", "ok": addr_ok,
                  "d": " · ".join(f"{rp.label}: {rp.client_host or 'IP первого входа'}" for rp in act) or "—"})
    nrp = r.proto(PROTO_NAIVE)
    if nrp is not None and nrp.enabled:
        c = crt.get(nrp.id)
        steps.append({"t": "Сертификат NaiveProxy", "ok": bool(c),
                      "d": f"до {c.not_after.strftime('%d.%m.%Y')}" if c else "не выпущен — нужен до «Применить»"})
    steps.append({"t": "Доступ групп", "ok": bool(r.groups),
                  "d": ", ".join(g.name for g in r.groups) or "никому — клиенты маршрут не видят"})
    return steps


def attention(routes: list[Route], gate_pools: list[GatePool], orphans: list[Node],
              gst: dict[int, dict], crt: dict, cert_busy: set[int] | None = None) -> list[dict]:
    """[{sev, name, text, detail, actions: [{label, post|open|tab}]}] — most severe
    first. Every item names what's wrong and offers the action that fixes it."""
    out: list[dict] = []
    for gp in gate_pools:
        users = [r.name for r in gp.routes]
        for g in gp.gates:
            st = gst.get(g.id) or {}
            if not st.get("probed") or st.get("live"):
                continue
            others = len(gp.gates) - 1
            out.append({
                "sev": "bad", "name": g.name,
                "text": "не отвечает из РФ" + (f" с {st['since']}" if st["since"] else "")
                        + (", из-за рубежа доступен — похоже на блокировку" if st.get("abroad") else ""),
                "detail": (f"Маршруты: {', '.join(users)} — " if users else "Пул не используется — ")
                          + (f"работают через остальные гейты пула ({others})" if others
                             else f"других гейтов в пуле «{gp.name}» нет"),
                "actions": [{"label": f"Добавить гейт в «{gp.name}»", "tab": "servers"},
                            {"label": "Журнал", "href": "/admin/journal"}],
            })
    for r in routes:
        if not r.enabled:
            continue
        nrp = r.proto(PROTO_NAIVE)
        if nrp is not None and nrp.enabled:
            if not nrp.client_host:
                out.append({"sev": "warn", "name": r.name, "text": "у NaiveProxy не задано имя хоста",
                            "detail": "На него выпускается сертификат", "actions": [{"label": "Открыть маршрут", "open": r.id}]})
            elif not crt.get(nrp.id):
                busy = nrp.id in (cert_busy or set())
                out.append({"sev": "warn", "name": r.name,
                            "text": f"{'выпускается' if busy else 'нет'} сертификат для {nrp.client_host}",
                            "detail": "Займёт 1–2 минуты, страница обновится сама" if busy
                                      else "Без него NaiveProxy на серверах не запустить",
                            "actions": [] if busy else
                                       [{"label": "Выпустить сертификат", "post": f"/admin/routes/{r.id}/cert"}]})
        for s in (r.pool.members if r.pool else []):
            if s.sync_state != "synced" and not s.job_running:
                what = "недоступен" if s.sync_state == "unreachable" else "не развёрнут"
                out.append({"sev": "warn", "name": s.name, "text": f"в пуле «{r.pool.name}» {what}",
                            "detail": f"Маршрут «{r.name}»" + (f" · {s.job_message[:120]}" if s.job_state == "error" and s.job_message else ""),
                            "actions": [{"label": f"Применить «{r.name}»", "post": f"/admin/routes/{r.id}/apply"}]})
        if r.chain_problem:
            out.append({"sev": "bad", "name": r.name, "text": f"цепочка не собрана: {r.chain_problem}",
                        "detail": "Гейты не пересылают этот маршрут, пока цепочка не полная",
                        "actions": [{"label": "Открыть маршрут", "open": r.id}]})
        for t in r.transits if r.chain else []:
            if t.job_state == "error" and t.job_message and not t.job_running:
                out.append({"sev": "warn", "name": t.name, "text": f"транзит маршрута «{r.name}»: ошибка",
                            "detail": t.job_message[:160],
                            "actions": [{"label": f"Применить «{r.name}»", "post": f"/admin/routes/{r.id}/apply"}]})
        if not r.groups:
            out.append({"sev": "warn", "name": r.name, "text": "доступ никому не открыт",
                        "detail": "Клиенты не видят маршрут; персонал — видит",
                        "actions": [{"label": "Открыть маршрут", "open": r.id}]})
    if orphans:
        out.append({"sev": "warn", "name": "", "text": f"Серверов не в пулах: {len(orphans)}",
                    "detail": ", ".join(n.name for n in orphans),
                    "actions": [{"label": "Разложить по пулам", "tab": "servers"}]})
    out.sort(key=lambda x: 0 if x["sev"] == "bad" else 1)
    return out


_WORSE = {"off": -1, "ok": 0, "warn": 1, "bad": 2}


def monitor_view(snap: dict | None, routes: list[Route], health: dict[int, dict]) -> dict:
    """What the last monitor check adds to «Парк» (app/monitor.py):
    states {route id: ok|warn|bad|off} — the worse of setup health and the live check;
    diag {route id: card}; paths {route id: [{gate, ok, why, hops: [{name, ok}], tail}]}
    — the client path through each entry gate (through a transit: gate → transit
    server → the server its daemon sends to); exit1 {route id: [servers every gate of
    the route sees — candidates for its transit pool]}; dead — exits nobody sees;
    at — when it was checked."""
    from . import monitor

    snap = snap or {}
    live = monitor.route_states(snap)
    states = {}
    for r in routes:
        h = health.get(r.id, {}).get("state", "ok")
        m = live.get(r.id, "ok")
        states[r.id] = h if h == "off" or _WORSE[h] >= _WORSE[m] else m
    diag = {d["route_id"]: d for d in snap.get("diagnoses") or [] if d.get("route_id")}
    m = snap.get("matrix") or {}
    paths: dict[int, list[dict]] = {}
    for e in snap.get("routes", []):
        rid = e.get("route_id")
        if rid is None:
            continue
        ok = bool(e.get("gate_up") and e.get("active"))
        act = e.get("active") or []
        hops = [{"name": x["name"], "ok": x.get("vless_ok"), "on": x["name"] in act} for x in e.get("exits", [])]
        if e.get("unknown"):
            why = e["unknown"]
        elif not e.get("reach", True):
            why = "гейт недоступен с хаба"
        elif e.get("daemon") != "active":
            why = f"релей-демон: {e.get('daemon') or '?'}"
        elif not act:
            why = "не видит ни одного " + ("сервера транзита" if e.get("chain") else "выхода")
        else:
            why = ""
        beyond, tail = None, None
        if e.get("chain"):  # transit → the server its daemon sends to
            xs = e.get("exits", [])
            on = next((x for x in xs if x["name"] in act), None) or (xs[0] if xs else None)
            if on is not None:
                beyond = ", ".join(on.get("beyond") or []) or None
                tail = bool(on.get("beyond")) if on.get("transit") == "active" else None
        paths.setdefault(rid, []).append({"gate": e.get("gate"), "ok": ok, "unknown": bool(e.get("unknown")),
                                          "why": why, "hops": hops, "exit2": beyond or e.get("pool"),
                                          "tail": tail})
    cells = m.get("cells") or {}
    exit1: dict[int, list[str]] = {}
    for r in routes:
        if not r.chain or not r.gates:
            continue
        mine = {t.id for t in r.transits} | {x.id for x in r.exits}
        exit1[r.id] = [c["name"] for c in m.get("exits", [])
                       if c["id"] not in mine and c.get("alive")
                       and all(((cells.get(str(g.id)) or {}).get(str(c["id"])) or [None])[0] for g in r.gates)]
    dead = [c["name"] for c in m.get("exits", []) if c["kind"] != "free" and not c.get("alive")]
    return {"states": states, "diag": diag, "paths": paths, "exit1": exit1, "dead": dead,
            "at": snap.get("at"), "has": bool(snap)}


ROUTE_COLORS = ("#C9A24A", "#B784C9", "#7FA7C9", "#8DB06A", "#E07A5F", "#5FB3A9", "#D98CB3", "#A9A15F")


def scheme(routes: list[Route], gate_pools: list, transit_pools: list, exit_pools: list,
           mon: dict, gst: dict[int, dict]) -> dict:
    """The «Схема» view: columns of POOLS (gates → transit → exits) with their servers,
    routes as coloured lines through them — one strand per entry gate, broken where
    the last check saw it broken. {gates, transits, exits: [{key, id, name, servers:
    [{id, name, ip, dot, cc, egress, also}], routes}], routes: [{id, name, color,
    protos, sev, word, path: [keys], strands: [{gate, broken}], tail_broken}]}"""
    dead = set(mon.get("dead") or [])

    def srv(n, also="", exit_=False):
        if n.is_gate:
            st = gst.get(n.id, {})
            dot = "ok" if st.get("live", True) and st.get("probed") else ("warn" if not st.get("probed") else "bad")
        else:
            dot = "bad" if n.name in dead or n.sync_state == "unreachable" else (
                "ok" if n.sync_state == "synced" else "warn")
        return {"id": n.id, "name": n.name, "ip": n.public_host, "dot": dot, "also": also,
                "cc": (n.egress_country or "").lower() if exit_ else "",
                "egress": n.egress_ip if exit_ and n.egress_ip and n.egress_ip != n.public_host else ""}

    used_g = {r.gate_pool_id for r in routes if r.gate_pool_id}
    used_t = {r.transit_pool_id for r in routes if r.transit_pool_id}
    used_e = {r.pool_id for r in routes if r.pool_id}
    gates = [{"key": f"g{gp.id}", "id": gp.id, "name": gp.name, "used": gp.id in used_g,
              "servers": [srv(g) for g in gp.gates]} for gp in gate_pools]
    transits = [{"key": f"t{tp.id}", "id": tp.id, "name": tp.name, "used": tp.id in used_t,
                 "servers": [srv(n, "также выход" if n.pool_id else "") for n in tp.nodes]} for tp in transit_pools]
    exits = [{"key": f"e{ep.id}", "id": ep.id, "name": ep.name, "used": ep.id in used_e,
              "servers": [srv(n, "также транзит" if n.transit_pool_id else "", True)
                          for n in sorted(ep.members, key=lambda n: (n.priority, n.id))]} for ep in exit_pools]
    out_routes = []
    for i, r in enumerate(routes):
        path = ([f"g{r.gate_pool_id}"] if r.gate_pool_id else []) + \
               ([f"t{r.transit_pool_id}"] if r.transit_pool_id else []) + ([f"e{r.pool_id}"] if r.pool_id else [])
        paths = {p["gate"]: p for p in (mon.get("paths") or {}).get(r.id, [])}
        strands = [{"gate": g.id, "broken": (paths[g.name]["ok"] is False and not paths[g.name]["unknown"])
                    if g.name in paths else None} for g in r.gates]
        tails = [p["tail"] for p in paths.values() if p.get("tail") is not None]
        d = (mon.get("diag") or {}).get(r.id)
        sev = (mon.get("states") or {}).get(r.id, "ok")
        out_routes.append({
            "id": r.id, "name": r.name, "color": ROUTE_COLORS[i % len(ROUTE_COLORS)],
            "protos": [rp.protocol for rp in r.protos_sorted if rp.enabled], "paused": not r.active_protocols,
            "sev": "off" if not r.enabled else sev,
            "word": "выключен" if not r.enabled else (d["kind_label"] if d and d.get("sev") != "info" else (
                "работает" if sev == "ok" else "есть замечания")),
            "path": path, "direct": r.is_direct, "strands": strands,
            "tail_broken": bool(tails) and not any(tails),
        })
    return {"gates": gates, "transits": transits, "exits": exits, "routes": out_routes}
