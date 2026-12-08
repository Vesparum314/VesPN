"""What an outage or an admin action does to people: whose devices stop working,
who is left without any route at all, who used them today. Read-side only — the
monitor's «what's broken» cards and the «before you delete» dialogs show it.

A device is counted by how it actually connects:
  * «sub»  — a VLESS/NaiveProxy device on «all my routes» whose app has fetched the
             subscription: it switches to another of its routes by itself;
  * «link» — AmneziaWG, a device pinned to one route, or a subscription device whose
             app never fetched it (it lives on the single link of its home route):
             it works only while that one route does.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from . import pool as pool_ops
from .models import ROLE_GATE, Device, Node, Route, TrafficDay, User


def _kind(d: Device) -> str:
    return "link" if d.pinned or d.sub_fetched_at is None else "sub"


def _bytes_today(db: Session, device_ids: list[int]) -> dict[int, int]:
    from .traffic import msk_today

    if not device_ids:
        return {}
    out: dict[int, int] = {}
    for did, up, down in (db.query(TrafficDay.device_id, TrafficDay.up, TrafficDay.down)
                          .filter(TrafficDay.day == msk_today().isoformat(),
                                  TrafficDay.device_id.in_(device_ids))):
        out[did] = out.get(did, 0) + (up or 0) + (down or 0)
    return out


def routes_impact(db: Session, route_ids: set[int], working: set[int] | None = None) -> dict:
    """The effect of the routes `route_ids` being gone (deleted or down). `working`:
    the routes still serving (None = every other route) — a subscription device
    survives only if one of its other routes is among them.

    {devices, users, subs, lost, stranded, no_alt, rows} — `stranded`: people left with
    no working device at all; `no_alt`: people with no other route to move to (only
    access helps them); rows: one per affected user [{user, desc, outcome, lost,
    stranded, bytes, seen}], the worst off first."""
    route_ids = set(route_ids)
    if not route_ids:
        return {"devices": 0, "users": 0, "subs": 0, "lost": 0, "stranded": [], "no_alt": [], "rows": []}

    def alive(r: Route) -> bool:
        return r.id not in route_ids and (working is None or r.id in working)

    acc: dict = {}
    per_user: dict[int, list[tuple[Device, str, bool, list[str]]]] = {}
    for d in db.query(Device).order_by(Device.id).all():
        routes = pool_ops.device_routes(db, d, acc)
        on = d.route_id in route_ids or any(r.id in route_ids for r in routes)
        if not on:
            continue
        kind = _kind(d)
        others = [r.name for r in routes if alive(r)]
        lost = (d.route_id in route_ids) if kind == "link" else not others
        per_user.setdefault(d.user_id, []).append((d, kind, lost, others))

    used = _bytes_today(db, [d.id for devs in per_user.values() for d, *_ in devs])
    rows, stranded, no_alt = [], [], []
    n_dev = n_sub = n_lost = 0
    for uid, devs in per_user.items():
        user = db.get(User, uid)
        if user is None:
            continue
        alt = [r.name for r in pool_ops.accessible_routes(db, user) if alive(r)]
        n_dev += len(devs)
        subs = [d for d, k, lost, _ in devs if k == "sub" and not lost]
        lost_all = [d for d, _, lost, _ in devs if lost]
        n_sub += len(subs)
        n_lost += len(lost_all)
        # dark: every device this person has stops — all the affected ones are lost
        # and there is no other device of theirs elsewhere
        affected = {d.id for d, *_ in devs}
        dark = len(lost_all) == len(devs) and not [d for d in user.devices if d.id not in affected]
        if dark:
            stranded.append(user.username)
        if not alt:
            no_alt.append(user.username)
        n_s = sum(1 for _, k, *_ in devs if k == "sub")
        n_l = len(devs) - n_s
        desc = ", ".join(x for x in (
            f"{n_s} подписк{_end(n_s, 'а', 'и', 'и')}" if n_s else "",
            f"{n_l} одиночн{_end(n_l, 'ый конфиг', 'ых конфига', 'ых конфигов')}" if n_l else "") if x)
        if dark and not alt:
            outcome = "без VPN — других маршрутов нет"
        elif dark:
            outcome = "без VPN: все устройства перестанут работать; новое можно завести на " + ", ".join(alt[:3])
        elif not lost_all:
            others = sorted({o for _, _, _, oo in devs for o in oo})
            outcome = "останется " + ", ".join(others[:3])
        else:
            parts = []
            if subs:
                parts.append("подписки — останется " + ", ".join(sorted({o for d, _, _, oo in devs if d in subs for o in oo})[:3]))
            names = ", ".join(f"«{d.name}»" for d in lost_all[:3]) + ("…" if len(lost_all) > 3 else "")
            if lost_all:
                parts.append(f"перестанет работать: {names}")
            outcome = "; ".join(parts) or "перестанет работать"
        seen = max((d.sub_fetched_at for d, *_ in devs if d.sub_fetched_at), default=None)
        rows.append({
            "user": user.username, "desc": desc, "outcome": outcome,
            "lost": bool(lost_all), "stranded": dark,
            "bytes": sum(used.get(d.id, 0) for d, *_ in devs),
            "seen": seen.strftime("%d.%m %H:%M") if seen else "",
        })
    rows.sort(key=lambda r: (not r["stranded"], not r["lost"], -r["bytes"], r["user"]))
    return {"devices": n_dev, "users": len(rows), "subs": n_sub, "lost": n_lost,
            "stranded": sorted(stranded), "no_alt": sorted(no_alt), "rows": rows}


def _end(n: int, one: str, few: str, many: str) -> str:
    if n % 10 == 1 and n % 100 != 11:
        return one
    return few if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14) else many


def node_impact(db: Session, node: Node, action: str, alive_ids: set[int] | None = None) -> dict:
    """What happens to routes when `node` is deleted (action='delete') or leaves its
    pool ('unpool' — an exit leaves its server pool, a gate its gate pool) or its
    transit pool ('untransit').
    `alive_ids`: servers the monitor last saw working (None = trust sync state).

    {down: [route], weak: [(route, note)], impact (routes_impact of `down`), bytes}"""
    from . import chain

    def usable(n: Node) -> bool:
        return n.sync_state == "synced" and (alive_ids is None or n.id in alive_ids)

    down: list[Route] = []
    weak: list[tuple[Route, str]] = []
    if node.role == ROLE_GATE:
        if node.gate_pool_id:
            for r in db.query(Route).filter(Route.gate_pool_id == node.gate_pool_id).order_by(Route.name):
                rest = [g for g in r.gates if g.id != node.id]
                if not r.enabled or node not in r.gates:
                    continue
                if not rest:
                    down.append(r)
                else:
                    weak.append((r, f"останутся гейты: {', '.join(g.name for g in rest)} — подписки "
                                    f"переключатся, одиночные конфиги с этим входом — нет"))
    else:
        if node.pool_id and action != "untransit":
            for r in db.query(Route).filter(Route.pool_id == node.pool_id).order_by(Route.name):
                if not r.enabled:
                    continue
                rest = [m for m in r.pool.members if m.id != node.id]
                live = [m for m in rest if usable(m)]
                if not live:
                    down.append(r)
                    if rest:
                        weak.append((r, "остальные выходы пула не работают: " + ", ".join(m.name for m in rest)))
                else:
                    weak.append((r, f"останутся выходы: {', '.join(m.name for m in live)}"))
        if action in ("delete", "untransit"):
            for r in chain.routes_via(db, node):
                if not r.enabled or r in down:
                    continue
                rest = [t for t in r.active_transits if t.id != node.id]
                if not [t for t in rest if alive_ids is None or t.id in alive_ids]:
                    down.append(r)
                else:
                    weak.append((r, f"останутся серверы транзита: {', '.join(t.name for t in rest)}"))
    from .traffic import msk_today

    used = sum((u or 0) + (d or 0) for u, d in db.query(TrafficDay.up, TrafficDay.down).filter(
        TrafficDay.day == msk_today().isoformat(), TrafficDay.node_id == node.id))
    return {"down": down, "weak": [w for w in weak if w[0] not in down],
            "impact": routes_impact(db, {r.id for r in down}), "bytes": used}


def human_bytes(n: int) -> str:
    if n >= 1024 ** 3:
        return f"{n / 1024 ** 3:.1f} ГБ".replace(".", ",")
    if n >= 1024 ** 2:
        return f"{n / 1024 ** 2:.0f} МБ"
    return "—" if not n else f"{max(1, n // 1024)} КБ"
