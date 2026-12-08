"""SQLAlchemy engine/session + Base. SQLite by default (one file in a volume)."""

from __future__ import annotations

import os
from collections.abc import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker, Session

from .config import settings

_connect_args = {}
if settings.database_url.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}
    # ensure the sqlite directory exists
    path = settings.database_url.split("sqlite:///", 1)[-1]
    if path and path not in (":memory:",):
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)

engine = create_engine(settings.database_url, connect_args=_connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
Base = declarative_base()


if settings.database_url.startswith("sqlite"):

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):  # noqa: ANN001
        """WAL + a busy timeout so the background job worker (app/jobs.py) and the
        request threads share the one SQLite file cleanly: WAL lets reads run while
        a writer is active, and the timeout makes a brief write collision wait
        instead of raising 'database is locked'."""
        cur = dbapi_conn.cursor()
        try:
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=30000")
        finally:
            cur.close()


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from . import models  # noqa: F401  (register mappers)

    # Model A migration: `routes` and `issued_configs` changed shape (exit→pool,
    # pool-wide configs). Rebuild those BEFORE create_all so they come back with
    # the new schema; everything else migrates additively.
    _rebuild_changed_tables()
    Base.metadata.create_all(bind=engine)
    _add_columns()
    _migrate_route_gates()
    _migrate_route_protocols()
    _migrate_chains()
    _reset_orphaned_jobs()
    _seed_default_group()
    _migrate_announcement()
    _ensure_fleet_key()


def _ensure_fleet_key() -> None:
    """Mint the fleet SSH key on first startup (stored encrypted in the DB) so it
    exists before any node connect. Best-effort — provisioning would create it on
    demand otherwise."""
    from . import fleetkey

    db = SessionLocal()
    try:
        fleetkey.get_pem(db, create=True)
    except Exception:  # pragma: no cover - never block startup on this
        import logging
        logging.getLogger("vpnpanel.db").warning("fleet key init deferred", exc_info=True)
    finally:
        db.close()


def _rebuild_changed_tables() -> None:
    """Drop tables whose shape changed on an OLD install so create_all recreates
    them fresh (pool-based). Destructive by design and agreed with the user:
      * issued_configs — regenerated on next device view (new pool identity makes
        old configs invalid anyway);
      * routes — recreated as gate+pool; existing devices are unlinked (route_id
        NULLed) so users re-pick a route.
    A fresh DB has neither table yet, so this is a no-op there."""
    with engine.begin() as conn:
        def table_exists(name: str) -> bool:
            row = conn.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=:n", {"n": name}
            ).fetchone()
            return row is not None

        def cols(table: str) -> list[str]:
            return [row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table})")]

        if table_exists("routes") and "pool_id" not in cols("routes"):
            if table_exists("devices") and "route_id" in cols("devices"):
                conn.exec_driver_sql("UPDATE devices SET route_id = NULL")
            conn.exec_driver_sql("DROP TABLE routes")
        if table_exists("issued_configs") and "uuid" not in cols("issued_configs"):
            conn.exec_driver_sql("DROP TABLE issued_configs")


def _add_columns() -> None:
    """Additive column migrations for surviving tables (no Alembic)."""
    with engine.begin() as conn:
        def cols(table: str) -> list[str]:
            return [row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table})")]

        if "must_change_password" not in cols("users"):
            conn.exec_driver_sql(
                "ALTER TABLE users ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT 0"
            )
        dcols = cols("devices")
        if "route_mode" not in dcols:
            conn.exec_driver_sql("ALTER TABLE devices ADD COLUMN route_mode VARCHAR(8) NOT NULL DEFAULT 'all'")
        if "sub_fetched_at" not in dcols:
            conn.exec_driver_sql("ALTER TABLE devices ADD COLUMN sub_fetched_at DATETIME")
        if "retire_at" not in dcols:
            conn.exec_driver_sql("ALTER TABLE devices ADD COLUMN retire_at DATETIME")
        if "retiring" not in cols("routes"):
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN retiring BOOLEAN NOT NULL DEFAULT 0")
        if "retire_reason" not in dcols:
            conn.exec_driver_sql("ALTER TABLE devices ADD COLUMN retire_reason VARCHAR(16)")
        if "session_epoch" not in cols("users"):
            conn.exec_driver_sql("ALTER TABLE users ADD COLUMN session_epoch INTEGER NOT NULL DEFAULT 0")
        node_cols = cols("nodes")
        if "role" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN role VARCHAR(16) NOT NULL DEFAULT 'exit'")
        if "status" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN status VARCHAR(16) NOT NULL DEFAULT 'ok'")
        if "pool_id" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN pool_id INTEGER")
        if "sync_state" not in node_cols:
            conn.exec_driver_sql(
                "ALTER TABLE nodes ADD COLUMN sync_state VARCHAR(16) NOT NULL DEFAULT 'pending'"
            )
        if "last_reconcile_at" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN last_reconcile_at DATETIME")
        if "priority" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN priority INTEGER NOT NULL DEFAULT 100")
        if "key_installed" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN key_installed BOOLEAN NOT NULL DEFAULT 0")
        # Background-job tracking for long node ops (provisioning / gate relay).
        if "job_state" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN job_state VARCHAR(16) NOT NULL DEFAULT 'idle'")
        if "job_kind" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN job_kind VARCHAR(32)")
        if "job_message" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN job_message TEXT NOT NULL DEFAULT ''")
        if "job_started_at" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN job_started_at DATETIME")
        if "job_finished_at" not in node_cols:
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN job_finished_at DATETIME")
        if "route_id" not in cols("devices"):
            conn.exec_driver_sql("ALTER TABLE devices ADD COLUMN route_id INTEGER")
        # users.role (Этап 2): roles admin|operator|client; carry over old is_admin.
        ucols = cols("users")
        if "role" not in ucols:
            conn.exec_driver_sql("ALTER TABLE users ADD COLUMN role VARCHAR(16) NOT NULL DEFAULT 'client'")
            if "is_admin" in ucols:
                conn.exec_driver_sql(
                    "UPDATE users SET role = CASE WHEN is_admin=1 THEN 'admin' ELSE 'client' END"
                )
        if "created_by" not in cols("users"):
            conn.exec_driver_sql("ALTER TABLE users ADD COLUMN created_by INTEGER")
        # Gate pools, per-protocol routes, client host/port per route, subscriptions.
        if "gate_pool_id" not in cols("nodes"):
            conn.exec_driver_sql("ALTER TABLE nodes ADD COLUMN gate_pool_id INTEGER")
        rcols = cols("routes")
        if "protocol" not in rcols:
            # '' = legacy route serving VLESS + AmneziaWG, which is what existing ones do.
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN protocol VARCHAR(16) NOT NULL DEFAULT ''")
        if "gate_pool_id" not in rcols:
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN gate_pool_id INTEGER")
        if "client_host" not in rcols:
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN client_host VARCHAR(255) NOT NULL DEFAULT ''")
        if "client_port" not in rcols:
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN client_port INTEGER")
        if "dns_provider_id" not in rcols:
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN dns_provider_id INTEGER")
        if "sub_token" not in cols("devices"):
            # SQLite can't ADD a UNIQUE column — add it, then the same unique index
            # create_all builds on a fresh DB (NULLs don't collide).
            conn.exec_driver_sql("ALTER TABLE devices ADD COLUMN sub_token VARCHAR(64)")
            conn.exec_driver_sql(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_devices_sub_token ON devices (sub_token)"
            )
        if "secret_enc" not in cols("issued_configs"):
            conn.exec_driver_sql("ALTER TABLE issued_configs ADD COLUMN secret_enc VARCHAR(512)")
        # VLESS transport + Reality masquerade per server pool. Existing pools keep
        # TCP+Vision (their issued configs say so); new pools get XHTTP.
        pcols = cols("exit_pools")
        if "vless_transport" not in pcols:
            conn.exec_driver_sql("ALTER TABLE exit_pools ADD COLUMN vless_transport VARCHAR(16) NOT NULL DEFAULT 'tcp'")
        if "xhttp_path" not in pcols:
            conn.exec_driver_sql("ALTER TABLE exit_pools ADD COLUMN xhttp_path VARCHAR(64) NOT NULL DEFAULT ''")
        if "reality_target" not in pcols:
            conn.exec_driver_sql("ALTER TABLE exit_pools ADD COLUMN reality_target VARCHAR(255) NOT NULL DEFAULT ''")
        if "reality_names_json" not in pcols:
            conn.exec_driver_sql("ALTER TABLE exit_pools ADD COLUMN reality_names_json TEXT NOT NULL DEFAULT '[]'")
        # Chain routes (gate → exit1 → exit2); `route_transits` comes from create_all.
        rcols = cols("routes")
        if "chain" not in rcols:
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN chain BOOLEAN NOT NULL DEFAULT 0")
        if "chain_pinned" not in rcols:
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN chain_pinned BOOLEAN NOT NULL DEFAULT 0")
        if "pin_gate_id" not in rcols:
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN pin_gate_id INTEGER")
        if "pin_transit_id" not in rcols:
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN pin_transit_id INTEGER")
        if "chain_port" not in cols("route_protocols"):
            conn.exec_driver_sql("ALTER TABLE route_protocols ADD COLUMN chain_port INTEGER")
        # An announcement may end by itself (the «before you delete» dialog posts one
        # for a few days).
        if "expires_at" not in cols("announcements"):
            conn.exec_driver_sql("ALTER TABLE announcements ADD COLUMN expires_at DATETIME")
        # Transit pools (gate pool → transit pool → server pool) and where a server
        # goes out to the internet.
        ncols = cols("nodes")
        for col, ddl in (("transit_pool_id", "INTEGER"),
                         ("transit_priority", "INTEGER NOT NULL DEFAULT 100"),
                         ("egress_ip", "VARCHAR(64) NOT NULL DEFAULT ''"),
                         ("egress_country", "VARCHAR(2) NOT NULL DEFAULT ''"),
                         ("egress_manual", "BOOLEAN NOT NULL DEFAULT 0"),
                         ("egress_checked_at", "DATETIME")):
            if col not in ncols:
                conn.exec_driver_sql(f"ALTER TABLE nodes ADD COLUMN {col} {ddl}")
        if "transit_pool_id" not in cols("routes"):
            conn.exec_driver_sql("ALTER TABLE routes ADD COLUMN transit_pool_id INTEGER")


def _migrate_chains() -> None:
    """One-time: chains used to list their exit1 servers per route (route_transits,
    routes.chain) and to take exactly one exit2 (the route's pool). Now a route goes
    through a TRANSIT POOL. Each old chain gets one: its exit1 servers become the
    members (in the old order), the route points at it; chains sharing an exit1 share
    the pool (a server is in one transit pool). The route's server pool, chain ports,
    client ports and pinning stay as they were, so client configs don't change."""
    with engine.begin() as conn:
        rows = conn.exec_driver_sql(
            "SELECT id, name FROM routes WHERE chain = 1 AND transit_pool_id IS NULL ORDER BY id").fetchall()
        for rid, rname in rows:
            links = conn.exec_driver_sql(
                "SELECT t.node_id, t.priority, n.transit_pool_id FROM route_transits t "
                "JOIN nodes n ON n.id = t.node_id WHERE t.route_id = ? ORDER BY t.priority, t.node_id",
                (rid,)).fetchall()
            pool_id = next((tp for _n, _p, tp in links if tp), None)
            if pool_id is None:
                base = name = f"transit-{rname}"
                k = 1
                while conn.exec_driver_sql("SELECT 1 FROM transit_pools WHERE name = ?", (name,)).fetchone():
                    k += 1
                    name = f"{base}-{k}"
                conn.exec_driver_sql("INSERT INTO transit_pools (name) VALUES (?)", (name,))
                pool_id = conn.exec_driver_sql("SELECT id FROM transit_pools WHERE name = ?", (name,)).fetchone()[0]
            for nid, prio, tp in links:
                if not tp:
                    conn.exec_driver_sql("UPDATE nodes SET transit_pool_id = ?, transit_priority = ? WHERE id = ?",
                                         (pool_id, prio or 100, nid))
            conn.exec_driver_sql("UPDATE routes SET transit_pool_id = ? WHERE id = ?", (pool_id, rid))


def _migrate_route_gates() -> None:
    """One-time: routes used to point at ONE gate node (`routes.gate_id`). Move each
    such gate into a gate pool (reusing the pool if the gate is already in one) and
    point the route at that pool. `gate_id` stays in old tables, unused."""
    with engine.begin() as conn:
        rcols = [r[1] for r in conn.exec_driver_sql("PRAGMA table_info(routes)")]
        if "gate_id" not in rcols:
            return  # fresh DB: never had single-gate routes
        rows = conn.exec_driver_sql(
            "SELECT r.id, r.gate_id, n.name, n.gate_pool_id FROM routes r "
            "JOIN nodes n ON n.id = r.gate_id "
            "WHERE r.gate_id IS NOT NULL AND r.gate_pool_id IS NULL"
        ).fetchall()
        for route_id, gate_id, gate_name, gate_pool_id in rows:
            if gate_pool_id is None:
                # The gate may have been pooled by an earlier row of this loop.
                gate_pool_id = conn.exec_driver_sql(
                    "SELECT gate_pool_id FROM nodes WHERE id = :g", {"g": gate_id}
                ).fetchone()[0]
            if gate_pool_id is None:
                name, n = gate_name, 1
                while conn.exec_driver_sql(
                    "SELECT 1 FROM gate_pools WHERE name = :n", {"n": name}
                ).fetchone():
                    n += 1
                    name = f"{gate_name}-{n}"
                conn.exec_driver_sql("INSERT INTO gate_pools (name) VALUES (:n)", {"n": name})
                gate_pool_id = conn.exec_driver_sql(
                    "SELECT id FROM gate_pools WHERE name = :n", {"n": name}
                ).fetchone()[0]
                conn.exec_driver_sql(
                    "UPDATE nodes SET gate_pool_id = :p WHERE id = :g", {"p": gate_pool_id, "g": gate_id}
                )
            conn.exec_driver_sql(
                "UPDATE routes SET gate_pool_id = :p WHERE id = :r", {"p": gate_pool_id, "r": route_id}
            )


def _migrate_route_protocols() -> None:
    """One-time per route: protocols moved from `routes.protocol` (one per route,
    '' = legacy VLESS + AmneziaWG) with one address per route into
    `route_protocols` (several per route, an address each). A legacy route gets
    VLESS and AWG with no own port (its configs carry the pool ports). Migrated
    routes are marked `protocol = '*'` (new routes are created with it)."""
    with engine.begin() as conn:
        rows = conn.exec_driver_sql(
            "SELECT id, protocol, client_host, client_port, dns_provider_id FROM routes "
            "WHERE protocol != '*'"
        ).fetchall()
        for rid, proto, host, port, dns_id in rows:
            protos = ["vless", "awg"] if not proto else [proto]
            for p in protos:
                conn.exec_driver_sql(
                    "INSERT INTO route_protocols (route_id, protocol, enabled, client_host, "
                    "client_port, dns_provider_id) VALUES (:r, :p, 1, :h, :port, :d)",
                    {"r": rid, "p": p, "h": host or "", "port": port if proto else None, "d": dns_id},
                )
            conn.exec_driver_sql("UPDATE routes SET protocol = '*' WHERE id = :r", {"r": rid})


def _reset_orphaned_jobs() -> None:
    """A node job left in `running` can't survive a panel restart — its worker
    thread is gone with the process — so flip any leftover `running` to `error` on
    startup, otherwise the «Парк» would show a spinner forever and block re-runs."""
    with engine.begin() as conn:
        row = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='nodes'"
        ).fetchone()
        if not row:
            return
        cols = [r[1] for r in conn.exec_driver_sql("PRAGMA table_info(nodes)")]
        if "job_state" not in cols:
            return
        conn.exec_driver_sql(
            "UPDATE nodes SET job_state='error', "
            "job_message='прервано перезапуском панели', "
            "job_finished_at=CURRENT_TIMESTAMP WHERE job_state='running'"
        )


def _seed_default_group() -> None:
    """One-time (Этап 2): put every existing client + every enabled route into a
    single «Общая» group so access carries over when groups are introduced. Guarded
    by a settings flag so it never re-creates the group after an admin removes it."""
    with engine.begin() as conn:
        def table_exists(name: str) -> bool:
            row = conn.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=:n", {"n": name}
            ).fetchone()
            return row is not None

        if not (table_exists("groups") and table_exists("settings")):
            return
        done = conn.exec_driver_sql("SELECT value FROM settings WHERE key='grp_seed_done'").fetchone()
        if done:
            return
        conn.exec_driver_sql("INSERT INTO groups (name) VALUES ('Общая')")
        gid = conn.exec_driver_sql("SELECT id FROM groups WHERE name='Общая'").fetchone()[0]
        for (uid,) in conn.exec_driver_sql("SELECT id FROM users WHERE role='client'").fetchall():
            conn.exec_driver_sql(
                "INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (:u, :g)",
                {"u": uid, "g": gid},
            )
        for (rid,) in conn.exec_driver_sql("SELECT id FROM routes WHERE enabled=1").fetchall():
            conn.exec_driver_sql(
                "INSERT OR IGNORE INTO route_groups (route_id, group_id) VALUES (:r, :g)",
                {"r": rid, "g": gid},
            )
        conn.exec_driver_sql("INSERT INTO settings (key, value) VALUES ('grp_seed_done', '1')")


def _migrate_announcement() -> None:
    """One-time: move the legacy single-banner Setting('announcement') into an
    Announcement row, then blank the setting so this runs exactly once."""
    with engine.begin() as conn:
        def table_exists(name: str) -> bool:
            return conn.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=:n", {"n": name}
            ).fetchone() is not None

        if not (table_exists("announcements") and table_exists("settings")):
            return
        row = conn.exec_driver_sql("SELECT value FROM settings WHERE key='announcement'").fetchone()
        if not row or not (row[0] or "").strip():
            return
        cnt = conn.exec_driver_sql("SELECT count(*) FROM announcements").fetchone()[0]
        if cnt == 0:
            conn.exec_driver_sql(
                "INSERT INTO announcements (text, active) VALUES (:t, 1)", {"t": row[0].strip()}
            )
        conn.exec_driver_sql("UPDATE settings SET value='' WHERE key='announcement'")
