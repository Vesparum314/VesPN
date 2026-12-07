"""Old schema (single gate per route) seeded like prod."""
from app import db as dbm, models as M, pool as P
from app.security import hash_password
dbm.init_db()
s = dbm.SessionLocal()
admin = M.User(username="admin", password_hash=hash_password("Adm1nPass9"), role=M.ROLE_ADMIN)
cli = M.User(username="ivan", password_hash=hash_password("Cl1entPass9"), role=M.ROLE_CLIENT)
s.add_all([admin, cli]); s.commit()
pool = P.create_pool(s, "rucloud-1")
gate = M.Node(name="gate1-ru", public_host="195.0.2.10", ssh_host="195.0.2.10", role=M.ROLE_GATE)
spare = M.Node(name="gate2-ru", public_host="195.0.2.11", ssh_host="195.0.2.11", role=M.ROLE_GATE)
e1 = M.Node(name="exit1-fi", public_host="203.0.113.1", ssh_host="203.0.113.1", role=M.ROLE_EXIT, pool_id=pool.id, sync_state=M.SYNC_SYNCED, xui_path="p")
e2 = M.Node(name="exit2-dk", public_host="203.0.113.2", ssh_host="203.0.113.2", role=M.ROLE_EXIT, pool_id=pool.id, sync_state=M.SYNC_SYNCED, xui_path="p")
s.add_all([gate, spare, e1, e2]); s.commit()
r = M.Route(name="rucloud-1", gate_id=gate.id, pool_id=pool.id)
s.add(r); s.commit()
g = s.query(M.Group).filter_by(name="Общая").first() or M.Group(name="Общая"); g.users = [cli]; g.routes = [r]; s.add(g); s.commit()
d1 = M.Device(user_id=cli.id, name="Телефон", protocol=M.PROTO_VLESS, route_id=r.id)
d2 = M.Device(user_id=cli.id, name="Ноут", protocol=M.PROTO_AWG, route_id=r.id)
s.add_all([d1, d2]); s.commit()
s.add(M.IssuedConfig(device_id=d1.id, pool_id=pool.id, route_id=r.id, protocol="vless",
                     identifier="ivan-telefon", uuid="u-1", sub_id="s1", payload="vless://u-1@195.0.2.10:17771#x"))
s.commit()
print("old DB seeded: routes", s.query(M.Route).count(), "nodes", s.query(M.Node).count())
