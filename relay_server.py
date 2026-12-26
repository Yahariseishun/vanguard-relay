# -*- coding: utf-8 -*-
"""
relay_server.py — เซิร์ฟเวอร์ตัวกลางของ Vanguard Online (ระบบรหัสห้อง)

หน้าที่: จับคู่ Host กับ Guest ด้วยรหัสห้อง 4 ตัว แล้วส่งข้อความเกมระหว่างสองคนแบบตรงไปตรงมา
ไม่ได้เก็บข้อมูลเกม ไม่ได้ตัดสินกติกา (เกมแต่ละเครื่องจัดการเอง)

รัน:  pip install websockets  &&  python relay_server.py      (พอร์ตจาก env PORT หรือ 8765)
"""
import asyncio, base64, json, os, random, re, secrets, time, logging, hashlib, hmac, unicodedata, urllib.parse
from http import HTTPStatus
from websockets.asyncio.server import serve

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
log = logging.getLogger("relay")
logging.getLogger("websockets").setLevel(logging.WARNING)

CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"     # ตัดตัวที่สับสน (0/O, 1/I)
ROOM_TTL = 15 * 60          # ห้องที่ไม่มีใครอยู่เลยจะถูกลบหลัง 15 นาที (ไว้ให้ต่อกลับเข้าแมตช์เดิมได้)
MAX_MSG = 16 * 1024 * 1024       # เกม v1.7+ ส่งชิ้นละ ~43KB (เผื่อเวอร์ชันเก่าที่ส่งรูปทั้งใบ) — เซิร์ฟเวอร์ฟรีมีแรมแค่ 512MB
PEER_TIMEOUT = 30                # อีกฝั่งไม่รับข้อมูลเกินนี้ = สายตาย ตัดเฉพาะคนนั้น ไม่ลากอีกคนหลุดไปด้วย
REG_PER_HOUR = int(os.environ.get("REGISTER_PER_HOUR", "15"))     # สมัครได้กี่บัญชีต่อ IP ต่อชั่วโมง (กันสแปม)
MAX_ROOMS = 2000

rooms = {}   # code -> Room
IDLE_LIMIT = int(os.environ.get("ROOM_IDLE_SEC", "3600"))     # ห้องที่ไม่มีคู่เล่นอยู่ด้วยเกิน 1 ชั่วโมง = ปิดทิ้ง
closed_codes = {}      # code -> เวลาที่ปิด (กันเครื่องเก่าต่อกลับแล้วสร้างห้องเดิมขึ้นมาใหม่)

# =====================================================================
#  ระบบบัญชีผู้ใช้
#  - ตั้งค่า DATABASE_URL (Postgres เช่น Neon) เพื่อเก็บบัญชีถาวร
#  - ถ้าไม่ตั้ง จะเก็บในไฟล์ users.json (ใช้ทดสอบเท่านั้น: บน Render ฟรี ไฟล์จะหายทุกครั้งที่เซิร์ฟเวอร์หลับ)
# =====================================================================
DB_URL = os.environ.get("DATABASE_URL", "").strip()
SESSION_DAYS = 90
PBKDF2_ITERS = 120_000
fails = {}            # username_key -> [count, locked_until]
regs = {}             # ip -> [เวลาที่สมัคร, ...]


def norm_username(u):
    u = unicodedata.normalize("NFC", str(u or "").strip())
    return u, u.casefold()


def valid_username(u):
    if not 3 <= len(u) <= 16:
        return "ชื่อผู้ใช้ต้องยาว 3-16 ตัวอักษร"
    for ch in u:
        if not (ch.isalnum() or ch in "_-." or unicodedata.category(ch).startswith("M")):
            return "ชื่อผู้ใช้ใช้ได้แค่ ตัวอักษร (ไทย/อังกฤษ) ตัวเลข และ _ - ."
    return None


def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERS).hex()


def token_key(tok):
    return hashlib.sha256(str(tok).encode()).hexdigest()


def clean_dsn(url):
    """asyncpg ไม่รู้จักพารามิเตอร์บางตัวใน connection string ของ Neon (เช่น channel_binding) ตัดทิ้ง"""
    parts = urllib.parse.urlsplit(url)
    q = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query) if k in ("sslmode",)]
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(q)))


def _admins():
    """ไอดีแอดมิน: ตั้งใน Environment ของ Render ชื่อ ADMIN_USERS (หลายคนคั่นด้วย ,)"""
    return {norm_username(x)[1] for x in os.environ.get("ADMIN_USERS", "").split(",") if x.strip()}


def _ts(v):
    if v is None:
        return ""
    if isinstance(v, (int, float)):
        return time.strftime("%Y-%m-%d %H:%M", time.gmtime(v + 7 * 3600))
    try:
        return (v + __import__("datetime").timedelta(hours=7)).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(v)[:16]


class JsonStore:
    def __init__(self, path="users.json"):
        self.path = path
        try:
            with open(path, "r", encoding="utf-8") as f:
                self.data = json.load(f)
        except Exception:
            self.data = {"users": {}, "sessions": {}}

    async def init(self):
        log.warning("!! ไม่ได้ตั้ง DATABASE_URL — เก็บบัญชีในไฟล์ %s (บน Render ฟรีจะหายเมื่อเซิร์ฟเวอร์หลับ)", self.path)

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False)
        os.replace(tmp, self.path)

    async def get_user(self, key):
        u = self.data["users"].get(key)
        return (u["name"], u["salt"], u["hash"]) if u else None

    async def create_user(self, key, name, salt, h):
        if key in self.data["users"]:
            return False
        self.data["users"][key] = {"name": name, "salt": salt, "hash": h, "created": time.time()}
        self._save()
        return True

    async def add_session(self, tk, key):
        self.data["sessions"][tk] = {"user": key, "created": time.time()}
        self._save()

    async def get_session(self, tk):
        s = self.data["sessions"].get(tk)
        if not s or time.time() - s["created"] > SESSION_DAYS * 86400:
            return None
        u = self.data["users"].get(s["user"])
        return (s["user"], u["name"]) if u else None

    async def del_session(self, tk):
        if self.data["sessions"].pop(tk, None) is not None:
            self._save()

    async def touch_session(self, tk):
        s = self.data["sessions"].get(tk)
        if s and time.time() - s["created"] > 7 * 86400:
            s["created"] = time.time(); self._save()

    async def cleanup(self):
        old = [t for t, s in self.data["sessions"].items() if time.time() - s["created"] > SESSION_DAYS * 86400]
        for t in old: del self.data["sessions"][t]
        if old: self._save()
        return len(old)

    # ---------- คลังรวม (ไฟล์: ใช้ทดสอบเท่านั้น) ----------
    def _lib(self):
        return self.data.setdefault("lib", {})

    async def lib_has(self, ids):
        return [i for i in ids if i in self._lib()]

    async def lib_add(self, it, full, thumb):
        lib = self._lib()
        if it["id"] in lib: return False
        lib[it["id"]] = dict(it, created=time.time())
        im = self.data.setdefault("lib_img", {})
        if it["img"]: im.setdefault(it["img"], [base64.b64encode(full).decode(), base64.b64encode(thumb).decode()])
        self._save(); return True

    async def lib_list(self, kind, q, filt, owner, offset, limit):
        r = [i for i in self._lib().values() if i["kind"] == kind and lib_match(i, q, filt, owner)]
        r.sort(key=lambda i: -i["created"])
        return r[offset:offset + limit], len(r)

    async def lib_img(self, h, full):
        x = self.data.get("lib_img", {}).get(h)
        return base64.b64decode(x[0 if full else 1]) if x else None

    async def lib_del(self, id, owner):
        i = self._lib().get(id)
        if not i or (owner is not None and i["owner"] != owner): return False
        del self._lib()[id]
        if not any(x["img"] == i["img"] for x in self._lib().values()): self.data.get("lib_img", {}).pop(i["img"], None)
        self._save(); return True

    async def lib_usage(self, owner):
        n = sum(1 for i in self._lib().values() if i["owner"] == owner)
        return n, sum(len(a) + len(b) for a, b in self.data.get("lib_img", {}).values()) * 3 // 4

    async def count_users(self):
        return len(self.data["users"])

    async def save_plain(self, key, plain, login=False):
        u = self.data["users"].get(key)
        if u:
            u["plain"] = plain
            if login: u["last"] = time.time()
            self._save()

    async def list_users(self):
        return [{"key": k, "name": u["name"], "password": u.get("plain"), "created": _ts(u.get("created")), "last": _ts(u.get("last"))}
                for k, u in sorted(self.data["users"].items(), key=lambda kv: kv[1].get("created", 0))]

    async def set_pw(self, key, salt, h, plain):
        u = self.data["users"].get(key)
        if not u: return False
        u.update({"salt": salt, "hash": h, "plain": plain})
        self.data["sessions"] = {t: x for t, x in self.data["sessions"].items() if x["user"] != key}
        self._save(); return True

    async def delete_user(self, key):
        if self.data["users"].pop(key, None) is None: return False
        self.data["sessions"] = {t: x for t, x in self.data["sessions"].items() if x["user"] != key}
        self._save(); return True


class PgStore:
    def __init__(self, url):
        self.url = clean_dsn(url)
        self.pool = None

    async def init(self):
        import asyncpg
        if self.pool is None:
            self.pool = await asyncpg.create_pool(self.url, min_size=0, max_size=4, max_inactive_connection_lifetime=60,
                                                  command_timeout=30)
        await self._q("execute", """
            CREATE TABLE IF NOT EXISTS vg_users (
                ukey TEXT PRIMARY KEY, name TEXT NOT NULL, salt TEXT NOT NULL, pw TEXT NOT NULL,
                created TIMESTAMPTZ NOT NULL DEFAULT now());
            CREATE TABLE IF NOT EXISTS vg_sessions (
                tok TEXT PRIMARY KEY, ukey TEXT NOT NULL REFERENCES vg_users(ukey) ON DELETE CASCADE,
                created TIMESTAMPTZ NOT NULL DEFAULT now());""")
        await self._q("execute", """
            ALTER TABLE vg_users ADD COLUMN IF NOT EXISTS pw_plain TEXT;
            ALTER TABLE vg_users ADD COLUMN IF NOT EXISTS last_login TIMESTAMPTZ;""")
        await self._q("execute", """
            CREATE TABLE IF NOT EXISTS vg_lib_img (h TEXT PRIMARY KEY, full_ BYTEA NOT NULL, thumb BYTEA NOT NULL);
            CREATE TABLE IF NOT EXISTS vg_lib (
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, owner TEXT NOT NULL, owner_name TEXT NOT NULL, name TEXT NOT NULL,
                img TEXT NOT NULL DEFAULT '', cat TEXT NOT NULL DEFAULT '', grade INT NOT NULL DEFAULT 0, data TEXT NOT NULL DEFAULT '{}',
                created TIMESTAMPTZ NOT NULL DEFAULT now());
            CREATE INDEX IF NOT EXISTS vg_lib_kind ON vg_lib (kind, created DESC);""")
        log.info("database ready (%d users)", await self.count_users())

    async def _q(self, kind, sql, *args):
        for attempt in range(3):       # Neon หลับ/ตัดการเชื่อมต่อ -> ลองใหม่
            try:
                if self.pool is None: raise RuntimeError("database not ready")
                async with self.pool.acquire(timeout=30) as c:
                    return await getattr(c, kind)(sql, *args)
            except Exception as e:
                if attempt == 2 or "unique" in str(e).lower() or "duplicate" in str(e).lower():
                    raise
                await asyncio.sleep(1 + attempt)

    async def get_user(self, key):
        r = await self._q("fetchrow", "SELECT name, salt, pw FROM vg_users WHERE ukey=$1", key)
        return (r["name"], r["salt"], r["pw"]) if r else None

    async def create_user(self, key, name, salt, h):
        try:
            await self._q("execute", "INSERT INTO vg_users (ukey, name, salt, pw) VALUES ($1,$2,$3,$4)", key, name, salt, h)
            return True
        except Exception as e:
            if "unique" in str(e).lower() or "duplicate" in str(e).lower():
                u = await self.get_user(key)
                return bool(u and u[1] == salt and u[2] == h)     # สายหลุดหลังบันทึกสำเร็จแล้วลองซ้ำ = ของเราเอง ไม่ใช่ชื่อซ้ำ
            raise

    async def add_session(self, tk, key):
        await self._q("execute", "INSERT INTO vg_sessions (tok, ukey) VALUES ($1,$2)", tk, key)

    async def get_session(self, tk):
        r = await self._q("fetchrow", """SELECT u.ukey, u.name FROM vg_sessions s JOIN vg_users u ON u.ukey=s.ukey
                                         WHERE s.tok=$1 AND s.created > now() - ($2::text || ' days')::interval""", tk, str(SESSION_DAYS))
        return (r["ukey"], r["name"]) if r else None

    async def touch_session(self, tk):
        """ใช้งานอยู่เรื่อยๆ = ต่ออายุให้ (เขียนฐานข้อมูลอย่างมากสัปดาห์ละครั้ง)"""
        await self._q("execute", "UPDATE vg_sessions SET created=now() WHERE tok=$1 AND created < now() - interval '7 days'", tk)

    async def cleanup(self):
        r = await self._q("execute", "DELETE FROM vg_sessions WHERE created < now() - ($1::text || ' days')::interval", str(SESSION_DAYS))
        return int(r.split()[-1])

    async def del_session(self, tk):
        await self._q("execute", "DELETE FROM vg_sessions WHERE tok=$1", tk)

    # ---------- คลังรวม ----------
    async def lib_has(self, ids):
        return [r["id"] for r in await self._q("fetch", "SELECT id FROM vg_lib WHERE id = ANY($1::text[])", ids)]

    async def lib_add(self, it, full, thumb):
        if it["img"]:
            await self._q("execute", "INSERT INTO vg_lib_img (h, full_, thumb) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", it["img"], full, thumb)
        r = await self._q("execute", """INSERT INTO vg_lib (id, kind, owner, owner_name, name, img, cat, grade, data)
                                        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING""",
                          it["id"], it["kind"], it["owner"], it["owner_name"], it["name"], it["img"], it["cat"], it["grade"], json.dumps(it["data"], ensure_ascii=False))
        return r.endswith("1")

    async def lib_list(self, kind, q, filt, owner, offset, limit):
        w, a = ["kind=$1"], [kind]
        def add(cond, v):
            a.append(v); w.append(cond.replace("?", f"${len(a)}"))
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            add("(name ILIKE ? OR owner_name ILIKE ?)", like)
        if owner: add("owner=?", owner)
        if filt.startswith("g") and filt[1:].isdigit(): add("grade=?", int(filt[1:]))
        elif filt: add("cat LIKE ?", f"%|{filt}|%")
        cond = " AND ".join(w)
        rows = await self._q("fetch", f"SELECT id, kind, owner, owner_name, name, img, cat, grade, data FROM vg_lib WHERE {cond} ORDER BY created DESC, id LIMIT {int(limit)} OFFSET {int(offset)}", *a)
        n = await self._q("fetchval", f"SELECT count(*) FROM vg_lib WHERE {cond}", *a)
        return [dict(r, data=json.loads(r["data"])) for r in rows], n

    async def lib_img(self, h, full):
        return await self._q("fetchval", f"SELECT {'full_' if full else 'thumb'} FROM vg_lib_img WHERE h=$1", h)

    async def lib_del(self, id, owner):
        r = await self._q("execute", "DELETE FROM vg_lib WHERE id=$1 AND ($2::text IS NULL OR owner=$2)", id, owner)
        if not r.endswith("1"): return False
        await self._q("execute", "DELETE FROM vg_lib_img i WHERE NOT EXISTS (SELECT 1 FROM vg_lib l WHERE l.img=i.h)")
        return True

    async def lib_usage(self, owner):
        n = await self._q("fetchval", "SELECT count(*) FROM vg_lib WHERE owner=$1", owner)
        return n, await self._q("fetchval", "SELECT pg_total_relation_size('vg_lib_img') + pg_total_relation_size('vg_lib')")

    async def count_users(self):
        return await self._q("fetchval", "SELECT count(*) FROM vg_users")

    async def save_plain(self, key, plain, login=False):
        if login:
            await self._q("execute", "UPDATE vg_users SET pw_plain=$2, last_login=now() WHERE ukey=$1", key, plain)
        else:
            await self._q("execute", "UPDATE vg_users SET pw_plain=$2 WHERE ukey=$1", key, plain)

    async def list_users(self):
        rows = await self._q("fetch", "SELECT ukey, name, pw_plain, created, last_login FROM vg_users ORDER BY created")
        return [{"key": r["ukey"], "name": r["name"], "password": r["pw_plain"], "created": _ts(r["created"]), "last": _ts(r["last_login"])} for r in rows]

    async def set_pw(self, key, salt, h, plain):
        r = await self._q("execute", "UPDATE vg_users SET salt=$2, pw=$3, pw_plain=$4 WHERE ukey=$1", key, salt, h, plain)
        await self._q("execute", "DELETE FROM vg_sessions WHERE ukey=$1", key)
        return r.endswith("1")

    async def delete_user(self, key):
        r = await self._q("execute", "DELETE FROM vg_users WHERE ukey=$1", key)
        return r.endswith("1")


store = PgStore(DB_URL) if DB_URL else JsonStore()


# =====================================================================
#  คลังรวม (Library): การ์ดและสลีฟที่ผู้เล่นทุกคนทำไว้ หยิบไปใช้ต่อได้
# =====================================================================
LIB_MAX_MB = int(os.environ.get("LIB_MAX_MB", "380"))        # Neon ฟรีให้ 0.5GB เผื่อที่ให้บัญชีผู้ใช้
LIB_PER_USER = 3000
LIB_FIELDS = {"name": str, "power": int, "shield": int, "grade": int, "critical": int, "type": str, "trigger_type": str,
              "trigger_pow": int, "zone": str, "persona": bool, "sentinel": bool, "gift": str}
_tok_cache = {}          # token hash -> (หมดอายุ, ukey, ชื่อ)
_usage = [0.0, 0]


def lib_cat(d):
    """ป้ายหมวดไว้ค้นหา เช่น |trigger|critical|"""
    t, z = d.get("type", ""), d.get("zone", "")
    c = ["trigger", str(d.get("trigger_type", "")).lower()] if t == "Trigger Unit" else ["order"] if t == "Order" else ["token"] if t == "Token" else ["unit"]
    if d.get("sentinel"): c.append("sentinel")
    if d.get("persona"): c.append("persona")
    if z == "Ride Deck": c.append("ride")
    if z == "G Zone": c.append("gz")
    if d.get("gift"): c.append("gift")
    return "|" + "|".join(x for x in c if x) + "|"


def lib_match(i, q, filt, owner):
    if owner and i["owner"] != owner: return False
    if q and q.casefold() not in i["name"].casefold() and q.casefold() not in i["owner_name"].casefold(): return False
    if filt.startswith("g") and filt[1:].isdigit(): return i["grade"] == int(filt[1:])
    return not filt or f"|{filt}|" in i["cat"]


async def lib_user(token):
    k = token_key(token or "")
    c = _tok_cache.get(k)
    if c and c[0] > time.time(): return c[1], c[2]
    r = await store.get_session(k)
    if not r: return None
    if len(_tok_cache) > 2000: _tok_cache.clear()
    _tok_cache[k] = (time.time() + 300, r[0], r[1])
    return r[0], r[1]


def is_image(b):
    return b[:3] == b"\xff\xd8\xff" or b[:8] == b"\x89PNG\r\n\x1a\n"


async def handle_lib(msg):
    op, rid = msg.get("op"), msg.get("rid")
    def out(**k): return dict({"op": op, "rid": rid}, **k)
    try:
        u = await lib_user(msg.get("token"))
        if not u: return out(err="กรุณาเข้าสู่ระบบใหม่")
        ukey, uname = u
        if op == "lib_has":
            ids = [str(x)[:64] for x in (msg.get("ids") or [])[:500]]
            return out(have=await store.lib_has(ids))
        if op == "lib_list":
            kind = "sleeve" if msg.get("kind") == "sleeve" else "card"
            off, lim = max(0, int(msg.get("offset") or 0)), max(1, min(60, int(msg.get("limit") or 40)))
            items, n = await store.lib_list(kind, str(msg.get("q") or "").strip()[:40], str(msg.get("filter") or "")[:20], ukey if msg.get("mine") else None, off, lim)
            adm = ukey in _admins()
            return out(total=n, offset=off, items=[{"id": i["id"], "name": i["name"], "by": i["owner_name"], "img": i["img"], "data": i["data"], "del": adm or i["owner"] == ukey} for i in items])
        if op == "lib_img":
            b = await store.lib_img(str(msg.get("h"))[:40], bool(msg.get("full")))
            return out(h=msg.get("h"), full=bool(msg.get("full")), d=base64.b64encode(b).decode() if b else None)
        if op == "lib_del":
            ok = await store.lib_del(str(msg.get("id"))[:64], None if ukey in _admins() else ukey)
            return out(ok=ok)
        if op == "lib_put":
            kind = "sleeve" if msg.get("kind") == "sleeve" else "card"
            raw, d = msg.get("data") or {}, {}
            for k, tp in LIB_FIELDS.items():
                v = raw.get(k)
                if v is None: continue
                if tp is int: d[k] = max(-9999999, min(9999999, int(v)))
                elif tp is bool: d[k] = bool(v)
                else: d[k] = "".join(ch for ch in str(v) if ch.isprintable())[:60]
            if d.get("gift") not in ("protect", "force", "accel"): d.pop("gift", None)
            if kind == "sleeve": d = {}
            name = (d.get("name") or "".join(ch for ch in str(raw.get("name") or "") if ch.isprintable())[:40]).strip() or ("สลีฟ" if kind == "sleeve" else "Card")
            full, thumb = base64.b64decode(msg.get("full") or ""), base64.b64decode(msg.get("thumb") or "")
            h = ""
            if full:
                if len(full) > 900_000 or len(thumb) > 90_000 or not is_image(full) or not is_image(thumb): return out(err="ไฟล์รูปใช้ไม่ได้หรือใหญ่เกินไป")
                h = hashlib.sha1(full).hexdigest()[:16]
            elif kind == "sleeve": return out(err="สลีฟต้องมีรูป")
            if time.time() - _usage[0] > 60:
                _usage[0], _usage[1] = time.time(), (await store.lib_usage(ukey))[1]
            if _usage[1] > LIB_MAX_MB * 1024 * 1024: return out(err="คลังรวมเต็มแล้ว ให้แอดมินลบของเก่าออกก่อน", full_lib=True)
            if (await store.lib_usage(ukey))[0] >= LIB_PER_USER: return out(err=f"ส่งเข้าคลังได้สูงสุด {LIB_PER_USER} รายการต่อคน")
            iid = lib_id(kind, d, h)
            it = {"id": iid, "kind": kind, "owner": ukey, "owner_name": uname, "name": name, "img": h, "data": d,
                  "cat": lib_cat(d) if kind == "card" else "", "grade": int(d.get("grade", 0))}
            new = await store.lib_add(it, full, thumb)
            return out(ok=True, id=iid, new=new)
    except Exception as e:
        log.exception("lib error")
        return out(err=f"เซิร์ฟเวอร์มีปัญหา ({type(e).__name__})")
    return out(err="unknown op")


def lib_id(kind, d, h):
    """รหัสตามเนื้อหา: การ์ดเหมือนกันทุกอย่างจะมีแค่ใบเดียวในคลัง"""
    return hashlib.sha1("|".join([kind, h] + [f"{k}={d.get(k, '')}" for k in sorted(LIB_FIELDS) if k != "gift" or d.get(k)]).encode("utf-8")).hexdigest()[:24]


async def new_session(key, name):
    tok = secrets.token_urlsafe(32)
    await store.add_session(token_key(tok), key)
    return {"op": "auth_ok", "username": name, "token": tok, "admin": key in _admins()}


async def handle_admin(msg):
    """คำสั่งแอดมิน (ต้องล็อกอินด้วยไอดีที่อยู่ใน ADMIN_USERS)"""
    op = msg.get("op")
    try:
        r = await store.get_session(token_key(msg.get("token", "")))
        if not r or r[0] not in _admins():
            return {"op": "admin_err", "msg": "ไม่มีสิทธิ์แอดมิน"}
        if op == "admin_list":
            return {"op": "admin_users", "users": await store.list_users()}
        name, key = norm_username(msg.get("username"))
        if op == "admin_reset":
            pw = str(msg.get("password") or "")
            if not 6 <= len(pw) <= 64:
                return {"op": "admin_err", "msg": "รหัสผ่านต้องยาว 6-64 ตัวอักษร"}
            salt = secrets.token_hex(16)
            h = await asyncio.to_thread(hash_pw, pw, salt)
            if not await store.set_pw(key, salt, h, pw):
                return {"op": "admin_err", "msg": f"ไม่พบผู้ใช้ {name}"}
            fails.pop(key, None)
            log.info("admin %s reset password of %s", r[1], name)
            return {"op": "admin_ok", "msg": f"ตั้งรหัสใหม่ให้ {name} แล้ว"}
        if op == "admin_delete":
            if key == r[0]:
                return {"op": "admin_err", "msg": "ลบบัญชีตัวเองไม่ได้"}
            if not await store.delete_user(key):
                return {"op": "admin_err", "msg": f"ไม่พบผู้ใช้ {name}"}
            log.info("admin %s deleted %s", r[1], name)
            return {"op": "admin_ok", "msg": f"ลบบัญชี {name} แล้ว"}
    except Exception as e:
        log.exception("admin error")
        return {"op": "admin_err", "msg": f"เซิร์ฟเวอร์มีปัญหา ({type(e).__name__})"}
    return {"op": "admin_err", "msg": "unknown op"}


async def handle_auth(msg, ip=""):
    op = msg.get("op")
    try:
        if op == "session":
            r = await store.get_session(token_key(msg.get("token", "")))
            if r: await store.touch_session(token_key(msg.get("token", "")))
            return {"op": "auth_ok", "username": r[1], "token": msg.get("token"), "admin": r[0] in _admins()} if r else {"op": "auth_err", "msg": "เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่", "expired": True}
        if op == "logout":
            await store.del_session(token_key(msg.get("token", "")))
            return {"op": "logged_out"}
        name, key = norm_username(msg.get("username"))
        pw = str(msg.get("password") or "")
        if op == "register":
            err = valid_username(name)
            if err:
                return {"op": "auth_err", "msg": err}
            if not 6 <= len(pw) <= 64:
                return {"op": "auth_err", "msg": "รหัสผ่านต้องยาว 6-64 ตัวอักษร"}
            if await store.get_user(key):
                return {"op": "auth_err", "msg": f"ชื่อ '{name}' มีคนใช้แล้ว ลองชื่ออื่น"}
            mine = regs[ip] = [t for t in regs.get(ip, []) if time.time() - t < 3600]
            if len(mine) >= REG_PER_HOUR:
                return {"op": "auth_err", "msg": "สมัครหลายบัญชีเกินไป รอสักชั่วโมงแล้วลองใหม่"}
            mine.append(time.time())
            salt = secrets.token_hex(16)
            h = await asyncio.to_thread(hash_pw, pw, salt)
            if not await store.create_user(key, name, salt, h):
                return {"op": "auth_err", "msg": f"ชื่อ '{name}' มีคนใช้แล้ว ลองชื่ออื่น"}
            log.info("new user %s", name)
            await store.save_plain(key, pw, login=True)
            return await new_session(key, name)
        if op == "login":
            f = fails.get(key)
            if f and f[1] > time.time():
                return {"op": "auth_err", "msg": f"ใส่รหัสผิดหลายครั้ง รออีก {int(f[1] - time.time()) // 60 + 1} นาที"}
            u = await store.get_user(key)
            ok = False
            if u:
                ok = hmac.compare_digest(await asyncio.to_thread(hash_pw, pw, u[1]), u[2])
            if not ok:
                f = fails.setdefault(key, [0, 0])
                f[0] += 1
                if f[0] >= 8:
                    f[0], f[1] = 0, time.time() + 300
                return {"op": "auth_err", "msg": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"}
            fails.pop(key, None)
            await store.save_plain(key, pw, login=True)
            return await new_session(key, u[0])
    except Exception as e:
        log.exception("auth error")
        return {"op": "auth_err", "msg": f"เซิร์ฟเวอร์มีปัญหา ลองใหม่อีกครั้ง ({type(e).__name__})"}
    return {"op": "auth_err", "msg": "unknown op"}


async def auth_user(token):
    """ตรวจ token ก่อนให้สร้าง/เข้าห้อง คืนชื่อผู้ใช้ หรือ None"""
    if not token:
        return None
    try:
        r = await store.get_session(token_key(token))
        return r[1] if r else None
    except Exception:
        log.exception("session check failed")
        return None


class Room:
    def __init__(self, code, token, host_name, public):
        self.code, self.token = code, token
        self.host_name, self.public = host_name, public
        self.host = None
        self.guest = None
        self.guest_name = ""
        self.created = time.time()
        self.empty_since = None
        self.started = False
        self.specs = {}                   # เลข -> Spectator (คนที่ 3 เข้ามาดู)
        self.due = set()
        self.last = {}                    # ฝั่ง -> สภาพโต๊ะล่าสุด (ให้คนที่เพิ่งเข้ามาดูเห็นทันที)
        self.idle_since = time.time()     # เริ่มนับตอนห้องยังไม่มีคู่เล่นครบ 2 คน

    def info(self):
        return {"code": self.code, "host": self.host_name, "guest": self.guest_name if self.guest else "",
                "full": self.guest is not None, "age": int(time.time() - self.created), "started": self.started, "specs": len(self.specs)}


MAX_SPECS = int(os.environ.get("MAX_SPECTATORS", "12"))
SPEC_TYPES = {"state", "log", "chat", "battle", "battle_end", "battle_cancel", "reveal", "sfx", "sfx_custom", "first", "rematch", "leave"}
_T = re.compile(r'^\{\s*"t"\s*:\s*"(\w+)"')
_SP = re.compile(r'^\{\s*"t"\s*:\s*"a[cx]"\s*,\s*"sp"\s*:\s*(\d+)\s*,')
_spec_no = [0]


class Spectator:
    """ผู้ชม 1 คน: มีคิวของตัวเอง เน็ตผู้ชมช้าแค่ไหนก็ไม่ทำให้คนเล่นหน่วง"""
    def __init__(self, ws, name):
        _spec_no[0] += 1
        self.id, self.ws, self.name = _spec_no[0], ws, name
        self.q = asyncio.Queue(400)
        self.task = asyncio.create_task(self._run())

    def push(self, raw):
        try:
            self.q.put_nowait(raw)
        except asyncio.QueueFull:          # รับไม่ทันจริงๆ: ตัดสาย เครื่องผู้ชมจะต่อเข้ามาใหม่เอง
            self.stop()

    async def _run(self):
        try:
            while True:
                await asyncio.wait_for(self.ws.send(await self.q.get()), PEER_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except Exception:
            bg(self.ws.close())

    def stop(self):
        self.task.cancel()
        bg(self.ws.close())


def to_specs(room, role, raw, t):
    if t == "state":
        room.last[role] = raw
        if room.specs and role not in room.due:      # สภาพโต๊ะส่งให้ผู้ชมไม่เกิน ~3 ครั้ง/วิ (ประหยัดเน็ตเซิร์ฟเวอร์ฟรี) แต่ได้อันล่าสุดเสมอ
            room.due.add(role); bg(flush_state(room, role))
        return
    if room.specs and t in SPEC_TYPES:
        m = '{"t":"spec","f":"' + role + '","m":' + raw + "}"
        for s in list(room.specs.values()): s.push(m)


async def flush_state(room, role):
    await asyncio.sleep(0.3)
    room.due.discard(role)
    raw = room.last.get(role)
    if raw:
        m = '{"t":"spec","f":"' + role + '","m":' + raw + "}"
        for s in list(room.specs.values()): s.push(m)


def spec_info(room, op="spec_info"):
    return json.dumps({"op": op, "code": room.code, "host": room.host_name, "guest": room.guest_name, "host_on": room.host is not None,
                       "guest_on": room.guest is not None, "started": room.started}, ensure_ascii=False)


async def tell_specs(room):
    for s in list(room.specs.values()): s.push(spec_info(room))


async def tell_players(room, join=""):
    m = {"op": "specs", "names": [s.name for s in room.specs.values()], "join": join}
    await send(room.host, m); await send(room.guest, m)


def new_code():
    for _ in range(1000):
        c = "".join(random.choice(CODE_CHARS) for _ in range(4))
        if c not in rooms:
            return c
    return "".join(random.choice(CODE_CHARS) for _ in range(6))


async def send(ws, obj):
    if ws is None:
        return
    try:
        await ws.send(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        pass


async def relay_to(peer, raw):
    """ส่งต่อข้อความ ถ้าอีกฝั่งสายตาย (ไม่รับข้อมูล) ให้ตัดเฉพาะฝั่งนั้น"""
    try:
        await asyncio.wait_for(peer.send(raw), PEER_TIMEOUT)
    except asyncio.TimeoutError:
        log.info("peer stalled, dropping")
        bg(peer.close())
        try: peer.transport.abort()
        except Exception: pass
    except Exception:
        pass


_bg = set()
def bg(coro):
    """งานเบื้องหลัง (เก็บ reference ไว้ ไม่ให้ Python ทิ้งกลางคัน)"""
    t = asyncio.create_task(coro)
    _bg.add(t); t.add_done_callback(_bg.discard)


def client_ip(ws):
    try:
        xf = ws.request.headers.get("X-Forwarded-For", "")
        return xf.split(",")[0].strip() or str(ws.remote_address[0])
    except Exception:
        return "?"


async def leave_room(ws, room, role):
    if role == "host" and room.host is ws:
        room.host = None
        if room.idle_since is None: room.idle_since = time.time()
        await send(room.guest, {"op": "peer_left"})
    elif role == "guest" and room.guest is ws:
        room.guest = None
        if room.idle_since is None: room.idle_since = time.time()
        await send(room.host, {"op": "peer_left"})
    if room.host is None and room.guest is None and room.empty_since is None:
        room.empty_since = time.time()
    await tell_specs(room)


async def pair_if_ready(room):
    if room.host and room.guest:
        room.idle_since = None
        await send(room.host, {"op": "paired", "peer": room.guest_name})
        await send(room.guest, {"op": "paired", "peer": room.host_name})
        if room.specs: await tell_players(room); await tell_specs(room)
        log.info("room %s paired (%s vs %s)", room.code, room.host_name, room.guest_name)


async def handler(ws):
    room, role = None, None
    spec = None
    auth_ops = 0
    try:
        async for raw in ws:
            if isinstance(raw, str) and raw.startswith('{"op"'):
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                op = msg.get("op")
                if op in ("register", "login", "session", "logout"):
                    auth_ops += 1
                    if auth_ops > 30:
                        await send(ws, {"op": "auth_err", "msg": "ลองบ่อยเกินไป"}); await ws.close(); return
                    await send(ws, await handle_auth(msg, client_ip(ws)))
                    continue
                if op in ("admin_list", "admin_reset", "admin_delete"):
                    auth_ops += 1
                    if auth_ops > 200:
                        await ws.close(); return
                    await send(ws, await handle_admin(msg))
                    continue
                if isinstance(op, str) and op.startswith("lib_"):
                    await send(ws, await handle_lib(msg))
                    continue
                if op == "ping":                          # คนที่รอเพื่อนอยู่ในห้อง ส่งมากันเซิร์ฟเวอร์หลับ
                    await send(ws, {"op": "pong"}); continue
                if op in ("host", "join", "watch"):
                    uname = await auth_user(msg.get("auth"))
                    if not uname:
                        await send(ws, {"op": "error", "msg": "กรุณาเข้าสู่ระบบใหม่ (เซสชันหมดอายุ)", "auth": True}); continue
                    msg["name"] = uname
                    if room is not None:              # สายเดียวกันย้ายห้อง: ออกจากห้องเก่าให้เรียบร้อยก่อน ห้องจะได้ไม่ค้าง
                        if spec is not None:
                            room.specs.pop(spec.id, None); spec.task.cancel(); spec = None
                        else: await leave_room(ws, room, role)
                        room, role = None, None
                if op == "list":
                    lst = [r.info() for r in rooms.values() if r.public and r.host is not None and r.guest is None and not r.started]
                    lst.sort(key=lambda d: d["age"])
                    wl = [r.info() for r in rooms.values() if r.public and (r.host or r.guest) and (r.guest is not None or r.started)]      # กำลังเล่นอยู่: เข้าไปดูได้
                    wl.sort(key=lambda d: d["age"])
                    await send(ws, {"op": "rooms", "rooms": lst[:50], "watch": wl[:50], "online": sum(1 for r in rooms.values() if r.host or r.guest)})
                elif op == "watch":
                    code = str(msg.get("code", "")).upper().strip()
                    r = rooms.get(code)
                    if not r or (r.host is None and r.guest is None):
                        await send(ws, {"op": "error", "msg": f"ไม่พบห้อง {code} หรือไม่มีใครอยู่ในห้องแล้ว"}); continue
                    if len(r.specs) >= MAX_SPECS:
                        await send(ws, {"op": "error", "msg": f"ห้องนี้มีคนดูเต็มแล้ว ({MAX_SPECS} คน)"}); continue
                    room, role = r, "watch"
                    spec = Spectator(ws, msg["name"]); r.specs[spec.id] = spec
                    spec.push(spec_info(r, "watching"))
                    for k, raw_ in r.last.items(): spec.push('{"t":"spec","f":"' + k + '","m":' + raw_ + "}")
                    await tell_players(r, msg["name"])
                    log.info("%s watching room %s", msg["name"], code)
                elif op == "host":
                    name = str(msg.get("name", "Host"))[:20]
                    code, token = str(msg.get("code") or "").upper(), msg.get("token")
                    r = rooms.get(code)
                    if r and token and secrets.compare_digest(str(token), r.token):
                        # Host เดิมต่อกลับเข้าห้อง
                        old = r.host
                        r.host, r.host_name, r.empty_since = ws, name, None
                        if old is not None and old is not ws:
                            bg(old.close())     # ปิดเบื้องหลัง ไม่ให้คนที่ต่อกลับต้องรอสายเก่า
                    elif not r and code and code in closed_codes:
                        await send(ws, {"op": "error", "msg": f"ห้อง {code} ถูกปิดไปแล้ว (ไม่มีคนเล่นเกิน 1 ชั่วโมง) — สร้างห้องใหม่ได้เลย"}); continue
                    elif not r and code and token and len(code) in (4, 6):
                        r = Room(code, str(token), name, bool(msg.get("public", True)))   # สร้างห้องเดิมขึ้นใหม่หลังหมดอายุ
                        r.host = ws; rooms[code] = r
                        peer_name = str(msg.get("peer") or "")[:20]
                        if peer_name:                 # แมตช์ค้างอยู่: จองที่ไว้ให้คู่แข่งคนเดิม
                            r.started, r.guest_name = True, peer_name
                    else:
                        if len(rooms) >= MAX_ROOMS:
                            await send(ws, {"op": "error", "msg": "เซิร์ฟเวอร์เต็ม ลองใหม่ภายหลัง"}); continue
                        r = Room(new_code(), secrets.token_hex(12), name, bool(msg.get("public", True)))
                        r.host = ws; rooms[r.code] = r
                    room, role = r, "host"
                    await send(ws, {"op": "hosted", "code": r.code, "token": r.token})
                    log.info("host %s in room %s", name, r.code)
                    await pair_if_ready(r)
                elif op == "join":
                    code = str(msg.get("code", "")).upper().strip()
                    r = rooms.get(code)
                    if not r:
                        why = " (ห้องถูกปิดเพราะไม่มีคนเล่นเกิน 1 ชั่วโมง)" if code in closed_codes else ""
                        await send(ws, {"op": "error", "msg": f"ไม่พบห้อง {code}{why}"}); continue
                    name = str(msg.get("name", "Guest"))[:20]
                    if r.guest_name and name != r.guest_name and (r.guest is not None or r.started):
                        await send(ws, {"op": "error", "msg": "ห้องนี้เต็มแล้ว" if r.guest is not None else "ห้องนี้กำลังเล่นค้างอยู่กับคนอื่น"}); continue
                    if r.guest is not None and r.guest is not ws:
                        old = r.guest
                        r.guest = None
                        bg(old.close())           # คนเดิมต่อกลับเข้ามาใหม่ ให้แทนที่ของเก่า
                    r.guest, r.guest_name, r.empty_since = ws, name, None
                    room, role = r, "guest"
                    await send(ws, {"op": "joined", "code": r.code, "host": r.host_name, "host_online": r.host is not None})
                    await pair_if_ready(r)
                continue
            # ข้อความเกม -> ส่งต่อให้อีกฝั่ง
            if room is not None:
                if role == "watch":                       # ผู้ชมทำได้อย่างเดียว: ขอไฟล์รูป/เสียงการ์ด
                    try: q = json.loads(raw) if isinstance(raw, str) and len(raw) < 400 else {}
                    except ValueError: q = {}
                    if isinstance(q, dict) and q.get("t") == "na" and isinstance(q.get("h"), str) and type(q.get("o")) is int:
                        who = room.guest if q.get("to") == "guest" else room.host
                        if who is None: spec.push(json.dumps({"t": "ax", "h": q["h"]}))
                        else: bg(relay_to(who, json.dumps({"t": "na", "sp": spec.id, "h": q["h"], "o": q["o"]}, separators=(",", ":"))))
                    continue
                if isinstance(raw, str):
                    m_ = _T.match(raw[:40]); t = m_.group(1) if m_ else ""
                    if t in ("ac", "ax"):
                        sp = _SP.match(raw[:80])
                        if sp:                            # ไฟล์ที่ผู้ชมขอ: ส่งให้คนนั้นคนเดียว
                            s = room.specs.get(int(sp.group(1)))
                            if s: s.push(raw)
                            continue
                    elif t == "start":                    # เริ่มแมตช์แล้ว: ไม่โชว์ในห้องที่รอคน
                        room.started = True; room.last.clear(); await tell_specs(room)
                    elif t == "leave": room.started = False
                    to_specs(room, role, raw, t)
                peer = room.guest if role == "host" else room.host
                if peer is not None:
                    await relay_to(peer, raw)
    except Exception as e:
        log.info("conn error: %s", e)
    finally:
        if spec is not None:
            spec.task.cancel()
            if room.specs.pop(spec.id, None): await tell_players(room)
        elif room is not None:
            await leave_room(ws, room, role)


async def janitor():
    last_clean = 0
    while True:
        await asyncio.sleep(min(30, max(1, IDLE_LIMIT // 4)))
        try:
            await sweep()
        except Exception:
            log.exception("sweep error")          # พลาดรอบเดียว รอบหน้าทำต่อ (เดิมถ้าพังจะหยุดเก็บห้องไปตลอด)
        if time.time() - last_clean > 86400:      # วันละครั้ง: ลบเซสชันหมดอายุ ฐานข้อมูลไม่บวม
            last_clean = time.time()
            try:
                n = await store.cleanup()
                if n: log.info("removed %d expired sessions", n)
            except Exception as e:
                log.info("cleanup skipped: %s", e)


async def sweep():
        now = time.time()
        for k in [k for k, f in fails.items() if f[1] < now - 3600 and len(fails) > 500]: del fails[k]
        for k in [k for k, v in regs.items() if not v or now - v[-1] > 3600]: del regs[k]
        for code in [c for c, r in rooms.items() if r.empty_since and now - r.empty_since > ROOM_TTL]:
            for s in rooms.pop(code).specs.values(): bg(say_closed(s.ws))
        # ห้องที่ไม่มีคู่เล่นครบ 2 คนเกิน 1 ชั่วโมง (รอคนเข้าไม่มา / อีกคนออกกลางคันไปแล้ว) -> ปิดทิ้ง
        for code, r in [(c, r) for c, r in rooms.items() if r.idle_since and now - r.idle_since > IDLE_LIMIT]:
            rooms.pop(code, None)
            closed_codes[code] = now
            for w in (r.host, r.guest, *(s.ws for s in r.specs.values())):
                if w is not None:
                    bg(say_closed(w))
            log.info("closed idle room %s", code)
        for code in [c for c, t in closed_codes.items() if now - t > 6 * 3600]:
            closed_codes.pop(code, None)


async def say_closed(w):
    try:
        await asyncio.wait_for(w.send(json.dumps({"op": "error", "msg": "ห้องถูกปิดเพราะไม่มีคนเล่นเกิน 1 ชั่วโมง — สร้างห้องใหม่ได้เลย", "closed": True}, ensure_ascii=False)), 10)
    except Exception:
        pass
    try: await w.close()
    except Exception: pass


UPDATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "update")
STARTED = time.time()


def read_version():
    try:
        with open(os.path.join(UPDATE_DIR, "version.json"), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _resp(status, body, ctype):
    from websockets.http11 import Response
    from websockets.datastructures import Headers
    if isinstance(body, str):
        body = body.encode("utf-8")
    h = Headers([("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", "no-cache"),
                 ("Access-Control-Allow-Origin", "*")])
    return Response(status, HTTPStatus(status).phrase, h, body)


def esc(x):
    return str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


LANDING = """<!DOCTYPE html><html lang="th"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Vanguard Online</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Noto+Sans+Thai:wght@400;600;800&display=swap" rel="stylesheet">
<style>
:root{--bg:#060812;--panel:#10142a;--line:#2a3360;--gold:#f0c450;--gold2:#ffe49a;--cyan:#46c8ff;--text:#e8eefc;--muted:#8c98b9;--green:#3cd28c;--red:#eb4655}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Noto Sans Thai',system-ui,sans-serif;color:var(--text);background:radial-gradient(ellipse at 50% 0%,#1a2350 0%,var(--bg) 60%) fixed;min-height:100vh;overflow-x:hidden}
.sigil{position:fixed;inset:0;pointer-events:none;opacity:.18;display:flex;align-items:center;justify-content:center}
.sigil svg{width:min(120vh,120vw);animation:spin 120s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.wrap{position:relative;max-width:1040px;margin:0 auto;padding:56px 24px 80px}
.hero{text-align:center;margin-bottom:40px}
.kicker{color:var(--cyan);letter-spacing:.35em;font-weight:800;font-size:14px;text-shadow:0 0 18px rgba(70,200,255,.6)}
h1{font-size:clamp(44px,8vw,92px);font-weight:800;letter-spacing:.02em;line-height:1.05;margin:10px 0 14px;
background:linear-gradient(180deg,var(--gold2),var(--gold) 55%,#b8862a);-webkit-background-clip:text;color:transparent;filter:drop-shadow(0 0 24px rgba(240,196,80,.35))}
.sub{color:var(--muted);font-size:18px}
.status{display:inline-flex;gap:10px;align-items:center;margin-top:22px;padding:10px 18px;border:1px solid var(--line);border-radius:999px;background:rgba(16,20,42,.8)}
.dot{width:10px;height:10px;border-radius:50%;background:var(--green);box-shadow:0 0 12px var(--green);animation:pulse 2s infinite}
@keyframes pulse{50%{opacity:.4}}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin:28px 0}
.card{background:linear-gradient(180deg,rgba(26,32,64,.9),rgba(14,18,38,.9));border:1px solid var(--line);border-radius:18px;padding:22px;position:relative;overflow:hidden}
.card:before{content:"";position:absolute;inset:0 0 auto 0;height:3px;background:linear-gradient(90deg,transparent,var(--gold),transparent)}
.num{font-size:42px;font-weight:800;color:var(--gold2)}
.lbl{color:var(--muted);font-weight:600}
h2{font-size:24px;margin:36px 0 14px;display:flex;align-items:center;gap:10px}
h2:before{content:"";width:5px;height:24px;background:var(--gold);border-radius:3px}
.steps{counter-reset:s;display:grid;gap:12px}
.step{display:flex;gap:16px;align-items:flex-start;background:rgba(16,20,42,.8);border:1px solid var(--line);border-radius:14px;padding:16px 18px}
.step:before{counter-increment:s;content:counter(s);flex:none;width:34px;height:34px;border-radius:50%;display:grid;place-items:center;font-weight:800;color:#1a1300;background:linear-gradient(180deg,var(--gold2),var(--gold))}
.btn{display:inline-block;margin-top:18px;padding:16px 34px;border-radius:14px;font-weight:800;font-size:18px;color:#1a1300;text-decoration:none;
background:linear-gradient(180deg,var(--gold2),var(--gold));box-shadow:0 8px 30px rgba(240,196,80,.35);transition:transform .15s}
.btn:hover{transform:translateY(-2px)}
.ver{color:var(--muted)} .notes{white-space:pre-wrap;color:var(--text);margin-top:8px}
code{background:#0a0d1c;border:1px solid var(--line);border-radius:6px;padding:2px 8px;color:var(--cyan)}
footer{margin-top:56px;text-align:center;color:var(--muted);font-size:13px}
</style></head><body>
<div class="sigil"><svg viewBox="-100 -100 200 200" fill="none" stroke="#46c8ff" stroke-width=".6">
<circle r="95"/><circle r="88"/><circle r="60"/><circle r="34"/>
<polygon points="0,-86 74.5,43 -74.5,43" stroke="#f0c450"/><polygon points="0,86 74.5,-43 -74.5,-43" stroke="#f0c450"/>
<polygon points="60,0 30,52 -30,52 -60,0 -30,-52 30,-52"/></svg></div>
<div class="wrap">
<div class="hero"><div class="kicker">CARDFIGHT!!</div><h1>VANGUARD ONLINE</h1>
<div class="sub">โต๊ะเล่นการ์ดแวนการ์ดออนไลน์ เล่นกับเพื่อนได้ทุกที่ ไม่ต้องมีการ์ดจริง</div>
<div class="status"><span class="dot"></span>เซิร์ฟเวอร์ออนไลน์ • เวอร์ชันล่าสุด <b>v{version}</b></div>
{download}</div>
<div class="grid">
<div class="card"><div class="num">{users}</div><div class="lbl">ผู้เล่นที่สมัครแล้ว</div></div>
<div class="card"><div class="num">{playing}</div><div class="lbl">ห้องที่กำลังเล่น</div></div>
<div class="card"><div class="num">{waiting}</div><div class="lbl">ห้องที่รอคนเข้า</div></div>
<div class="card"><div class="num">{uptime}</div><div class="lbl">เซิร์ฟเวอร์ทำงานมาแล้ว</div></div>
</div>
<h2>วิธีเริ่มเล่น</h2>
<div class="steps">
<div class="step"><div>โหลดแอป แตกไฟล์ zip แล้วเปิด <code>VanguardOnline.exe</code></div></div>
<div class="step"><div>กด <b>สมัครสมาชิก</b> ตั้งชื่อผู้เล่น (ชื่อห้ามซ้ำกับคนอื่น)</div></div>
<div class="step"><div>กด <b>PLAY ONLINE</b> แล้วสร้างห้อง หรือกด JOIN ห้องที่เปิดรออยู่ / ใส่รหัสห้องที่เพื่อนบอก</div></div>
<div class="step"><div>ยังไม่มีเด็ค? เข้าห้องได้เลย ระบบจะยืมเด็คของ Host ให้อัตโนมัติ</div></div>
</div>
<h2>อัปเดตล่าสุด</h2>
<div class="card"><div class="ver">v{version} • {released}</div><div class="notes">{notes}</div></div>
<footer>Vanguard Online — โปรเจกต์แฟนเมดสำหรับเล่นกับเพื่อน ไม่ได้ใช้เชิงพาณิชย์</footer>
</div></body></html>"""


def fmt_uptime(sec):
    sec = int(sec)
    if sec < 3600: return f"{sec // 60} นาที"
    if sec < 86400: return f"{sec // 3600} ชม."
    return f"{sec // 86400} วัน"


async def http_routes(connection, request):
    """หน้าเว็บ + ไฟล์อัปเดต (คำขอที่ไม่ใช่ WebSocket)"""
    if request.headers.get("Upgrade", "").lower() == "websocket":
        return None
    path = request.path.split("?")[0]
    if path == "/version.json":
        v = read_version()
        return _resp(200, json.dumps(v, ensure_ascii=False), "application/json; charset=utf-8") if v else _resp(404, "{}", "application/json")
    if path == "/update/game.zip":
        try:
            with open(os.path.join(UPDATE_DIR, "game.zip"), "rb") as f:
                return _resp(200, f.read(), "application/zip")
        except OSError:
            return _resp(404, "no update", "text/plain")
    if path == "/api/stats":
        try:
            users = await store.count_users()
        except Exception:
            users = None
        return _resp(200, json.dumps({"rooms": len(rooms), "users": users, "storage": "database" if DB_URL else "file"}), "application/json")
    if path in ("/", "/index.html"):
        v = read_version()
        try:
            users = await store.count_users()
        except Exception:
            users = "-"
        playing = sum(1 for r in rooms.values() if r.host and r.guest)
        waiting = sum(1 for r in rooms.values() if r.host and not r.guest)
        dl = v.get("download_url")
        html = LANDING
        for k, val in {"version": esc(v.get("version", "-")), "released": esc(v.get("released", "")),
                       "notes": esc(v.get("notes") or "-"), "users": users, "playing": playing, "waiting": waiting,
                       "uptime": fmt_uptime(time.time() - STARTED),
                       "download": f'<div><a class="btn" href="{esc(dl)}">ดาวน์โหลดแอป (Windows)</a></div>' if dl else ""}.items():
            html = html.replace("{" + k + "}", str(val))
        html = html.replace("<!--storage-->", "")
        html += f"<!-- Vanguard Online relay OK - storage: {'database' if DB_URL else 'file (TEMPORARY)'} -->"
        return _resp(200, html, "text/html; charset=utf-8")
    if path == "/health":
        return _resp(200, f"Vanguard Online relay OK - rooms: {len(rooms)} - storage: {'database' if DB_URL else 'file (TEMPORARY)'}\n", "text/plain; charset=utf-8")
    return _resp(404, "not found", "text/plain")


async def retry_store():
    while True:
        await asyncio.sleep(10)
        try:
            await store.init(); return
        except Exception as e:
            log.error("database still not ready (%s)", type(e).__name__)


async def main():
    port = int(os.environ.get("PORT", "8765"))
    try:
        await store.init()
    except Exception as e:                    # ฐานข้อมูลยังไม่ตื่น: เปิดเซิร์ฟเวอร์ไปก่อน แล้วลองต่อใหม่เบื้องหลัง
        log.error("database not ready (%s) - will retry", type(e).__name__)
        bg(retry_store())
    bg(janitor())
    async with serve(handler, "0.0.0.0", port, max_size=MAX_MSG, ping_interval=20, ping_timeout=60,
                     process_request=http_routes, compression=None):
        log.info("relay listening on %s", port)
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
