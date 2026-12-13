import hashlib, hmac, json, math, os, re, secrets, sqlite3, time, urllib.request
from flask import Flask, jsonify, redirect, request, send_from_directory, session
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__, static_folder="static", static_url_path="")
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("INSECURE_DEV") != "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 365,
    MAX_CONTENT_LENGTH=32 * 1024,
)
DATABASE_URL = os.environ.get("DATABASE_URL")  # Neon/Postgres (internette bunu kullan)
DB = os.environ.get("DB_PATH", "apaci.db")  # DATABASE_URL yoksa yerel SQLite (sadece bilgisayarda deneme)
SCHEMA = [
    "CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, name TEXT, data TEXT, updated DOUBLE PRECISION)",
    "CREATE TABLE IF NOT EXISTS codes(email TEXT PRIMARY KEY, h TEXT, exp DOUBLE PRECISION, tries INTEGER,"
    " sent DOUBLE PRECISION, hstart DOUBLE PRECISION, hcount INTEGER)",
    "CREATE TABLE IF NOT EXISTS names(lc TEXT PRIMARY KEY, uid TEXT UNIQUE NOT NULL, name TEXT NOT NULL, changed DOUBLE PRECISION)",
]
_ready = False


def run(sql, args=(), one=False):
    """SQL içinde %s kullan; SQLite'ta otomatik ? yapılır."""
    global _ready
    if DATABASE_URL:
        import psycopg

        with psycopg.connect(DATABASE_URL, connect_timeout=20) as c:
            if not _ready:
                for q in SCHEMA:
                    c.execute(q)
                _ready = True
            cur = c.execute(sql, args)
            return cur.fetchone() if one else None
    c = sqlite3.connect(DB)
    try:
        for q in SCHEMA:
            c.execute(q)
        cur = c.execute(sql.replace("%s", "?"), args)
        row = cur.fetchone() if one else None
        c.commit()
        return row
    finally:
        c.close()


# ---------- E-posta ile giriş (9 haneli kod) ----------
# Kod e-postalarını gönderen Google Apps Script web uygulaması (gizli değil; asıl koruma APPS_SCRIPT_SECRET).
# İstersen Render'da APPS_SCRIPT_URL değişkeniyle değiştirebilirsin.
APPS_SCRIPT_URL = "https://script.google.com/macros/s/AKfycbwqIhFsxMfSmU9S_ASFFAT96Tl7LldpF9Ra-6VggZ48SQOCNa_B7NCPi5uf-kst2WbI/exec"
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
IP_HITS = {}  # IP başına saatlik kod isteği sayacı (tek sunucu süreci için yeterli)


def hash_code(email, code):
    return hmac.new(app.config["SECRET_KEY"].encode(), f"{email}:{code}".encode(), hashlib.sha256).hexdigest()


def send_mail(to, code):
    """Kodu Google Apps Script üzerinden Gmail ile gönderir (HTTPS, Render ücretsiz planda çalışır)."""
    url, secret = os.environ.get("APPS_SCRIPT_URL", APPS_SCRIPT_URL), os.environ.get("APPS_SCRIPT_SECRET")
    if url and secret:
        req = urllib.request.Request(
            url,
            json.dumps({"secret": secret, "to": to, "code": code}).encode(),
            {"Content-Type": "application/json", "User-Agent": "apaci-run/1.0"},
        )
        res = json.loads(urllib.request.urlopen(req, timeout=25).read().decode())
        if not res.get("ok"):
            raise RuntimeError("Apps Script hatası: %s" % res.get("error"))
    elif os.environ.get("INSECURE_DEV") == "1":
        print(f"[DEV] {to} için kod: {code}")
    else:
        raise RuntimeError("E-posta gönderimi ayarlanmamış")


@app.post("/api/send_code")
def send_code():
    d = request.get_json(silent=True) or {}
    email = str(d.get("email", "")).strip().lower()
    if len(email) > 254 or not EMAIL_RE.match(email):
        return jsonify(error="Geçerli bir e-posta yaz."), 400
    now, ip = time.time(), request.remote_addr
    hits = [t for t in IP_HITS.get(ip, []) if now - t < 3600]
    if len(hits) >= 20:
        return jsonify(error="Çok fazla deneme. Biraz sonra tekrar dene."), 429
    row = run("SELECT sent,hstart,hcount FROM codes WHERE email=%s", (email,), one=True)
    sent, hstart, hcount = row if row else (0, 0, 0)
    if now - sent < 60:
        return jsonify(error="Yeni kod için %d sn bekle." % (60 - (now - sent))), 429
    if now - hstart > 3600:
        hstart, hcount = now, 0
    if hcount >= 5:
        return jsonify(error="Bu e-posta için saatlik kod sınırı doldu. Sonra dene."), 429
    code = "%09d" % secrets.randbelow(10**9)
    try:
        send_mail(email, code)
    except Exception:
        app.logger.exception("e-posta gonderilemedi")
        return jsonify(error="E-posta gönderilemedi. Biraz sonra tekrar dene."), 502
    run(
        "INSERT INTO codes(email,h,exp,tries,sent,hstart,hcount) VALUES(%s,%s,%s,0,%s,%s,%s) "
        "ON CONFLICT(email) DO UPDATE SET h=excluded.h, exp=excluded.exp, tries=0, "
        "sent=excluded.sent, hstart=excluded.hstart, hcount=excluded.hcount",
        (email, hash_code(email, code), now + 600, now, hstart, hcount + 1),
    )
    hits.append(now)
    IP_HITS[ip] = hits
    return jsonify(ok=True)


@app.post("/api/verify")
def verify():
    d = request.get_json(silent=True) or {}
    email = str(d.get("email", "")).strip().lower()
    code = re.sub(r"\D", "", str(d.get("code", "")))
    row = run("SELECT h,exp,tries FROM codes WHERE email=%s", (email,), one=True)
    if not row or time.time() > row[1] or row[2] >= 5:
        return jsonify(error="Kod geçersiz ya da süresi dolmuş. Yeni kod iste."), 400
    if not hmac.compare_digest(row[0], hash_code(email, code)):
        run("UPDATE codes SET tries=tries+1 WHERE email=%s", (email,))
        return jsonify(error="Kod yanlış."), 400
    run("UPDATE codes SET exp=0 WHERE email=%s", (email,))  # kod tek kullanımlık
    uid, name = "email:" + email, email.split("@")[0][:20]
    run(
        "INSERT INTO users(id,name,data,updated) VALUES(%s,%s,NULL,%s) "
        "ON CONFLICT(id) DO UPDATE SET name=excluded.name",
        (uid, name, time.time()),
    )
    session.clear()
    session.permanent = True
    session["uid"], session["name"] = uid, name
    return jsonify(ok=True, user=name)


# ---------- Kullanıcı adı ----------
NAME_RE = re.compile(r"^[A-Za-z0-9_çğıöşüÇĞİÖŞÜ]{3,16}$")
TR = str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU")  # Çağrı = Cagri: benzersizlikte aynı sayılır (taklit önleme)
LEET = str.maketrans("013457", "oieast")
RESERVED = {"admin", "yonetici", "moderator", "destek", "sistem", "support", "apaci", "apacirun", "noelbaba", "sahip"}
BAD_EXACT = {"amk", "aq", "sik", "got", "pic", "oc"}  # kısa küfürler sadece tam eşleşmede engellenir
BAD_PART = ("orospu", "yarrak", "pezevenk", "amcik", "gavat", "ibne", "sikeyim", "sikik")  # başlangıç listesi, genişletebilirsin
NAME_COOLDOWN = 30 * 86400  # ad en fazla 30 günde bir değiştirilebilir
NAME_HITS = {}


def check_name(n):
    """(küçük_harf_anahtar, hata) döner."""
    if not NAME_RE.match(n) or not any(c.isalpha() for c in n):
        return None, "Ad 3-16 karakter olmalı: harf, rakam ve _ kullan (en az 1 harf)."
    lc = n.translate(TR).lower()
    flat = lc.replace("_", "").translate(LEET)
    if lc.replace("_", "") in RESERVED or flat in RESERVED:
        return None, "Bu ad kullanılamaz."
    if flat in BAD_EXACT or any(b in flat for b in BAD_PART):
        return None, "Bu ad uygun değil."
    return lc, None


@app.post("/api/username")
def set_username():
    uid = session.get("uid")
    if not uid:
        return jsonify(error="Önce giriş yap."), 401
    now, ip = time.time(), request.remote_addr
    hits = [t for t in NAME_HITS.get(ip, []) if now - t < 3600]
    if len(hits) >= 40:
        return jsonify(error="Çok fazla deneme. Biraz sonra tekrar dene."), 429
    NAME_HITS[ip] = hits + [now]
    name = str((request.get_json(silent=True) or {}).get("name", "")).strip()
    lc, err = check_name(name)
    if err:
        return jsonify(error=err), 400
    cur = run("SELECT lc,name,changed FROM names WHERE uid=%s", (uid,), one=True)
    try:
        if not cur:
            run("INSERT INTO names(lc,uid,name,changed) VALUES(%s,%s,%s,%s)", (lc, uid, name, now))
        elif cur[0] == lc:  # sadece büyük/küçük harf düzeltmesi: serbest
            run("UPDATE names SET name=%s WHERE uid=%s", (name, uid))
        else:
            left = cur[2] + NAME_COOLDOWN - now
            if left > 0:
                return jsonify(error="Adını %d gün sonra değiştirebilirsin." % math.ceil(left / 86400)), 429
            run("UPDATE names SET lc=%s,name=%s,changed=%s WHERE uid=%s", (lc, name, now, uid))
    except Exception:
        taken = run("SELECT uid FROM names WHERE lc=%s", (lc,), one=True)
        if taken and taken[0] != uid:
            return jsonify(error="Bu ad alınmış, başka bir ad dene."), 409
        app.logger.exception("kullanici adi kaydedilemedi")
        return jsonify(error="Kaydedilemedi, tekrar dene."), 500
    return jsonify(ok=True, uname=name)


@app.post("/api/delete_account")
def delete_account():
    """Hesabı kalıcı sil: ilerleme, kullanıcı adı ve oturum. (Kod sınırı kayıtları, kötüye kullanımı önlemek için kalır.)"""
    uid = session.get("uid")
    if not uid:
        return jsonify(error="Önce giriş yap."), 401
    if not (request.get_json(silent=True) or {}).get("confirm"):
        return jsonify(error="Onay gerekli."), 400
    run("DELETE FROM users WHERE id=%s", (uid,))
    run("DELETE FROM names WHERE uid=%s", (uid,))
    if uid.startswith("email:"):
        run("UPDATE codes SET exp=0 WHERE email=%s", (uid[6:],))
    session.clear()
    return jsonify(ok=True)


# ---------- İlerleme kaydı ----------
KC = set(range(16))  # 16 renklik palet (4 bit); premium renkler kasadan açılır
PREMIUM = {0, 1, 5, 7, 11, 13, 14, 15, 99}  # 99 = Noel Baba kostümü (dükkan)
MAXL = [150, 120, 95, 100, 120, 150, 1]  # harita sırası: normal, çöl, kutup, orman, cehennem, şehir, yılbaşı
N = len(MAXL)
BIG = 10_000_000


def norm(o):
    """Eksik alanları doldur, sınırları uygula (eski kayıtlar da çalışır)."""
    lv = (list(o["LV"]) + [1] * N)[:N]
    dn = (list(o["DN"]) + [0] * N)[:N]
    hi = (list(o["HI"]) + [0] * N)[:N]
    ow = []
    for x in o.get("OW", []):
        try:
            if int(x) in PREMIUM and int(x) not in ow:
                ow.append(int(x))
        except Exception:
            pass
    return {
        "LV": [min(max(x, 1), m) for x, m in zip(lv, MAXL)],
        "DN": [1 if x else 0 for x in dn],
        "HI": [min(max(x, 0), BIG) for x in hi],
        "OT": o["OT"],
        "ac": o["ac"],
        "SC": 1 if o.get("SC") else 0,
        "GOLD": min(max(int(o.get("GOLD", 0)), 0), BIG),
        "BT": min(max(int(o.get("BT", 0)), 0), BIG),
        "OW": sorted(ow),
        "V": min(max(int(o.get("V", 0)), 0), BIG),
    }


def clean(d):
    """İstemciden gelen kaydı doğrula; geçersizse None. (Eski 6 haritalı / ekonomisiz kayıtlar da kabul edilir.)"""
    try:
        lv = [int(x) for x in d["LV"][:N]]
        dn = [1 if x else 0 for x in d["DN"][:N]]
        hi = [int(x) for x in d["HI"][:N]]
        ot = [int(x) for x in d["OT"][:3]]
        ac = int(d["ac"])
        if min(len(lv), len(dn), len(hi)) < 6 or len(ot) != 3:
            return None
        if not set(ot) <= KC or not 0 <= ac <= 6:
            return None
        return norm({**d, "LV": lv, "DN": dn, "HI": hi, "OT": ot, "ac": ac})
    except Exception:
        return None


def merge(old, new):
    """Bölüm/skor hiç geri gitmez (en yüksek korunur). Bakiye/takviye/renkler ise harcanabildiği için
    'sürüm' (V) sayacıyla yönetilir: yeni sürüm kazanır, eski kalmış bir cihaz bakiyeyi geri yükleyemez."""
    if not old:
        return new
    old = norm(old)
    eco = new if new["V"] >= old["V"] else old
    return {
        "LV": [max(a, b) for a, b in zip(old["LV"], new["LV"])],
        "DN": [a | b for a, b in zip(old["DN"], new["DN"])],
        "HI": [max(a, b) for a, b in zip(old["HI"], new["HI"])],
        "OT": new["OT"],
        "ac": new["ac"],
        "SC": new["SC"],
        "GOLD": eco["GOLD"],
        "BT": eco["BT"],
        "OW": eco["OW"],
        "V": eco["V"],
    }


@app.get("/")
def index():
    return send_from_directory("static", "index.html")


@app.get("/.well-known/assetlinks.json")
def assetlinks():
    return app.response_class(os.environ.get("ASSETLINKS", "[]"), mimetype="application/json")


@app.get("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.get("/api/me")
def me():
    uid = session.get("uid")
    if not uid:
        return jsonify(user=None)
    row = run("SELECT data FROM users WHERE id=%s", (uid,), one=True)
    prog = json.loads(row[0]) if row and row[0] else None
    nrow = run("SELECT name FROM names WHERE uid=%s", (uid,), one=True)
    return jsonify(user=session.get("name"), uname=nrow[0] if nrow else None, progress=prog)


@app.post("/api/progress")
def save():
    uid = session.get("uid")
    if not uid:
        return jsonify(error="giris gerekli"), 401
    new = clean(request.get_json(silent=True))
    if new is None:
        return jsonify(error="gecersiz veri"), 400
    row = run("SELECT data FROM users WHERE id=%s", (uid,), one=True)
    old = json.loads(row[0]) if row and row[0] else None
    merged = merge(old, new)
    run(
        "INSERT INTO users(id,name,data,updated) VALUES(%s,%s,%s,%s) "
        "ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated=excluded.updated",
        (uid, session.get("name", "Oyuncu"), json.dumps(merged), time.time()),
    )
    return jsonify(ok=True, progress=merged)


if __name__ == "__main__":
    app.run(debug=os.environ.get("INSECURE_DEV") == "1")

