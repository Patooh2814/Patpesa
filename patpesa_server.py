"""PatPesa backend: accounts, ledger, transfers and real M-Pesa top-ups (Daraja STK Push).
No third-party packages needed (Python 3.9+). Run:  python patpesa_server.py

Environment variables
  PORT=8080  DB_PATH=patpesa.db  ALLOWED_ORIGIN=*  (set to your site URL in production)
  MPESA_ENV=sandbox|production   MPESA_CONSUMER_KEY  MPESA_CONSUMER_SECRET
  MPESA_SHORTCODE  MPESA_PARTYB (Till number, only for Buy Goods)  MPESA_PASSKEY  MPESA_TXN_TYPE=CustomerPayBillOnline|CustomerBuyGoodsOnline
  PUBLIC_URL=https://your-public-https-host      (Safaricom calls PUBLIC_URL/hooks/pay/<CALLBACK_SECRET>; the URL must be HTTPS and must not contain "mpesa" or "safaricom")
  CALLBACK_SECRET=long-random-string             (keep private; part of the callback URL)
  TRUST_PROXY=1 if behind a proxy that sets X-Forwarded-For
  MOCK=1  fake M-Pesa prompts that succeed after 5 seconds (testing only)
"""
import os, re, json, time, hmac, hashlib, secrets, sqlite3, threading, base64, urllib.request, urllib.error
from decimal import Decimal, InvalidOperation
from datetime import datetime
from zoneinfo import ZoneInfo
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DB_PATH", os.path.join(HERE, "patpesa.db"))
ORIGIN = os.getenv("ALLOWED_ORIGIN", "*")
ENV = os.getenv("MPESA_ENV", "sandbox")
BASE = "https://api.safaricom.co.ke" if ENV == "production" else "https://sandbox.safaricom.co.ke"
KEY, SECRET = os.getenv("MPESA_CONSUMER_KEY", ""), os.getenv("MPESA_CONSUMER_SECRET", "")
SHORTCODE, PASSKEY = os.getenv("MPESA_SHORTCODE", "174379"), os.getenv("MPESA_PASSKEY", "")
PARTYB = os.getenv("MPESA_PARTYB", SHORTCODE)   # Till number when using CustomerBuyGoodsOnline
TXN_TYPE = os.getenv("MPESA_TXN_TYPE", "CustomerPayBillOnline")
PUBLIC_URL = os.getenv("PUBLIC_URL", "").rstrip("/")
CALLBACK_SECRET = os.getenv("CALLBACK_SECRET") or secrets.token_urlsafe(24)
MOCK = os.getenv("MOCK") == "1"
TRUST_PROXY = os.getenv("TRUST_PROXY") == "1"
MAX_TX, DAILY_LIMIT = 150_000_00, 500_000_00   # in cents
LOCK_AFTER, LOCK_SECS, SESSION_SECS = 5, 15 * 60, 12 * 3600

class ApiError(Exception):
    def __init__(s, code, msg): s.code, s.msg = code, msg

# ---------- database ----------
def conn():
    c = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    c = conn(); c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(phone TEXT PRIMARY KEY, name TEXT NOT NULL, pin_hash BLOB NOT NULL, salt BLOB NOT NULL,
      balance INTEGER NOT NULL DEFAULT 0 CHECK(balance>=0), failed INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0, created REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, phone TEXT NOT NULL REFERENCES users(phone), expires REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS tx(code TEXT PRIMARY KEY, kind TEXT NOT NULL, sender TEXT, receiver TEXT, amount INTEGER NOT NULL,
      fee INTEGER NOT NULL DEFAULT 0, note TEXT, ts REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS tx_s ON tx(sender, ts); CREATE INDEX IF NOT EXISTS tx_r ON tx(receiver, ts);
    CREATE TABLE IF NOT EXISTS stk(checkout_id TEXT PRIMARY KEY, owner TEXT NOT NULL, msisdn TEXT NOT NULL, amount INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending', receipt TEXT UNIQUE, reason TEXT, created REAL NOT NULL);
    """); c.close()

# ---------- helpers ----------
def norm_phone(p):
    p = re.sub(r"\D", "", str(p or ""))
    if p.startswith("0"): p = "254" + p[1:]
    return p if re.fullmatch(r"254[17]\d{8}", p) else None

def to_cents(v):
    try: d = Decimal(str(v))
    except InvalidOperation: raise ApiError(400, "Invalid amount")
    if d <= 0 or d != d.quantize(Decimal("0.01")): raise ApiError(400, "Amount must be positive with at most 2 decimals")
    return int(d * 100)

def kes(c): return round(c / 100, 2)
def fee_for(c): return 0 if c <= 100_00 else int(round(c * 0.01))
def hash_pin(pin, salt): return hashlib.scrypt(pin.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
def new_code(): return "PP" + "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(8))

def check_pin(c, user, pin):
    now = time.time()
    if user["locked_until"] > now: raise ApiError(429, "Account locked. Try again later.")
    ok = hmac.compare_digest(hash_pin(str(pin or ""), user["salt"]), user["pin_hash"])
    if ok:
        if user["failed"]: c.execute("UPDATE users SET failed=0 WHERE phone=?", (user["phone"],))
        return
    f = user["failed"] + 1
    if f >= LOCK_AFTER: c.execute("UPDATE users SET failed=0, locked_until=? WHERE phone=?", (now + LOCK_SECS, user["phone"]))
    else: c.execute("UPDATE users SET failed=? WHERE phone=?", (f, user["phone"]))
    raise ApiError(401, "Wrong PIN")

HITS = {}; HITS_LOCK = threading.Lock()
def rate_limit(key, limit, window=60):
    now = time.time()
    with HITS_LOCK:
        l = [t for t in HITS.get(key, []) if now - t < window]
        if len(l) >= limit: raise ApiError(429, "Too many requests. Slow down.")
        l.append(now); HITS[key] = l

# ---------- M-Pesa (Daraja) ----------
def http_json(req):
    try:
        with urllib.request.urlopen(req, timeout=30) as r: return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return json.loads(e.read())
        except Exception: return {"errorMessage": f"HTTP {e.code}"}

def daraja_token():
    auth = base64.b64encode(f"{KEY}:{SECRET}".encode()).decode()
    j = http_json(urllib.request.Request(f"{BASE}/oauth/v1/generate?grant_type=client_credentials", headers={"Authorization": "Basic " + auth}))
    if "access_token" not in j: raise ApiError(502, "M-Pesa auth failed")
    return j["access_token"]

def send_stk(msisdn, amount):
    if re.search(r"mpesa|m-pesa|safaricom", PUBLIC_URL, re.I): raise ApiError(503, "PUBLIC_URL must not contain mpesa or safaricom")
    if not (KEY and SECRET and PASSKEY and PUBLIC_URL): raise ApiError(503, "M-Pesa is not configured on the server")
    ts = datetime.now(ZoneInfo("Africa/Nairobi")).strftime("%Y%m%d%H%M%S")
    body = {"BusinessShortCode": SHORTCODE, "Password": base64.b64encode(f"{SHORTCODE}{PASSKEY}{ts}".encode()).decode(),
            "Timestamp": ts, "TransactionType": TXN_TYPE, "Amount": amount, "PartyA": msisdn, "PartyB": PARTYB,
            "PhoneNumber": msisdn, "CallBackURL": f"{PUBLIC_URL}/hooks/pay/{CALLBACK_SECRET}",
            "AccountReference": "PatPesa", "TransactionDesc": "PatPesa topup"}
    j = http_json(urllib.request.Request(f"{BASE}/mpesa/stkpush/v1/processrequest", data=json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + daraja_token(), "Content-Type": "application/json"}))
    if j.get("ResponseCode") != "0": raise ApiError(400, j.get("errorMessage") or j.get("ResponseDescription") or "M-Pesa rejected the request")
    return j["CheckoutRequestID"]

def settle_stk(checkout_id, result_code, receipt=None, amount=None, desc=None):
    """Idempotent: credits the wallet at most once per payment."""
    c = conn()
    try:
        c.execute("BEGIN IMMEDIATE")
        r = c.execute("SELECT * FROM stk WHERE checkout_id=?", (checkout_id,)).fetchone()
        if not r or r["status"] != "pending": c.execute("COMMIT"); return
        if result_code == 0 and receipt and amount is not None and int(float(amount)) == r["amount"]:
            if c.execute("SELECT 1 FROM stk WHERE receipt=?", (receipt,)).fetchone(): c.execute("COMMIT"); return
            c.execute("UPDATE users SET balance=balance+? WHERE phone=?", (r["amount"] * 100, r["owner"]))
            c.execute("INSERT INTO tx(code,kind,sender,receiver,amount,fee,note,ts) VALUES(?,?,?,?,?,0,?,?)",
                      (new_code(), "MPESA_TOPUP", None, r["owner"], r["amount"] * 100, "M-Pesa " + receipt, time.time()))
            c.execute("UPDATE stk SET status='success', receipt=? WHERE checkout_id=?", (receipt, checkout_id))
        elif result_code == 0:
            c.execute("UPDATE stk SET status='review', reason='Amount mismatch or missing receipt' WHERE checkout_id=?", (checkout_id,))
        else:
            c.execute("UPDATE stk SET status='failed', reason=? WHERE checkout_id=?", (desc or "Cancelled", checkout_id))
        c.execute("COMMIT")
    except Exception:
        try: c.execute("ROLLBACK")
        except Exception: pass
        raise
    finally: c.close()

# ---------- API handlers ----------
def api_register(h, b, user):
    phone, pin, name = norm_phone(b.get("phone")), str(b.get("pin", "")), str(b.get("name", "")).strip()[:40]
    if not phone: raise ApiError(400, "Enter a valid Kenyan number (07.. or 254..)")
    if not re.fullmatch(r"\d{4,6}", pin): raise ApiError(400, "PIN must be 4 to 6 digits")
    salt = secrets.token_bytes(16); c = conn()
    try:
        c.execute("INSERT INTO users(phone,name,pin_hash,salt,created) VALUES(?,?,?,?,?)", (phone, name or phone, hash_pin(pin, salt), salt, time.time()))
    except sqlite3.IntegrityError: raise ApiError(409, "Number already registered")
    finally: c.close()
    return {"phone": phone}

def api_login(h, b, user):
    phone = norm_phone(b.get("phone")); c = conn()
    try:
        u = c.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
        if not u: raise ApiError(401, "Wrong phone or PIN")
        check_pin(c, u, b.get("pin"))
        tok = secrets.token_urlsafe(32)
        c.execute("DELETE FROM sessions WHERE expires<?", (time.time(),))
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), phone, time.time() + SESSION_SECS))
        return {"token": tok, "phone": phone, "name": u["name"], "balance": kes(u["balance"])}
    except ApiError as e:
        if e.code == 401 and e.msg == "Wrong PIN": c.close(); raise ApiError(401, "Wrong phone or PIN")
        raise
    finally:
        try: c.close()
        except Exception: pass

def api_me(h, b, user): return {"phone": user["phone"], "name": user["name"], "balance": kes(user["balance"])}

def api_logout(h, b, user):
    c = conn(); c.execute("DELETE FROM sessions WHERE phone=?", (user["phone"],)); c.close(); return {"ok": True}

def api_transfer(h, b, user):
    to, amt = norm_phone(b.get("to")), to_cents(b.get("amount"))
    if not to: raise ApiError(400, "Invalid recipient number")
    if to == user["phone"]: raise ApiError(400, "You cannot send to yourself")
    if amt > MAX_TX: raise ApiError(400, "Above the single transaction limit")
    fee = fee_for(amt); c = conn()
    try:
        c.execute("BEGIN IMMEDIATE")
        me = c.execute("SELECT * FROM users WHERE phone=?", (user["phone"],)).fetchone()
        try: check_pin(c, me, b.get("pin"))
        except ApiError:
            c.execute("COMMIT"); raise  # keep failed-attempt counter
        if not c.execute("SELECT 1 FROM users WHERE phone=?", (to,)).fetchone(): c.execute("ROLLBACK"); raise ApiError(404, "Recipient is not registered")
        today = c.execute("SELECT COALESCE(SUM(amount),0) FROM tx WHERE sender=? AND ts>?", (me["phone"], time.time() - 86400)).fetchone()[0]
        if today + amt > DAILY_LIMIT: c.execute("ROLLBACK"); raise ApiError(400, "Daily limit reached")
        if me["balance"] < amt + fee: c.execute("ROLLBACK"); raise ApiError(400, "Insufficient balance")
        c.execute("UPDATE users SET balance=balance-? WHERE phone=?", (amt + fee, me["phone"]))
        c.execute("UPDATE users SET balance=balance+? WHERE phone=?", (amt, to))
        for _ in range(5):
            code = new_code()
            try:
                c.execute("INSERT INTO tx VALUES(?,?,?,?,?,?,?,?)", (code, "TRANSFER", me["phone"], to, amt, fee, b.get("note", "")[:60] if isinstance(b.get("note"), str) else "", time.time())); break
            except sqlite3.IntegrityError: continue
        bal = c.execute("SELECT balance FROM users WHERE phone=?", (me["phone"],)).fetchone()[0]
        c.execute("COMMIT")
        return {"code": code, "amount": kes(amt), "fee": kes(fee), "to": to, "balance": kes(bal)}
    except ApiError: raise
    except Exception:
        try: c.execute("ROLLBACK")
        except Exception: pass
        raise
    finally: c.close()

def api_history(h, b, user):
    c = conn()
    rows = c.execute("SELECT * FROM tx WHERE sender=? OR receiver=? ORDER BY ts DESC LIMIT 50", (user["phone"], user["phone"])).fetchall(); c.close()
    return {"items": [{"code": r["code"], "kind": r["kind"], "from": r["sender"], "to": r["receiver"], "amount": kes(r["amount"]),
                       "fee": kes(r["fee"]), "note": r["note"], "ts": r["ts"], "direction": "out" if r["sender"] == user["phone"] else "in"} for r in rows]}

def api_topup(h, b, user):
    amt = b.get("amount")
    try: amt = int(Decimal(str(amt)))
    except Exception: raise ApiError(400, "Amount must be a whole number of shillings")
    if not 1 <= amt <= 150_000: raise ApiError(400, "Amount must be between 1 and 150,000")
    msisdn = norm_phone(b.get("phone") or user["phone"])
    if not msisdn: raise ApiError(400, "Invalid M-Pesa number")
    c = conn()
    if c.execute("SELECT COUNT(*) FROM stk WHERE owner=? AND status='pending' AND created>?", (user["phone"], time.time() - 120)).fetchone()[0] >= 2:
        c.close(); raise ApiError(429, "Wait for your previous prompts to finish")
    if MOCK: cid = "ws_CO_MOCK_" + secrets.token_hex(6)
    else: cid = send_stk(msisdn, amt)
    c.execute("INSERT INTO stk(checkout_id,owner,msisdn,amount,created) VALUES(?,?,?,?,?)", (cid, user["phone"], msisdn, amt, time.time())); c.close()
    if MOCK: threading.Timer(5, lambda: settle_stk(cid, 0, "MOCK" + secrets.token_hex(3).upper(), amt)).start()
    return {"checkoutId": cid, "message": "Prompt sent. Enter your M-Pesa PIN on the phone."}

def api_stk_status(h, b, user, cid):
    c = conn(); r = c.execute("SELECT status,receipt,reason,amount FROM stk WHERE checkout_id=? AND owner=?", (cid, user["phone"])).fetchone(); c.close()
    if not r: raise ApiError(404, "Unknown payment")
    return {"status": r["status"], "receipt": r["receipt"], "reason": r["reason"], "amount": r["amount"]}

def api_callback(h, secret, body):
    if not hmac.compare_digest(secret, CALLBACK_SECRET): raise ApiError(404, "Not found")
    cb = (body.get("Body") or {}).get("stkCallback") or {}
    items = {i.get("Name"): i.get("Value") for i in (cb.get("CallbackMetadata") or {}).get("Item", [])}
    if cb.get("CheckoutRequestID"):
        settle_stk(cb["CheckoutRequestID"], cb.get("ResultCode"), items.get("MpesaReceiptNumber"), items.get("Amount"), cb.get("ResultDesc"))
    return {"ResultCode": 0, "ResultDesc": "Accepted"}

ROUTES = {("POST", "/api/register"): (api_register, False), ("POST", "/api/login"): (api_login, False),
          ("GET", "/api/me"): (api_me, True), ("POST", "/api/logout"): (api_logout, True),
          ("POST", "/api/transfer"): (api_transfer, True), ("GET", "/api/history"): (api_history, True),
          ("POST", "/api/topup"): (api_topup, True)}

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def ip(self):
        if TRUST_PROXY and self.headers.get("X-Forwarded-For"): return self.headers["X-Forwarded-For"].split(",")[0].strip()
        return self.client_address[0]
    def reply(self, code, obj, ctype="application/json"):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(data)), "Access-Control-Allow-Origin": ORIGIN,
                     "Access-Control-Allow-Headers": "Content-Type, Authorization", "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                     "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}.items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)
    def json_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 20_000: raise ApiError(413, "Body too large")
        try: return json.loads(self.rfile.read(n) or b"{}")
        except ValueError: raise ApiError(400, "Invalid JSON")
    def auth(self):
        a = self.headers.get("Authorization", "")
        if not a.startswith("Bearer "): raise ApiError(401, "Please log in")
        c = conn()
        r = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.phone=s.phone WHERE s.token_hash=? AND s.expires>?",
                      (hashlib.sha256(a[7:].encode()).hexdigest(), time.time())).fetchone(); c.close()
        if not r: raise ApiError(401, "Session expired. Log in again.")
        return r
    def handle_any(self, method):
        try:
            path = self.path.split("?")[0]
            if method == "OPTIONS": return self.reply(204, b"")
            rate_limit("g" + self.ip(), 240)
            if method == "GET" and path in ("/", "/index.html", "/app.html"):
                with open(os.path.join(HERE, "app.html"), "rb") as f: return self.reply(200, f.read(), "text/html; charset=utf-8")
            if method == "GET" and path == "/health": return self.reply(200, {"ok": True, "mock": MOCK, "env": ENV})
            if method == "POST" and path.startswith("/hooks/pay/"):
                return self.reply(200, api_callback(self, path.rsplit("/", 1)[1], self.json_body()))
            m = re.fullmatch(r"/api/stk/status/([\w]+)", path)
            if method == "GET" and m: return self.reply(200, api_stk_status(self, {}, self.auth(), m.group(1)))
            route = ROUTES.get((method, path))
            if not route: raise ApiError(404, "Not found")
            fn, needs_auth = route
            if path in ("/api/login", "/api/register"): rate_limit("a" + self.ip(), 15)
            user = self.auth() if needs_auth else None
            self.reply(200, fn(self, self.json_body() if method == "POST" else {}, user))
        except ApiError as e: self.reply(e.code, {"error": e.msg})
        except Exception as e:
            print("ERROR", repr(e)); self.reply(500, {"error": "Server error"})
    def do_GET(self): self.handle_any("GET")
    def do_POST(self): self.handle_any("POST")
    def do_OPTIONS(self): self.handle_any("OPTIONS")

if __name__ == "__main__":
    init_db(); port = int(os.getenv("PORT", "8080"))
    print(("MOCK mode (no real M-Pesa)" if MOCK else f"Daraja {ENV} mode") + f" | http://0.0.0.0:{port}")
    if not MOCK and not os.getenv("CALLBACK_SECRET"): print("WARNING: set CALLBACK_SECRET so the callback URL survives restarts")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
