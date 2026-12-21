"""PatPesa backend: accounts, ledger, transfers and real M-Pesa top-ups (Daraja STK Push).
Features: transfers, M-Pesa top-ups, contacts, money requests, savings pots, scheduled payments.
No third-party packages needed (Python 3.9+). Run:  python patpesa_server.py

Environment variables
  PORT=8080  DB_PATH=patpesa.db  ALLOWED_ORIGIN=*  (set to your site URL in production)
  MPESA_ENV=sandbox|production   MPESA_CONSUMER_KEY  MPESA_CONSUMER_SECRET
  MPESA_SHORTCODE  MPESA_PARTYB (Till number, only for Buy Goods)  MPESA_PASSKEY  MPESA_TXN_TYPE=CustomerPayBillOnline|CustomerBuyGoodsOnline
  PUBLIC_URL=https://your-public-https-host      (Safaricom calls PUBLIC_URL/hooks/pay/<CALLBACK_SECRET>; the URL must be HTTPS and must not contain "mpesa" or "safaricom")
  CALLBACK_SECRET=long-random-string             (keep private; part of the callback URL)
  TRUST_PROXY=1 if behind a proxy that sets X-Forwarded-For
  Withdrawals: MPESA_INITIATOR (default testapi)  MPESA_INITIATOR_PASSWORD  mpesa_cert.cer in the app folder (Safaricom public certificate)
  MPESA_B2C_SHORTCODE  MPESA_B2C_PATH  WITHDRAW_FEE_PCT=1  WITHDRAW_FEE_MIN_KES=5  WITHDRAW_DAILY_KES=70000
  MOCK=1  fake M-Pesa prompts that succeed after 5 seconds (testing only)
"""
import os, re, json, calendar, contextlib, time, hmac, hashlib, secrets, sqlite3, threading, base64, urllib.request, urllib.error
from decimal import Decimal, InvalidOperation
from datetime import datetime, timedelta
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
INITIATOR, INITIATOR_PW = os.getenv("MPESA_INITIATOR", "testapi"), os.getenv("MPESA_INITIATOR_PASSWORD", "")
CERT_PATH = os.getenv("MPESA_CERT_PATH", os.path.join(HERE, "mpesa_cert.cer"))
CRED_OVERRIDE = os.getenv("MPESA_SECURITY_CREDENTIAL", "")   # optional: pre-encrypted credential instead of password + certificate
B2C_SHORTCODE = os.getenv("MPESA_B2C_SHORTCODE", "600989")
B2C_PATH = os.getenv("MPESA_B2C_PATH", "/mpesa/b2c/v1/paymentrequest")
B2C_COMMAND = os.getenv("MPESA_B2C_COMMAND", "BusinessPayment")
WD_FEE_PCT, WD_FEE_MIN, WD_MIN, WD_DAILY = float(os.getenv("WITHDRAW_FEE_PCT", "1")), int(os.getenv("WITHDRAW_FEE_MIN_KES", "5")), 10, int(os.getenv("WITHDRAW_DAILY_KES", "70000"))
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

    CREATE TABLE IF NOT EXISTS devices(token_hash TEXT PRIMARY KEY, phone TEXT NOT NULL REFERENCES users(phone), expires REAL NOT NULL, created REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS withdrawals(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, msisdn TEXT NOT NULL, amount INTEGER NOT NULL,
      fee INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', orig_id TEXT UNIQUE NOT NULL, conv_id TEXT, receipt TEXT, reason TEXT, created REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS wd_o ON withdrawals(owner, created);
    CREATE TABLE IF NOT EXISTS contacts(owner TEXT NOT NULL, phone TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(owner, phone));
    CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT, requester TEXT NOT NULL, payer TEXT NOT NULL, amount INTEGER NOT NULL,
      note TEXT, status TEXT NOT NULL DEFAULT 'pending', ts REAL NOT NULL, tx_code TEXT);
    CREATE INDEX IF NOT EXISTS rq_p ON requests(payer, status); CREATE INDEX IF NOT EXISTS rq_r ON requests(requester, status);
    CREATE TABLE IF NOT EXISTS pots(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, name TEXT NOT NULL, target INTEGER NOT NULL DEFAULT 0,
      balance INTEGER NOT NULL DEFAULT 0 CHECK(balance>=0), created REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS pots_o ON pots(owner);
    CREATE TABLE IF NOT EXISTS schedules(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, to_phone TEXT NOT NULL, amount INTEGER NOT NULL,
      note TEXT, next_run REAL NOT NULL, repeat TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, last_status TEXT, created REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS sch_due ON schedules(active, next_run);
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
def http_json(req, timeout=30):
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r: return json.loads(r.read())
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
        today = c.execute("SELECT COALESCE(SUM(amount),0) FROM tx WHERE sender=? AND kind='TRANSFER' AND ts>?", (me["phone"], time.time() - 86400)).fetchone()[0]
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


# ---------- v2 helpers ----------
NAIROBI = ZoneInfo("Africa/Nairobi")

@contextlib.contextmanager
def txn():
    c = conn(); c.execute("BEGIN IMMEDIATE")
    try:
        yield c; c.execute("COMMIT")
    except ApiError as e:
        c.execute("COMMIT" if getattr(e, "keep", False) else "ROLLBACK"); raise
    except Exception:
        try: c.execute("ROLLBACK")
        except Exception: pass
        raise
    finally: c.close()

def pin_ok(c, phone, pin):
    me = c.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
    try: check_pin(c, me, pin)
    except ApiError as e: e.keep = True; raise
    return me

def to_int(v):
    try: return int(v)
    except Exception: raise ApiError(400, "Invalid id")

def clean(v, n):
    return v.strip()[:n] if isinstance(v, str) else ""

def core_send(c, me, to, amt, note, kind="TRANSFER"):
    """Move money inside an open transaction. All checks happen before any write."""
    if amt > MAX_TX: raise ApiError(400, "Above the single transaction limit")
    if to == me: raise ApiError(400, "You cannot send to yourself")
    if not c.execute("SELECT 1 FROM users WHERE phone=?", (to,)).fetchone(): raise ApiError(404, "Recipient is not registered")
    fee = fee_for(amt)
    today = c.execute("SELECT COALESCE(SUM(amount),0) FROM tx WHERE sender=? AND kind='TRANSFER' AND ts>?", (me, time.time() - 86400)).fetchone()[0]
    if today + amt > DAILY_LIMIT: raise ApiError(400, "Daily limit reached")
    if c.execute("SELECT balance FROM users WHERE phone=?", (me,)).fetchone()[0] < amt + fee: raise ApiError(400, "Insufficient balance")
    c.execute("UPDATE users SET balance=balance-? WHERE phone=?", (amt + fee, me))
    c.execute("UPDATE users SET balance=balance+? WHERE phone=?", (amt, to))
    for _ in range(5):
        code = new_code()
        try:
            c.execute("INSERT INTO tx VALUES(?,?,?,?,?,?,?,?)", (code, kind, me, to, amt, fee, note[:60], time.time())); return code, fee
        except sqlite3.IntegrityError: continue
    raise ApiError(500, "Could not create receipt")

def wallet_tx(c, kind, sender, receiver, amt, note):
    for _ in range(5):
        code = new_code()
        try:
            c.execute("INSERT INTO tx VALUES(?,?,?,?,?,0,?,?)", (code, kind, sender, receiver, amt, note[:60], time.time())); return code
        except sqlite3.IntegrityError: continue
    raise ApiError(500, "Could not create receipt")

# ---------- contacts ----------
def api_con_list(h, b, user):
    c = conn(); r = c.execute("SELECT phone,name FROM contacts WHERE owner=? ORDER BY name COLLATE NOCASE", (user["phone"],)).fetchall(); c.close()
    return {"items": [{"phone": x["phone"], "name": x["name"]} for x in r]}

def api_con_save(h, b, user):
    phone, name = norm_phone(b.get("phone")), clean(b.get("name"), 30)
    if not phone: raise ApiError(400, "Enter a valid Kenyan number")
    if not name: raise ApiError(400, "Enter a name")
    c = conn()
    try:
        if not c.execute("SELECT 1 FROM contacts WHERE owner=? AND phone=?", (user["phone"], phone)).fetchone() and \
           c.execute("SELECT COUNT(*) FROM contacts WHERE owner=?", (user["phone"],)).fetchone()[0] >= 200: raise ApiError(400, "Contact limit reached")
        c.execute("INSERT OR REPLACE INTO contacts VALUES(?,?,?)", (user["phone"], phone, name))
    finally: c.close()
    return {"ok": True}

def api_con_del(h, b, user):
    c = conn(); c.execute("DELETE FROM contacts WHERE owner=? AND phone=?", (user["phone"], norm_phone(b.get("phone")))); c.close(); return {"ok": True}

def api_lookup(h, b, user):
    rate_limit("l" + user["phone"], 30)
    p = norm_phone(b.get("phone")); c = conn()
    r = bool(p) and c.execute("SELECT 1 FROM users WHERE phone=?", (p,)).fetchone() is not None; c.close()
    return {"registered": r}

# ---------- money requests ----------
def api_req_create(h, b, user):
    payer, amt, note = norm_phone(b.get("from")), to_cents(b.get("amount")), clean(b.get("note"), 60)
    if not payer: raise ApiError(400, "Invalid number")
    if payer == user["phone"]: raise ApiError(400, "You cannot request money from yourself")
    if amt > MAX_TX: raise ApiError(400, "Above the single transaction limit")
    c = conn()
    try:
        if not c.execute("SELECT 1 FROM users WHERE phone=?", (payer,)).fetchone(): raise ApiError(404, "That number is not registered")
        if c.execute("SELECT COUNT(*) FROM requests WHERE requester=? AND status='pending'", (user["phone"],)).fetchone()[0] >= 20: raise ApiError(400, "Too many open requests")
        cur = c.execute("INSERT INTO requests(requester,payer,amount,note,ts) VALUES(?,?,?,?,?)", (user["phone"], payer, amt, note, time.time()))
        return {"id": cur.lastrowid}
    finally: c.close()

def api_req_list(h, b, user):
    c = conn()
    def q(me_col, other_col):
        return [{"id": r["id"], "phone": r["o"], "name": r["n"], "amount": kes(r["amount"]), "note": r["note"], "status": r["status"], "ts": r["ts"]}
                for r in c.execute(f"SELECT r.*, r.{other_col} AS o, u.name AS n FROM requests r JOIN users u ON u.phone=r.{other_col} "
                                   f"WHERE r.{me_col}=? ORDER BY (r.status='pending') DESC, r.ts DESC LIMIT 30", (user["phone"],)).fetchall()]
    out = {"incoming": q("payer", "requester"), "outgoing": q("requester", "payer")}; c.close(); return out

def api_req_pay(h, b, user):
    rid = to_int(b.get("id"))
    with txn() as c:
        me = pin_ok(c, user["phone"], b.get("pin"))
        r = c.execute("SELECT * FROM requests WHERE id=? AND payer=? AND status='pending'", (rid, me["phone"])).fetchone()
        if not r: raise ApiError(404, "Request not found or already handled")
        code, fee = core_send(c, me["phone"], r["requester"], r["amount"], ("Request: " + (r["note"] or ""))[:60])
        c.execute("UPDATE requests SET status='paid', tx_code=? WHERE id=?", (code, rid))
        bal = c.execute("SELECT balance FROM users WHERE phone=?", (me["phone"],)).fetchone()[0]
    return {"code": code, "amount": kes(r["amount"]), "fee": kes(fee), "balance": kes(bal)}

def req_close(user, b, who_col, status):
    c = conn()
    n = c.execute(f"UPDATE requests SET status=? WHERE id=? AND {who_col}=? AND status='pending'", (status, to_int(b.get("id")), user["phone"])).rowcount; c.close()
    if not n: raise ApiError(404, "Request not found or already handled")
    return {"ok": True}
def api_req_decline(h, b, user): return req_close(user, b, "payer", "declined")
def api_req_cancel(h, b, user): return req_close(user, b, "requester", "cancelled")

# ---------- savings pots ----------
def api_pot_list(h, b, user):
    c = conn(); r = c.execute("SELECT * FROM pots WHERE owner=? ORDER BY id", (user["phone"],)).fetchall(); c.close()
    return {"items": [{"id": p["id"], "name": p["name"], "target": kes(p["target"]), "balance": kes(p["balance"])} for p in r]}

def api_pot_create(h, b, user):
    name = clean(b.get("name"), 30)
    if not name: raise ApiError(400, "Give the pot a name")
    target = to_cents(b["target"]) if str(b.get("target") or "").strip() else 0
    c = conn()
    try:
        if c.execute("SELECT COUNT(*) FROM pots WHERE owner=?", (user["phone"],)).fetchone()[0] >= 10: raise ApiError(400, "You can have up to 10 pots")
        return {"id": c.execute("INSERT INTO pots(owner,name,target,created) VALUES(?,?,?,?)", (user["phone"], name, target, time.time())).lastrowid}
    finally: c.close()

def api_pot_move(h, b, user):
    pid, amt, d = to_int(b.get("id")), to_cents(b.get("amount")), b.get("direction")
    if d not in ("in", "out"): raise ApiError(400, "Invalid direction")
    with txn() as c:
        p = c.execute("SELECT * FROM pots WHERE id=? AND owner=?", (pid, user["phone"])).fetchone()
        if not p: raise ApiError(404, "Pot not found")
        if d == "in":
            if c.execute("SELECT balance FROM users WHERE phone=?", (user["phone"],)).fetchone()[0] < amt: raise ApiError(400, "Insufficient wallet balance")
            c.execute("UPDATE users SET balance=balance-? WHERE phone=?", (amt, user["phone"]))
            c.execute("UPDATE pots SET balance=balance+? WHERE id=?", (amt, pid))
            code = wallet_tx(c, "POT_IN", user["phone"], None, amt, "To pot: " + p["name"])
        else:
            if p["balance"] < amt: raise ApiError(400, "Not enough in this pot")
            c.execute("UPDATE pots SET balance=balance-? WHERE id=?", (amt, pid))
            c.execute("UPDATE users SET balance=balance+? WHERE phone=?", (amt, user["phone"]))
            code = wallet_tx(c, "POT_OUT", None, user["phone"], amt, "From pot: " + p["name"])
        bal = c.execute("SELECT balance FROM users WHERE phone=?", (user["phone"],)).fetchone()[0]
    return {"code": code, "balance": kes(bal)}

def api_pot_delete(h, b, user):
    pid = to_int(b.get("id"))
    with txn() as c:
        p = c.execute("SELECT * FROM pots WHERE id=? AND owner=?", (pid, user["phone"])).fetchone()
        if not p: raise ApiError(404, "Pot not found")
        if p["balance"] > 0:
            c.execute("UPDATE users SET balance=balance+? WHERE phone=?", (p["balance"], user["phone"]))
            wallet_tx(c, "POT_OUT", None, user["phone"], p["balance"], "Closed pot: " + p["name"])
        c.execute("DELETE FROM pots WHERE id=?", (pid,))
    return {"ok": True}

# ---------- scheduled payments ----------
def add_period(ts, repeat):
    d = datetime.fromtimestamp(ts, NAIROBI)
    if repeat == "daily": d += timedelta(days=1)
    elif repeat == "weekly": d += timedelta(days=7)
    else:
        m = d.month % 12 + 1; y = d.year + (1 if d.month == 12 else 0)
        d = d.replace(year=y, month=m, day=min(d.day, calendar.monthrange(y, m)[1]))
    return d.timestamp()

def api_sch_create(h, b, user):
    to, amt, note = norm_phone(b.get("to")), to_cents(b.get("amount")), clean(b.get("note"), 40)
    rep = b.get("repeat", "once")
    if rep not in ("once", "daily", "weekly", "monthly"): raise ApiError(400, "Invalid repeat option")
    if not to: raise ApiError(400, "Invalid recipient number")
    if to == user["phone"]: raise ApiError(400, "You cannot send to yourself")
    if amt > MAX_TX: raise ApiError(400, "Above the single transaction limit")
    try: at = float(b.get("at"))
    except Exception: raise ApiError(400, "Pick a date and time")
    now = time.time()
    if at > now + 366 * 86400: raise ApiError(400, "Choose a date within the next year")
    at = max(at, now + 5)
    with txn() as c:
        me = pin_ok(c, user["phone"], b.get("pin"))
        if not c.execute("SELECT 1 FROM users WHERE phone=?", (to,)).fetchone(): raise ApiError(404, "Recipient is not registered")
        if c.execute("SELECT COUNT(*) FROM schedules WHERE owner=? AND active=1", (me["phone"],)).fetchone()[0] >= 10: raise ApiError(400, "Up to 10 active schedules")
        sid = c.execute("INSERT INTO schedules(owner,to_phone,amount,note,next_run,repeat,created) VALUES(?,?,?,?,?,?,?)",
                        (me["phone"], to, amt, note, at, rep, now)).lastrowid
    return {"id": sid}

def api_sch_list(h, b, user):
    c = conn(); r = c.execute("SELECT * FROM schedules WHERE owner=? ORDER BY active DESC, next_run LIMIT 40", (user["phone"],)).fetchall(); c.close()
    return {"items": [{"id": s["id"], "to": s["to_phone"], "amount": kes(s["amount"]), "note": s["note"], "next": s["next_run"],
                       "repeat": s["repeat"], "active": bool(s["active"]), "last": s["last_status"]} for s in r]}

def api_sch_cancel(h, b, user):
    c = conn(); n = c.execute("UPDATE schedules SET active=0, last_status=COALESCE(last_status,'Cancelled') WHERE id=? AND owner=? AND active=1",
                              (to_int(b.get("id")), user["phone"])).rowcount; c.close()
    if not n: raise ApiError(404, "Schedule not found")
    return {"ok": True}

def run_schedules():
    now = time.time(); c = conn()
    ids = [r[0] for r in c.execute("SELECT id FROM schedules WHERE active=1 AND next_run<=?", (now,)).fetchall()]; c.close()
    for sid in ids:
        try:
            with txn() as c:
                s = c.execute("SELECT * FROM schedules WHERE id=? AND active=1 AND next_run<=?", (sid, now)).fetchone()
                if not s: continue
                try:
                    code, fee = core_send(c, s["owner"], s["to_phone"], s["amount"], ("Scheduled: " + (s["note"] or ""))[:60]); status = "Paid " + code
                except ApiError as e: status = "Failed: " + e.msg
                if s["repeat"] == "once": c.execute("UPDATE schedules SET active=0, last_status=? WHERE id=?", (status, sid))
                else:
                    nxt = s["next_run"]
                    while nxt <= now: nxt = add_period(nxt, s["repeat"])
                    c.execute("UPDATE schedules SET next_run=?, last_status=? WHERE id=?", (nxt, status, sid))
        except Exception as e: print("SCHEDULE ERROR", sid, repr(e))


SANDBOX_WD_TIMEOUT = 600
def sweep_withdrawals(max_age=SANDBOX_WD_TIMEOUT):
    """Sandbox only: no money really moves there, so a payout with no result is returned to the wallet. Production items stay held for manual checking."""
    if ENV != "sandbox" or MOCK: return
    c = conn(); ids = [r[0] for r in c.execute("SELECT orig_id FROM withdrawals WHERE status IN ('pending','review') AND created<?", (time.time() - max_age,)).fetchall()]; c.close()
    for o in ids: settle_b2c(o, 1, None, "No result from the M-Pesa sandbox, so your money was returned")

def scheduler_loop():
    while True:
        time.sleep(20)
        try: run_schedules(); sweep_withdrawals()
        except Exception as e: print("SCHEDULER ERROR", repr(e))


# ---------- fingerprint / device login ----------
DEVICE_SECS = 30 * 86400
def api_dev_enable(h, b, user):
    tok = secrets.token_urlsafe(32); now = time.time()
    with txn() as c:
        me = pin_ok(c, user["phone"], b.get("pin"))
        c.execute("DELETE FROM devices WHERE expires<?", (now,))
        c.execute("DELETE FROM devices WHERE phone=? AND token_hash NOT IN (SELECT token_hash FROM devices WHERE phone=? ORDER BY created DESC LIMIT 4)", (me["phone"], me["phone"]))
        c.execute("INSERT INTO devices VALUES(?,?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), me["phone"], now + DEVICE_SECS, now))
    return {"deviceToken": tok}

def api_dev_login(h, b, user):
    t = b.get("deviceToken"); now = time.time()
    if not isinstance(t, str) or not t: raise ApiError(401, "Fingerprint login expired. Use your PIN.")
    c = conn()
    try:
        u = c.execute("SELECT u.* FROM devices d JOIN users u ON u.phone=d.phone WHERE d.token_hash=? AND d.expires>?", (hashlib.sha256(t.encode()).hexdigest(), now)).fetchone()
        if not u: raise ApiError(401, "Fingerprint login expired. Use your PIN.")
        if u["locked_until"] > now: raise ApiError(429, "Account locked. Try again later.")
        tok = secrets.token_urlsafe(32)
        c.execute("DELETE FROM sessions WHERE expires<?", (now,))
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), u["phone"], now + SESSION_SECS))
        return {"token": tok, "phone": u["phone"], "name": u["name"], "balance": kes(u["balance"])}
    finally: c.close()

def api_dev_disable(h, b, user):
    c = conn(); c.execute("DELETE FROM devices WHERE phone=?", (user["phone"],)); c.close(); return {"ok": True}


# ---------- change PIN ----------
def api_pin_change(h, b, user):
    new = str(b.get("newPin", ""))
    if not re.fullmatch(r"\d{4,6}", new): raise ApiError(400, "New PIN must be 4 to 6 digits")
    if new == str(b.get("pin", "")): raise ApiError(400, "New PIN must be different")
    salt = secrets.token_bytes(16); cur = h.headers.get("Authorization", "")[7:]
    with txn() as c:
        me = pin_ok(c, user["phone"], b.get("pin"))
        c.execute("UPDATE users SET pin_hash=?, salt=?, failed=0 WHERE phone=?", (hash_pin(new, salt), salt, me["phone"]))
        c.execute("DELETE FROM sessions WHERE phone=? AND token_hash<>?", (me["phone"], hashlib.sha256(cur.encode()).hexdigest()))
        c.execute("DELETE FROM devices WHERE phone=?", (me["phone"],))
    return {"ok": True}


# ---------- withdraw to M-Pesa (Daraja B2C) ----------
class Ambiguous(Exception): pass

def _der(b, i):
    l = b[i + 1]
    if l & 0x80: n = l & 0x7F; return b[i], i + 2 + n, int.from_bytes(b[i + 2:i + 2 + n], "big")
    return b[i], i + 2, l

def rsa_public_from_cert(data):
    if b"-----BEGIN" in data: data = base64.b64decode(b"".join(data.split(b"-----")[2].split()))
    k = data.find(bytes.fromhex("06092A864886F70D010101"))
    if k < 0: raise ValueError("No RSA key in certificate")
    i = k + 11
    if data[i] == 0x05: i += 2
    t, s, l = _der(data, i); assert t == 0x03; i = s + 1          # BIT STRING, skip unused-bits byte
    t, s, l = _der(data, i); assert t == 0x30; i = s              # SEQUENCE
    t, s, l = _der(data, i); assert t == 0x02; n = int.from_bytes(data[s:s + l], "big"); i = s + l
    t, s, l = _der(data, i); assert t == 0x02; e = int.from_bytes(data[s:s + l], "big")
    return n, e

def security_credential(password, cert_bytes):
    n, e = rsa_public_from_cert(cert_bytes); k = (n.bit_length() + 7) // 8; m = password.encode()
    if len(m) > k - 11: raise ValueError("Password too long")
    ps = b""
    while len(ps) < k - 3 - len(m): ps += bytes(x for x in secrets.token_bytes(k) if x)
    ps = ps[:k - 3 - len(m)]
    return base64.b64encode(pow(int.from_bytes(b"\x00\x02" + ps + b"\x00" + m, "big"), e, n).to_bytes(k, "big")).decode()

def b2c_ready():
    if MOCK: return True
    if not (KEY and SECRET and PUBLIC_URL) or re.search(r"mpesa|m-pesa|safaricom", PUBLIC_URL, re.I): return False
    return bool(CRED_OVERRIDE) or (bool(INITIATOR_PW) and os.path.exists(CERT_PATH))

def send_b2c(orig_id, msisdn, amount):
    """Returns ConversationID. Raises ApiError when Safaricom clearly rejected it, Ambiguous when the outcome is unknown."""
    cred = CRED_OVERRIDE
    if not cred:
        with open(CERT_PATH, "rb") as f: cred = security_credential(INITIATOR_PW, f.read())
    token = daraja_token()
    body = {"OriginatorConversationID": orig_id, "InitiatorName": INITIATOR, "SecurityCredential": cred, "CommandID": B2C_COMMAND, "Amount": amount,
            "PartyA": B2C_SHORTCODE, "PartyB": msisdn, "Remarks": "PatPesa withdrawal", "Occassion": "PatPesa",
            "QueueTimeOutURL": f"{PUBLIC_URL}/hooks/b2c/{CALLBACK_SECRET}/timeout", "ResultURL": f"{PUBLIC_URL}/hooks/b2c/{CALLBACK_SECRET}/result"}
    try:
        j = http_json(urllib.request.Request(BASE + B2C_PATH, data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}), timeout=60)
    except Exception as e:
        print("B2C NETWORK ERROR", orig_id, repr(e)); raise Ambiguous()
    print("B2C RESPONSE", orig_id, json.dumps({k: j.get(k) for k in ("ResponseCode", "ResponseDescription", "errorCode", "errorMessage")}))
    if str(j.get("ResponseCode")) == "0": return j.get("ConversationID")
    msg = j.get("errorMessage") or j.get("ResponseDescription") or ""
    if j.get("ResponseCode") is not None or (j.get("errorCode") and not re.match(r"HTTP 5", msg)): raise ApiError(400, "M-Pesa rejected the withdrawal: " + (msg or "unknown reason"))
    print("B2C UNCLEAR", orig_id, msg); raise Ambiguous()

def settle_b2c(orig_id, result_code, receipt=None, desc=None, conv_id=None):
    """Idempotent. Success records the payout; failure refunds the held money. Timeout never refunds."""
    with txn() as c:
        w = c.execute("SELECT * FROM withdrawals WHERE orig_id=?", (orig_id,)).fetchone()
        if not w or w["status"] not in ("pending", "review"): return
        if result_code is None:
            c.execute("UPDATE withdrawals SET status='review', reason='Waiting for M-Pesa result' WHERE id=?", (w["id"],)); return
        if int(result_code) == 0:
            c.execute("UPDATE withdrawals SET status='success', receipt=?, conv_id=COALESCE(?,conv_id) WHERE id=?", (receipt, conv_id, w["id"]))
            c.execute("INSERT INTO tx(code,kind,sender,receiver,amount,fee,note,ts) VALUES(?,?,?,?,?,?,?,?)",
                      (new_code(), "MPESA_WITHDRAW", w["owner"], None, w["amount"], w["fee"], ("To M-Pesa +" + w["msisdn"] + " " + (receipt or ""))[:60], time.time()))
        else:
            c.execute("UPDATE users SET balance=balance+? WHERE phone=?", (w["amount"] + w["fee"], w["owner"]))
            c.execute("UPDATE withdrawals SET status='failed', reason=? WHERE id=?", ((desc or "Failed")[:120], w["id"]))

def wd_fee(amt_cents): return max(int(round(amt_cents * WD_FEE_PCT / 100)), WD_FEE_MIN * 100)

def api_withdraw_info(h, b, user):
    c = conn()
    nums = [user["phone"]] + [r[0] for r in c.execute("SELECT DISTINCT msisdn FROM stk WHERE owner=? AND status='success'", (user["phone"],)).fetchall() if r[0] != user["phone"]]
    rows = c.execute("SELECT * FROM withdrawals WHERE owner=? ORDER BY id DESC LIMIT 10", (user["phone"],)).fetchall(); c.close()
    return {"enabled": b2c_ready(), "min": WD_MIN, "feePct": WD_FEE_PCT, "feeMin": WD_FEE_MIN, "numbers": nums,
            "items": [{"id": w["id"], "amount": kes(w["amount"]), "fee": kes(w["fee"]), "to": w["msisdn"], "status": w["status"], "receipt": w["receipt"], "reason": w["reason"], "ts": w["created"]} for w in rows]}

def api_withdraw(h, b, user):
    rate_limit("w" + user["phone"], 5)
    if not b2c_ready(): raise ApiError(503, "Withdrawals are not set up on the server yet")
    try: amt = int(Decimal(str(b.get("amount"))))
    except Exception: raise ApiError(400, "Amount must be a whole number of shillings")
    if not WD_MIN <= amt <= 150_000: raise ApiError(400, f"Amount must be between {WD_MIN} and 150,000")
    msisdn = norm_phone(b.get("phone") or user["phone"])
    if not msisdn: raise ApiError(400, "Invalid M-Pesa number")
    cents = amt * 100; fee = wd_fee(cents); orig = secrets.token_hex(12)
    with txn() as c:
        me = pin_ok(c, user["phone"], b.get("pin"))
        allowed = {me["phone"]} | {r[0] for r in c.execute("SELECT msisdn FROM stk WHERE owner=? AND status='success'", (me["phone"],)).fetchall()}
        if msisdn not in allowed: raise ApiError(400, "You can only withdraw to your own number or a number you have topped up from")
        if c.execute("SELECT COUNT(*) FROM withdrawals WHERE owner=? AND status IN ('pending','review')", (me["phone"],)).fetchone()[0] >= 2:
            raise ApiError(429, "Wait for your earlier withdrawals to finish")
        if c.execute("SELECT COALESCE(SUM(amount),0) FROM withdrawals WHERE owner=? AND status<>'failed' AND created>?", (me["phone"], time.time() - 86400)).fetchone()[0] + cents > WD_DAILY * 100:
            raise ApiError(400, "Daily withdrawal limit reached")
        if me["balance"] < cents + fee: raise ApiError(400, "Insufficient balance (the fee is added to the amount)")
        c.execute("UPDATE users SET balance=balance-? WHERE phone=?", (cents + fee, me["phone"]))
        wid = c.execute("INSERT INTO withdrawals(owner,msisdn,amount,fee,orig_id,created) VALUES(?,?,?,?,?,?)", (me["phone"], msisdn, cents, fee, orig, time.time())).lastrowid
        bal = c.execute("SELECT balance FROM users WHERE phone=?", (me["phone"],)).fetchone()[0]
    if MOCK:
        threading.Timer(5, lambda: settle_b2c(orig, 0, "MOCK" + secrets.token_hex(3).upper())).start()
    else:
        try:
            conv = send_b2c(orig, msisdn, amt)
            c = conn(); c.execute("UPDATE withdrawals SET conv_id=? WHERE id=?", (conv, wid)); c.close()
        except ApiError as e:
            settle_b2c(orig, 1, None, e.msg); raise
        except Ambiguous:
            settle_b2c(orig, None)
        except Exception as e:
            print("B2C ERROR", repr(e)); settle_b2c(orig, 1, None, "Could not start the withdrawal"); raise ApiError(502, "Could not start the withdrawal. Your money was returned.")
    return {"id": wid, "amount": kes(cents), "fee": kes(fee), "balance": kes(bal), "message": "Withdrawal started. The money is held until M-Pesa confirms."}

def api_b2c_callback(secret, kind, body):
    if not hmac.compare_digest(secret, CALLBACK_SECRET): raise ApiError(404, "Not found")
    r = body.get("Result") or {}
    orig = r.get("OriginatorConversationID")
    print("B2C CALLBACK", kind, orig, r.get("ResultCode"), r.get("ResultDesc"))
    if orig:
        if kind == "timeout": settle_b2c(orig, None)
        else: settle_b2c(orig, r.get("ResultCode"), r.get("TransactionID"), r.get("ResultDesc"), r.get("ConversationID"))
    return {"ResultCode": 0, "ResultDesc": "Accepted"}

ROUTES = {("POST", "/api/register"): (api_register, False), ("POST", "/api/login"): (api_login, False),
          ("GET", "/api/me"): (api_me, True), ("POST", "/api/logout"): (api_logout, True),
          ("POST", "/api/transfer"): (api_transfer, True), ("GET", "/api/history"): (api_history, True),
          ("POST", "/api/topup"): (api_topup, True)}

ROUTES.update({("GET", "/api/withdraw/info"): (api_withdraw_info, True), ("POST", "/api/withdraw"): (api_withdraw, True),("POST", "/api/pin/change"): (api_pin_change, True),("POST", "/api/device/enable"): (api_dev_enable, True), ("POST", "/api/device/login"): (api_dev_login, False),
  ("POST", "/api/device/disable"): (api_dev_disable, True),("GET", "/api/contacts"): (api_con_list, True), ("POST", "/api/contacts/save"): (api_con_save, True),
  ("POST", "/api/contacts/delete"): (api_con_del, True), ("POST", "/api/lookup"): (api_lookup, True),
  ("POST", "/api/requests/create"): (api_req_create, True), ("GET", "/api/requests"): (api_req_list, True),
  ("POST", "/api/requests/pay"): (api_req_pay, True), ("POST", "/api/requests/decline"): (api_req_decline, True),
  ("POST", "/api/requests/cancel"): (api_req_cancel, True),
  ("GET", "/api/pots"): (api_pot_list, True), ("POST", "/api/pots/create"): (api_pot_create, True),
  ("POST", "/api/pots/move"): (api_pot_move, True), ("POST", "/api/pots/delete"): (api_pot_delete, True),
  ("GET", "/api/schedules"): (api_sch_list, True), ("POST", "/api/schedules/create"): (api_sch_create, True),
  ("POST", "/api/schedules/cancel"): (api_sch_cancel, True)})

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
            m = re.fullmatch(r"/hooks/b2c/([\w-]+)/(result|timeout)", path)
            if method == "POST" and m: return self.reply(200, api_b2c_callback(m.group(1), m.group(2), self.json_body()))
            m = re.fullmatch(r"/api/stk/status/([\w]+)", path)
            if method == "GET" and m: return self.reply(200, api_stk_status(self, {}, self.auth(), m.group(1)))
            route = ROUTES.get((method, path))
            if not route: raise ApiError(404, "Not found")
            fn, needs_auth = route
            if path in ("/api/login", "/api/register", "/api/device/login"): rate_limit("a" + self.ip(), 15)
            user = self.auth() if needs_auth else None
            self.reply(200, fn(self, self.json_body() if method == "POST" else {}, user))
        except ApiError as e: self.reply(e.code, {"error": e.msg})
        except Exception as e:
            print("ERROR", repr(e)); self.reply(500, {"error": "Server error"})
    def do_GET(self): self.handle_any("GET")
    def do_POST(self): self.handle_any("POST")
    def do_OPTIONS(self): self.handle_any("OPTIONS")

if __name__ == "__main__":
    init_db(); threading.Thread(target=scheduler_loop, daemon=True).start(); port = int(os.getenv("PORT", "8080"))
    print(("MOCK mode (no real M-Pesa)" if MOCK else f"Daraja {ENV} mode") + f" | http://0.0.0.0:{port}")
    if not MOCK and not os.getenv("CALLBACK_SECRET"): print("WARNING: set CALLBACK_SECRET so the callback URL survives restarts")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
