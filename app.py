#!/usr/bin/env python3
"""
Secure Login System — Flask Web App
=====================================
Features:
  • User registration with bcrypt password hashing
  • Secure login with session management
  • SQL injection protection (parameterised queries via SQLite)
  • Input validation (length, regex, sanitisation)
  • Session-based logout
  • Optional TOTP Two-Factor Authentication (2FA)
  • Brute-force protection (rate limiting login attempts)

Requirements:
  pip install flask bcrypt pyotp qrcode[pil]

Run:
  python app.py
  Open http://127.0.0.1:5000
"""

import os, re, time, sqlite3, secrets, io, base64
from datetime import datetime
from functools import wraps
import bcrypt, pyotp, qrcode
from flask import (
    Flask, request, session, redirect, url_for,
    flash, g, get_flashed_messages
)

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
DATABASE = "secure_login.db"

MAX_ATTEMPTS    = 5
LOCKOUT_MINUTES = 10
failed_attempts: dict = {}

# ── DB ────────────────────────────────────────────────────────────────────────
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, '_database', None)
    if db: db.close()

def init_db():
    with app.app_context():
        get_db().executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE,
                email         TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                totp_secret   TEXT,
                totp_enabled  INTEGER NOT NULL DEFAULT 0,
                created_at    TEXT NOT NULL
            );
        """)
        get_db().commit()

# ── Validation ────────────────────────────────────────────────────────────────
def validate_username(u):
    if not u or len(u) < 3:  return "Username must be at least 3 characters."
    if len(u) > 30:           return "Username must be under 30 characters."
    if not re.match(r'^[a-zA-Z0-9_]+$', u): return "Only letters, numbers, underscores allowed."
    return None

def validate_email(e):
    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', e): return "Enter a valid email address."
    return None

def validate_password(p):
    if len(p) < 8:                        return "Password must be at least 8 characters."
    if not re.search(r'[A-Z]', p):        return "Include at least one uppercase letter."
    if not re.search(r'[a-z]', p):        return "Include at least one lowercase letter."
    if not re.search(r'\d', p):           return "Include at least one digit."
    if not re.search(r'[^a-zA-Z0-9]', p): return "Include at least one special character."
    return None

# ── Rate limiting ─────────────────────────────────────────────────────────────
def is_rate_limited(ip):
    now    = time.time()
    cutoff = now - LOCKOUT_MINUTES * 60
    attempts = [t for t in failed_attempts.get(ip, []) if t > cutoff]
    failed_attempts[ip] = attempts
    return len(attempts) >= MAX_ATTEMPTS

def record_failure(ip):  failed_attempts.setdefault(ip, []).append(time.time())
def clear_failures(ip):  failed_attempts.pop(ip, None)

# ── Auth decorator ────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def deco(*a, **kw):
        if 'user_id' not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for('login'))
        return f(*a, **kw)
    return deco

# ── Shared CSS + helpers ──────────────────────────────────────────────────────
CSS = """
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@700;800&family=DM+Sans:wght@300;400;500&display=swap" rel="stylesheet">
<style>
:root{--bg:#09090f;--sur:#111118;--brd:#1c1c2e;--acc:#00e5a0;--acc2:#00b8d9;--dan:#ff4d6d;--war:#ffd166;--txt:#e8e8f0;--mut:#5a5a7a}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--txt);font-family:'DM Sans',sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;
  background-image:radial-gradient(ellipse at 15% 60%,#00e5a012 0%,transparent 55%),radial-gradient(ellipse at 85% 15%,#00b8d912 0%,transparent 55%)}
.card{background:var(--sur);border:1px solid var(--brd);border-radius:18px;padding:42px;width:100%;max-width:430px;
  box-shadow:0 0 80px #00e5a00d;animation:fu .4s ease}
@keyframes fu{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:none}}
h1{font-family:'Syne',sans-serif;font-size:1.85rem;font-weight:800;
  background:linear-gradient(135deg,var(--acc),var(--acc2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:5px}
.sub{color:var(--mut);font-size:.88rem;margin-bottom:26px}
label{display:block;font-size:.76rem;font-weight:500;color:var(--mut);text-transform:uppercase;letter-spacing:.08em;margin-bottom:5px}
input[type=text],input[type=email],input[type=password]{width:100%;background:#0c0c13;border:1px solid var(--brd);border-radius:9px;
  padding:11px 14px;color:var(--txt);font-family:'DM Sans',sans-serif;font-size:.95rem;transition:.2s;outline:none}
input:focus{border-color:var(--acc);box-shadow:0 0 0 3px #00e5a018}
.fg{margin-bottom:17px}
small{color:var(--mut);font-size:.78rem;display:block;margin-top:4px}
.btn{width:100%;padding:13px;border:none;border-radius:9px;cursor:pointer;font-family:'Syne',sans-serif;font-weight:700;font-size:.98rem;
  background:linear-gradient(135deg,var(--acc),var(--acc2));color:#09090f;transition:.2s;margin-top:6px}
.btn:hover{opacity:.88;transform:translateY(-1px)}.btn:active{transform:none}
.btn-o{background:transparent;color:var(--acc);border:1px solid var(--acc);margin-top:0}
.btn-d{background:var(--dan);color:#fff}
.lnk{text-align:center;margin-top:18px;font-size:.88rem;color:var(--mut)}
.lnk a{color:var(--acc);text-decoration:none;font-weight:500}.lnk a:hover{text-decoration:underline}
.al{padding:11px 15px;border-radius:8px;margin-bottom:16px;font-size:.88rem;border-left:3px solid}
.al-e{background:#ff4d6d12;border-color:var(--dan);color:#ff8fa3}
.al-s{background:#00e5a012;border-color:var(--acc);color:var(--acc)}
.al-w{background:#ffd16612;border-color:var(--war);color:var(--war)}
.al-i{background:#00b8d912;border-color:var(--acc2);color:var(--acc2)}
.bdg{display:inline-block;padding:3px 10px;border-radius:20px;font-size:.72rem;font-weight:700;text-transform:uppercase}
.bdg-on{background:#00e5a018;color:var(--acc);border:1px solid var(--acc)}
.bdg-off{background:#ff4d6d18;color:var(--dan);border:1px solid var(--dan)}
.row{display:flex;justify-content:space-between;align-items:center;padding:11px 0;border-bottom:1px solid var(--brd);font-size:.9rem}
.row:last-child{border:none}.row-l{color:var(--mut)}
.nav{display:flex;gap:8px;margin-bottom:24px;flex-wrap:wrap}
.nav a{color:var(--mut);text-decoration:none;font-size:.82rem;padding:5px 13px;border-radius:20px;border:1px solid var(--brd);transition:.2s}
.nav a:hover,.nav a.active{color:var(--acc);border-color:var(--acc)}
.div{height:1px;background:var(--brd);margin:18px 0}
.qr{text-align:center;margin:18px 0}.qr img{border-radius:12px;border:3px solid var(--acc)}
code{color:var(--acc);background:#00e5a010;padding:2px 7px;border-radius:5px;font-size:.82rem}
</style>
"""

def alerts():
    mp = {"error":"al-e","success":"al-s","warning":"al-w","info":"al-i"}
    return "".join(f'<div class="al {mp.get(c,"al-i")}">{m}</div>'
                   for c, m in get_flashed_messages(with_categories=True))

# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return redirect(url_for('dashboard') if 'user_id' in session else url_for('login'))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username","").strip()
        e = request.form.get("email","").strip().lower()
        p = request.form.get("password","")
        c = request.form.get("confirm","")
        err = validate_username(u) or validate_email(e) or validate_password(p)
        if err: flash(err,"error"); return redirect(url_for('register'))
        if p != c: flash("Passwords do not match.","error"); return redirect(url_for('register'))
        db = get_db()
        if db.execute("SELECT id FROM users WHERE username=?",(u,)).fetchone():
            flash("Username taken.","error"); return redirect(url_for('register'))
        if db.execute("SELECT id FROM users WHERE email=?",(e,)).fetchone():
            flash("Email already registered.","error"); return redirect(url_for('register'))
        h = bcrypt.hashpw(p.encode(), bcrypt.gensalt(rounds=12)).decode()
        db.execute("INSERT INTO users(username,email,password_hash,created_at) VALUES(?,?,?,?)",
                   (u, e, h, datetime.utcnow().isoformat()))
        db.commit()
        flash("Account created! Please log in.","success")
        return redirect(url_for('login'))

    return f"""<!DOCTYPE html><html><head>{CSS}<title>Register</title></head><body>
<div class="card"><h1>Create Account</h1><p class="sub">Secure registration — passwords are bcrypt-hashed.</p>
{alerts()}
<form method="POST">
  <div class="fg"><label>Username</label><input type="text" name="username" placeholder="john_doe" required maxlength="30"></div>
  <div class="fg"><label>Email</label><input type="email" name="email" placeholder="you@example.com" required></div>
  <div class="fg"><label>Password</label><input type="password" name="password" placeholder="Min 8 chars" required>
    <small>Must have uppercase, lowercase, digit &amp; special character.</small></div>
  <div class="fg"><label>Confirm Password</label><input type="password" name="confirm" placeholder="Repeat password" required></div>
  <button class="btn" type="submit">Create Account</button>
</form>
<div class="lnk">Already registered? <a href="/login">Sign in</a></div>
</div></body></html>"""

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr
        if is_rate_limited(ip):
            flash(f"Too many attempts. Wait {LOCKOUT_MINUTES} min.","error")
            return redirect(url_for('login'))
        u  = request.form.get("username","").strip()
        p  = request.form.get("password","")
        tc = request.form.get("totp_code","").strip()
        db   = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?",(u,)).fetchone()
        if not user or not bcrypt.checkpw(p.encode(), user['password_hash'].encode()):
            record_failure(ip)
            rem = max(0, MAX_ATTEMPTS - len(failed_attempts.get(ip,[])))
            flash(f"Invalid credentials. {rem} attempt(s) left.","error")
            return redirect(url_for('login'))
        if user['totp_enabled']:
            if not tc: flash("Enter your 2FA code.","warning"); return redirect(url_for('login'))
            if not pyotp.TOTP(user['totp_secret']).verify(tc, valid_window=1):
                record_failure(ip); flash("Invalid 2FA code.","error"); return redirect(url_for('login'))
        clear_failures(ip)
        session.clear()
        session['user_id']  = user['id']
        session['username'] = user['username']
        session.permanent   = True
        flash(f"Welcome back, {user['username']}!","success")
        return redirect(url_for('dashboard'))

    return f"""<!DOCTYPE html><html><head>{CSS}<title>Sign In</title></head><body>
<div class="card"><h1>Sign In</h1><p class="sub">Protected by bcrypt + rate limiting.</p>
{alerts()}
<form method="POST">
  <div class="fg"><label>Username</label><input type="text" name="username" placeholder="your_username" required></div>
  <div class="fg"><label>Password</label><input type="password" name="password" placeholder="••••••••" required></div>
  <div class="fg"><label>2FA Code <span style="color:var(--mut)">(if enabled)</span></label>
    <input type="text" name="totp_code" placeholder="6-digit code" maxlength="6" autocomplete="off"></div>
  <button class="btn" type="submit">Sign In</button>
</form>
<div class="lnk">No account? <a href="/register">Register here</a></div>
</div></body></html>"""

@app.route("/dashboard")
@login_required
def dashboard():
    user = get_db().execute("SELECT * FROM users WHERE id=?",(session['user_id'],)).fetchone()
    tfa  = '<span class="bdg bdg-on">ENABLED</span>' if user['totp_enabled'] else '<span class="bdg bdg-off">DISABLED</span>'
    return f"""<!DOCTYPE html><html><head>{CSS}<title>Dashboard</title></head><body>
<div class="card" style="max-width:500px"><h1>Dashboard</h1><p class="sub">You are securely logged in.</p>
{alerts()}
<div class="nav"><a href="/dashboard" class="active">Home</a><a href="/setup-2fa">2FA Settings</a><a href="/logout">Logout</a></div>
<div class="row"><span class="row-l">Username</span><strong>{user['username']}</strong></div>
<div class="row"><span class="row-l">Email</span><span>{user['email']}</span></div>
<div class="row"><span class="row-l">Member since</span><span>{user['created_at'][:10]}</span></div>
<div class="row"><span class="row-l">Two-Factor Auth</span>{tfa}</div>
<div class="div"></div>
<a href="/setup-2fa"><button class="btn btn-o" style="width:100%">⚙ Manage 2FA</button></a>
<a href="/logout"><button class="btn btn-d" style="margin-top:10px;width:100%">Sign Out</button></a>
</div></body></html>"""

@app.route("/setup-2fa", methods=["GET","POST"])
@login_required
def setup_2fa():
    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?",(session['user_id'],)).fetchone()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "enable":
            sec = request.form.get("secret","")
            tc  = request.form.get("totp_code","").strip()
            if pyotp.TOTP(sec).verify(tc, valid_window=1):
                db.execute("UPDATE users SET totp_secret=?,totp_enabled=1 WHERE id=?",
                           (sec, session['user_id'])); db.commit()
                flash("2FA enabled!","success")
            else:
                flash("Invalid code — try again.","error")
        elif action == "disable":
            db.execute("UPDATE users SET totp_secret=NULL,totp_enabled=0 WHERE id=?",
                       (session['user_id'],)); db.commit()
            flash("2FA disabled.","warning")
        return redirect(url_for('setup_2fa'))

    if user['totp_enabled']:
        body = '<div class="al al-s">2FA is currently <strong>enabled</strong>.</div><form method="POST"><input type="hidden" name="action" value="disable"><button class="btn btn-d">Disable 2FA</button></form>'
    else:
        sec = pyotp.random_base32()
        uri = pyotp.TOTP(sec).provisioning_uri(name=user['email'], issuer_name="SecureLoginApp")
        img = qrcode.make(uri); buf = io.BytesIO(); img.save(buf,"PNG")
        qr  = base64.b64encode(buf.getvalue()).decode()
        body = f"""<p class="sub">Scan with Google Authenticator / Authy, then enter the code.</p>
<div class="qr"><img src="data:image/png;base64,{qr}" width="190"></div>
<p style="text-align:center;margin-bottom:14px;font-size:.82rem;color:var(--mut)">Manual key: <code>{sec}</code></p>
<form method="POST">
  <input type="hidden" name="action" value="enable">
  <input type="hidden" name="secret" value="{sec}">
  <div class="fg"><label>Verify Code</label><input type="text" name="totp_code" placeholder="6-digit code" maxlength="6" required autocomplete="off"></div>
  <button class="btn">Enable 2FA</button>
</form>"""

    return f"""<!DOCTYPE html><html><head>{CSS}<title>2FA Setup</title></head><body>
<div class="card" style="max-width:460px"><h1>Two-Factor Auth</h1>
{alerts()}
<div class="nav"><a href="/dashboard">← Dashboard</a><a href="/logout">Logout</a></div>
{body}
</div></body></html>"""

@app.route("/logout")
@login_required
def logout():
    session.clear(); flash("Signed out successfully.","info")
    return redirect(url_for('login'))

if __name__ == "__main__":
    init_db()
    print("\n╔══════════════════════════════════════════╗")
    print("║       Secure Login System  🔐            ║")
    print("╚══════════════════════════════════════════╝")
    print("  Open → http://127.0.0.1:5000\n")
    app.run(debug=True, port=5000)