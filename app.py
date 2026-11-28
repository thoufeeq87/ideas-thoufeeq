"""
Ideas page for thoufeeq.ae  -  private dashboard that shows content/tool ideas
found by the n8n workflow in Reddit posts.

Environment variables (set them in Coolify):
  ADMIN_PASSWORD  password for the login page            (required)
  INGEST_TOKEN    secret token n8n uses to send ideas    (required)
  SECRET_KEY      long random text used to sign cookies  (required)
  DATA_DIR        folder for the database (default /data, mount a volume here)
  COOKIE_SECURE   "1" when served over https (default 1)
"""
import hmac
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone

from flask import (Flask, abort, g, jsonify, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix

# ----------------------------------------------------------------- settings
# The three websites. Key = short name used by the n8n workflow.
SITES = {
    "thoufai": {"label": "thoufai.com", "color": "#6d4aff"},
    "thoufedu": {"label": "thoufedu.com", "color": "#0e9f6e"},
    "gccbaby": {"label": "gccbaby.com", "color": "#e8590c"},
}
TYPES = {"content": "Content idea", "tool": "Tool idea"}
STATUSES = ("new", "saved", "dismissed")
PAGE_SIZE = 40

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
INGEST_TOKEN = os.environ.get("INGEST_TOKEN", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "")
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "ideas.db")

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config.update(
    SECRET_KEY=SECRET_KEY or secrets.token_hex(32),  # random per start if unset
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 30,
    MAX_CONTENT_LENGTH=1024 * 1024,
)


# ----------------------------------------------------------------- database
def db():
    if "db" not in g:
        os.makedirs(DATA_DIR, exist_ok=True)
        g.db = sqlite3.connect(DB_PATH, timeout=15)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS ideas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site TEXT NOT NULL,
            type TEXT NOT NULL,
            title TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            angle TEXT NOT NULL DEFAULT '',
            score INTEGER NOT NULL DEFAULT 5,
            subreddit TEXT NOT NULL DEFAULT '',
            post_id TEXT NOT NULL,
            post_url TEXT NOT NULL DEFAULT '',
            post_title TEXT NOT NULL DEFAULT '',
            post_score INTEGER NOT NULL DEFAULT 0,
            post_comments INTEGER NOT NULL DEFAULT 0,
            post_created TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'new',
            created_at TEXT NOT NULL,
            UNIQUE(site, post_id, type)
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ideas_status ON ideas(status, site, type)")
    conn.commit()
    conn.close()


init_db()


# ----------------------------------------------------------------- helpers
def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clip(value, n):
    return str(value if value is not None else "").strip()[:n]


def to_int(value, default=0, lo=None, hi=None):
    try:
        out = int(float(value))
    except (TypeError, ValueError):
        out = default
    if lo is not None:
        out = max(lo, out)
    if hi is not None:
        out = min(hi, out)
    return out


REDDIT_URL = re.compile(r"^https://(www\.|old\.)?reddit\.com/", re.I)


def safe_reddit_url(value):
    value = clip(value, 500)
    return value if REDDIT_URL.match(value) else ""


def same(a, b):
    return hmac.compare_digest(str(a).encode(), str(b).encode())


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def pretty_date(iso):
    if not iso:
        return ""
    try:
        dt = datetime.strptime(iso[:10], "%Y-%m-%d")
        return dt.strftime("%d %b %Y")
    except ValueError:
        return ""


app.jinja_env.globals.update(csrf_token=csrf_token, pretty_date=pretty_date,
                             SITES=SITES, TYPES=TYPES)

_login_fails = {}


def too_many_fails(ip):
    now = time.time()
    recent = [t for t in _login_fails.get(ip, []) if now - t < 600]
    _login_fails[ip] = recent
    return len(recent) >= 6


# ----------------------------------------------------------------- pages
LOGIN_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Ideas | Sign in</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f5f7;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#15171c}
form{background:#fff;border:1px solid #e3e5ea;border-radius:16px;padding:28px;width:min(380px,92vw);box-shadow:0 10px 30px rgba(20,20,40,.06)}
h1{font-size:1.3rem;margin:0 0 4px}p{margin:0 0 18px;color:#5b6070;font-size:.95rem}
input{width:100%;padding:14px;border:1px solid #cfd3dc;border-radius:10px;font-size:1rem;margin-bottom:12px}
button{width:100%;padding:14px;border:0;border-radius:10px;background:#15171c;color:#fff;font-size:1rem;font-weight:600}
.err{background:#fde8e8;color:#9b1c1c;padding:10px 12px;border-radius:8px;margin-bottom:12px;font-size:.9rem}
</style></head><body>
<form method="post" autocomplete="off">
  <h1>Ideas</h1><p>Private page. Please sign in.</p>
  {% if error %}<div class="err">{{ error }}</div>{% endif %}
  <input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <input type="password" name="password" placeholder="Password" autofocus required>
  <button type="submit">Sign in</button>
</form></body></html>"""

DASH_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Ideas | thoufeeq.ae</title>
<style>
:root{--bg:#f4f5f7;--card:#fff;--line:#e3e5ea;--text:#15171c;--muted:#5b6070;--ink:#15171c}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.5}
a{color:inherit}
.wrap{max-width:980px;margin:0 auto;padding:0 16px}
header{background:#fff;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 0}
.top h1{font-size:1.25rem;margin:0}
.top small{color:var(--muted);font-weight:400}
.logout{font-size:.9rem;color:var(--muted);text-decoration:none;padding:8px 4px}
.stats{display:flex;gap:10px;flex-wrap:wrap;padding:16px 0 4px}
.stat{background:#fff;border:1px solid var(--line);border-radius:12px;padding:10px 16px;min-width:110px}
.stat b{display:block;font-size:1.4rem;line-height:1.2}.stat span{color:var(--muted);font-size:.85rem}
.filters{display:grid;gap:10px;padding:12px 0 6px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row label{font-size:.8rem;color:var(--muted);width:56px;text-transform:uppercase;letter-spacing:.04em}
.chip{display:inline-block;padding:9px 14px;border:1px solid var(--line);background:#fff;border-radius:999px;font-size:.92rem;text-decoration:none;min-height:40px}
.chip.on{background:var(--ink);color:#fff;border-color:var(--ink)}
.search{display:flex;gap:8px}
.search input{flex:1;padding:11px 14px;border:1px solid #cfd3dc;border-radius:10px;font-size:1rem;background:#fff}
.search button{padding:11px 18px;border:0;border-radius:10px;background:var(--ink);color:#fff;font-weight:600;font-size:1rem}
main{padding:12px 0 60px}
.count{color:var(--muted);font-size:.9rem;margin:8px 0 12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px;margin-bottom:12px}
.badges{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px}
.badge{font-size:.78rem;font-weight:700;padding:3px 10px;border-radius:999px;color:#fff}
.tbadge{font-size:.78rem;font-weight:700;padding:3px 10px;border-radius:999px;background:#eef0f4;color:#303544}
.score{margin-left:auto;font-size:.85rem;font-weight:700;background:#fff7d6;color:#7a5a00;border-radius:999px;padding:3px 10px}
.card h2{font-size:1.1rem;margin:0 0 6px;line-height:1.35}
.card p{margin:0 0 8px;color:#303544}
.angle{background:#f4f5f7;border-radius:10px;padding:10px 12px;font-size:.93rem;margin:8px 0}
.angle b{color:var(--muted);font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;display:block}
.src{color:var(--muted);font-size:.86rem;margin:8px 0 12px}
.src a{color:#1a56db;font-weight:600;text-decoration:none}
.src .pt{display:block;color:#6b7080;font-size:.84rem;margin-top:2px}
.acts{display:flex;gap:8px;flex-wrap:wrap}
.acts form{margin:0}
.btn{padding:11px 18px;border-radius:10px;border:1px solid var(--line);background:#fff;font-size:.95rem;font-weight:600;min-height:44px;cursor:pointer}
.btn.save{background:#e6f6ee;border-color:#b7e4cc;color:#0b6b3a}
.btn.dis{background:#fff;color:#8a2020}
.empty{text-align:center;color:var(--muted);padding:50px 10px;background:#fff;border:1px dashed #cfd3dc;border-radius:16px}
.more{display:block;text-align:center;margin:18px auto;padding:12px 20px;max-width:240px}
@media(max-width:560px){.row label{width:100%}.stat{flex:1}}
</style></head><body>
<header><div class="wrap">
  <div class="top"><h1>Ideas <small>from Reddit</small></h1><a class="logout" href="{{ url_for('logout') }}">Sign out</a></div>
</div></header>
<div class="wrap">
  <div class="stats">
    <div class="stat"><b>{{ totals.new }}</b><span>New</span></div>
    <div class="stat"><b>{{ totals.saved }}</b><span>Saved</span></div>
    <div class="stat"><b>{{ totals.week }}</b><span>Added this week</span></div>
  </div>
  <div class="filters">
    <div class="row"><label>Site</label>
      <a class="chip {{ 'on' if not f.site }}" href="{{ link(site='') }}">All</a>
      {% for k, s in SITES.items() %}<a class="chip {{ 'on' if f.site == k }}" href="{{ link(site=k) }}">{{ s.label }}</a>{% endfor %}
    </div>
    <div class="row"><label>Type</label>
      <a class="chip {{ 'on' if not f.type }}" href="{{ link(type='') }}">All</a>
      {% for k, t in TYPES.items() %}<a class="chip {{ 'on' if f.type == k }}" href="{{ link(type=k) }}">{{ t }}</a>{% endfor %}
    </div>
    <div class="row"><label>Status</label>
      {% for k in ['new','saved','dismissed'] %}<a class="chip {{ 'on' if f.status == k }}" href="{{ link(status=k) }}">{{ k|capitalize }}</a>{% endfor %}
      <a class="chip {{ 'on' if f.status == 'all' }}" href="{{ link(status='all') }}">All</a>
    </div>
    <div class="row"><label>Sort</label>
      <a class="chip {{ 'on' if f.sort == 'score' }}" href="{{ link(sort='score') }}">Best first</a>
      <a class="chip {{ 'on' if f.sort == 'new' }}" href="{{ link(sort='new') }}">Newest</a>
    </div>
    <form class="search" method="get">
      <input type="hidden" name="site" value="{{ f.site }}"><input type="hidden" name="type" value="{{ f.type }}">
      <input type="hidden" name="status" value="{{ f.status }}"><input type="hidden" name="sort" value="{{ f.sort }}">
      <input type="search" name="q" value="{{ f.q }}" placeholder="Search ideas">
      <button type="submit">Search</button>
    </form>
  </div>
  <main>
    <div class="count">{{ total_found }} idea{{ '' if total_found == 1 else 's' }} found</div>
    {% for i in ideas %}
    <article class="card">
      <div class="badges">
        <span class="badge" style="background:{{ SITES.get(i.site, {}).get('color', '#555') }}">{{ SITES.get(i.site, {}).get('label', i.site) }}</span>
        <span class="tbadge">{{ TYPES.get(i.type, i.type) }}</span>
        <span class="score">{{ i.score }}/10</span>
      </div>
      <h2>{{ i.title }}</h2>
      {% if i.summary %}<p>{{ i.summary }}</p>{% endif %}
      {% if i.angle %}<div class="angle"><b>{{ 'Suggested post title' if i.type == 'content' else 'Tool concept' }}</b>{{ i.angle }}</div>{% endif %}
      <div class="src">
        r/{{ i.subreddit }} &middot; &#9650; {{ i.post_score }} &middot; {{ i.post_comments }} comments &middot; {{ pretty_date(i.post_created) or pretty_date(i.created_at) }}
        {% if i.post_url %} &middot; <a href="{{ i.post_url }}" target="_blank" rel="noopener noreferrer">Open post &#8599;</a>{% endif %}
        {% if i.post_title %}<span class="pt">Post: {{ i.post_title }}</span>{% endif %}
      </div>
      <div class="acts">
        {% if i.status != 'saved' %}<form method="post" action="{{ url_for('set_status', idea_id=i.id) }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="next" value="{{ here }}"><input type="hidden" name="status" value="saved"><button class="btn save" type="submit">Save</button></form>{% endif %}
        {% if i.status != 'dismissed' %}<form method="post" action="{{ url_for('set_status', idea_id=i.id) }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="next" value="{{ here }}"><input type="hidden" name="status" value="dismissed"><button class="btn dis" type="submit">Dismiss</button></form>{% endif %}
        {% if i.status != 'new' %}<form method="post" action="{{ url_for('set_status', idea_id=i.id) }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="next" value="{{ here }}"><input type="hidden" name="status" value="new"><button class="btn" type="submit">Move to New</button></form>{% endif %}
      </div>
    </article>
    {% else %}
    <div class="empty">No ideas here yet. New ideas arrive after each twice-weekly run.</div>
    {% endfor %}
    {% if has_more %}<a class="chip more" href="{{ link(page=f.page + 1) }}">Show more</a>{% endif %}
  </main>
</div>
</body></html>"""


def logged_in():
    return session.get("auth") is True


@app.get("/health")
def health():
    return jsonify(ok=True)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        ip = request.remote_addr or "?"
        if too_many_fails(ip):
            error = "Too many tries. Please wait 10 minutes."
        elif not ADMIN_PASSWORD:
            error = "ADMIN_PASSWORD is not set on the server."
        elif not same(request.form.get("csrf", ""), session.get("csrf", "x")):
            error = "Page expired. Please try again."
        elif same(request.form.get("password", ""), ADMIN_PASSWORD):
            session.clear()
            session["auth"] = True
            session.permanent = True
            return redirect(url_for("dashboard"))
        else:
            _login_fails.setdefault(ip, []).append(time.time())
            error = "Wrong password."
    return render_template_string(LOGIN_HTML, error=error)


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
def dashboard():
    if not logged_in():
        return redirect(url_for("login"))

    f = {
        "site": request.args.get("site", ""),
        "type": request.args.get("type", ""),
        "status": request.args.get("status", "new"),
        "sort": request.args.get("sort", "score"),
        "q": clip(request.args.get("q", ""), 80),
        "page": to_int(request.args.get("page", 1), 1, 1, 200),
    }
    if f["site"] not in SITES:
        f["site"] = ""
    if f["type"] not in TYPES:
        f["type"] = ""
    if f["status"] not in STATUSES and f["status"] != "all":
        f["status"] = "new"
    if f["sort"] not in ("score", "new"):
        f["sort"] = "score"

    where, args = [], []
    if f["site"]:
        where.append("site = ?")
        args.append(f["site"])
    if f["type"]:
        where.append("type = ?")
        args.append(f["type"])
    if f["status"] != "all":
        where.append("status = ?")
        args.append(f["status"])
    if f["q"]:
        like = "%" + f["q"].replace("%", "").replace("_", "") + "%"
        where.append("(title LIKE ? OR summary LIKE ? OR angle LIKE ? OR post_title LIKE ?)")
        args += [like] * 4
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    order = "score DESC, id DESC" if f["sort"] == "score" else "id DESC"

    conn = db()
    total_found = conn.execute("SELECT COUNT(*) FROM ideas" + clause, args).fetchone()[0]
    rows = conn.execute(
        "SELECT * FROM ideas" + clause + " ORDER BY " + order + " LIMIT ? OFFSET ?",
        args + [PAGE_SIZE + 1, (f["page"] - 1) * PAGE_SIZE],
    ).fetchall()
    has_more = len(rows) > PAGE_SIZE
    rows = rows[:PAGE_SIZE]

    totals = {
        "new": conn.execute("SELECT COUNT(*) FROM ideas WHERE status='new'").fetchone()[0],
        "saved": conn.execute("SELECT COUNT(*) FROM ideas WHERE status='saved'").fetchone()[0],
        "week": conn.execute(
            "SELECT COUNT(*) FROM ideas WHERE created_at >= ?",
            [datetime.fromtimestamp(time.time() - 7 * 86400, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")],
        ).fetchone()[0],
    }

    def link(**changes):
        params = dict(f)
        params.update(changes)
        if "page" not in changes:
            params["page"] = 1
        return url_for("dashboard", **{k: v for k, v in params.items() if v not in ("", None, 1) or k == "status"})

    here = link(page=f["page"])
    return render_template_string(DASH_HTML, ideas=rows, f=f, totals=totals, link=link,
                                  total_found=total_found, has_more=has_more, here=here)


@app.post("/idea/<int:idea_id>/status")
def set_status(idea_id):
    if not logged_in():
        return redirect(url_for("login"))
    if not same(request.form.get("csrf", ""), session.get("csrf", "x")):
        abort(400)
    status = request.form.get("status", "")
    if status not in STATUSES:
        abort(400)
    conn = db()
    conn.execute("UPDATE ideas SET status = ? WHERE id = ?", [status, idea_id])
    conn.commit()
    nxt = request.form.get("next", "/")
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = "/"
    return redirect(nxt)


# ----------------------------------------------------------------- API for n8n
@app.post("/api/ideas")
def ingest():
    auth = request.headers.get("Authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    if not INGEST_TOKEN or not same(token, INGEST_TOKEN):
        return jsonify(error="unauthorized"), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("ideas"), list):
        return jsonify(error="expected JSON like {\"ideas\": [...]}"), 400

    added = skipped = invalid = 0
    conn = db()
    for raw in data["ideas"][:300]:
        if not isinstance(raw, dict):
            invalid += 1
            continue
        site = clip(raw.get("site"), 20)
        typ = clip(raw.get("type"), 10)
        title = clip(raw.get("title"), 200)
        post_id = clip(raw.get("post_id"), 40)
        if site not in SITES or typ not in TYPES or not title or not post_id:
            invalid += 1
            continue
        cur = conn.execute(
            """INSERT OR IGNORE INTO ideas
               (site,type,title,summary,angle,score,subreddit,post_id,post_url,
                post_title,post_score,post_comments,post_created,status,created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'new',?)""",
            [site, typ, title, clip(raw.get("summary"), 600), clip(raw.get("angle"), 300),
             to_int(raw.get("score"), 5, 1, 10), clip(raw.get("subreddit"), 60), post_id,
             safe_reddit_url(raw.get("post_url")), clip(raw.get("post_title"), 300),
             to_int(raw.get("post_score")), to_int(raw.get("post_comments")),
             clip(raw.get("post_created"), 30), now_iso()],
        )
        if cur.rowcount:
            added += 1
        else:
            skipped += 1
    conn.commit()
    return jsonify(ok=True, added=added, skipped_duplicates=skipped, invalid=invalid)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), debug=False)
