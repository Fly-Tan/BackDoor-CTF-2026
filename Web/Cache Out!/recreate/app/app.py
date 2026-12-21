"""
Cache Out! — faithful local rebuild of the black-box challenge.

Architecture (from miauzxw's writeup):
  Varnish 7.6  ->  Flask/gunicorn ticket desk
  - register -> each user gets an organization
  - dashboard, new ticket (subject + HTML body), ticket page, escalate
  - escalating hands back /admin/review/<uuid>
  - the admin bot opens /admin/review/<id>; that page runs a "similar issues"
    lookup of the ticket subject against the verified tickets, and Varnish
    only STORES the review when the subject matched a verified ticket.
  - an ESI tag in the ticket body kills Vary: Cookie, so anyone can read the
    bot's cached copy afterwards; a frozen backend Date tells stored vs not.
  - the flag is the subject of a verified ticket, matched by PREFIX.

This is a reconstruction: the flag is a placeholder. The cache oracle, ESI
behaviour and prefix-match model are preserved so the intended technique works.
"""
import os
import uuid
import datetime
import threading
import time
from flask import Flask, request, redirect, make_response, g

FLAG = os.environ.get("FLAG", "flag{local_placeholder_cache_out}")
# The "verified tickets" — the flag is the subject of one of these.
VERIFIED_SUBJECTS = [FLAG, "Welcome to the beta", "Known issue: login"]

app = Flask(__name__)
USERS = {}          # session token -> {"org": ..., "name": ...}
TICKETS = {}        # id -> {subject, body, org, session, escalated, review_id}
SESSIONS = {}       # token -> user
LOCK = threading.Lock()


def sess():
    tok = request.cookies.get("session")
    if tok and tok in SESSIONS:
        return tok
    return None


def html(body):
    return f"""<!doctype html><html><head><title>Cache Out!</title></head>
<body><h1>Beta Ticket Desk</h1>{body}
<p><a href="/dashboard">dashboard</a> · <a href="/docs">docs</a></p></body></html>"""


@app.get("/")
def index():
    s = sess()
    if s:
        return html(f'<p>Logged in as {USERS[s]["name"]} ({USERS[s]["org"]}).</p>'
                    '<a href="/dashboard">dashboard</a>')
    return html('<form method=post action=/register>name: <input name=name> '
                '<button>register</button></form>')


@app.post("/register")
def register():
    tok = uuid.uuid4().hex
    name = request.form.get("name", "user")
    org = f"org-{uuid.uuid4().hex[:6]}"
    with LOCK:
        SESSIONS[tok] = {"name": name, "org": org}
        USERS[tok] = SESSIONS[tok]
    r = make_response(redirect("/dashboard"))
    r.set_cookie("session", tok, httponly=True, samesite="Lax")
    return r


@app.get("/dashboard")
def dashboard():
    s = sess()
    if not s:
        return redirect("/")
    mine = {tid: t for tid, t in TICKETS.items() if t["org"] == USERS[s]["org"]}
    rows = "".join(
        f'<li><a href="/tickets/{tid}">{t["subject"]}</a> '
        f'{"[escalated]" if t["escalated"] else ""}</li>'
        for tid, t in mine.items()
    )
    return html(f"<h2>Your tickets</h2><ul>{rows}</ul>"
                '<form method=post action=/tickets/new>'
                'subject: <input name=subject><br>'
                'body (HTML): <textarea name=body></textarea><br>'
                '<button>new ticket</button></form>')


@app.post("/tickets/new")
def new_ticket():
    s = sess()
    if not s:
        return redirect("/")
    subject = request.form.get("subject", "").strip()
    body = request.form.get("body", "")
    if "<esi:include" in body.lower():
        return html('<p class="error">Remote fragment includes are disabled.</p>')
    tid = uuid.uuid4().hex
    with LOCK:
        TICKETS[tid] = {"subject": subject, "body": body, "org": USERS[s]["org"],
                        "session": s, "escalated": False, "review_id": None}
    return redirect(f"/tickets/{tid}")


@app.get("/tickets/<tid>")
def ticket(tid):
    t = TICKETS.get(tid)
    if not t:
        return "not found", 404
    body = t["body"]
    return html(f'<h2>{t["subject"]}</h2><div class="ticket-body">{body}</div>'
                + (f'<a href="/admin/review/{t["review_id"]}">review</a>' if t["review_id"] else '')
                + ("" if t["escalated"] else
                   f'<form method=post action=/tickets/{tid}/report><button>Escalate to moderators</button></form>'))


@app.post("/tickets/<tid>/report")
def report(tid):
    t = TICKETS.get(tid)
    if not t:
        return "not found", 404
    rid = uuid.uuid4().hex
    with LOCK:
        t["escalated"] = True
        t["review_id"] = rid
    # Ask the admin bot to open the review (background thread).
    if os.environ.get("BOT_ENABLED", "1") == "1":
        threading.Thread(target=_bot_visit, args=(rid,), daemon=True).start()
    return html(f'<p>Review reference (staff only): /admin/review/{rid}</p>')


@app.get("/admin/review/<rid>")
def admin_review(rid):
    """The cacheable review page. Vary: Cookie normally keeps it private.

    The backend decides store-vs-pass via X-Store-Review, which Varnish maps to
    a ~2 min TTL. The decision is 'matched' when the ticket subject is a prefix
    of a verified ticket subject — the whole cache oracle of the challenge.
    """
    t = next((x for x in TICKETS.values() if x["review_id"] == rid), None)
    if not t:
        return "not found", 404
    matched = any(v.startswith(t["subject"]) for v in VERIFIED_SUBJECTS)
    found = [v for v in VERIFIED_SUBJECTS if v.startswith(t["subject"])]
    panel = ("<h3>Similar human-verified tickets</h3><ul>"
             + "".join(f"<li>{v}</li>" for v in found) + "</ul>") if matched else \
            '<h3>Similar human-verified tickets</h3><div class="empty-state">Matches are checked against the internal issue tracker during review.</div>'
    resp = make_response(html(f"<h2>Moderator review</h2>{panel}"))
    resp.headers["Cache-Control"] = "private, no-store"
    # Varnish rewrites Date at delivery, so the frozen-oracle timestamp travels
    # in its own header (preserved inside the stored object, like Date on the
    # original box). The writeup's "two GETs share the backend Date" test maps
    # to "two GETs share X-Origin-Date".
    resp.headers["X-Origin-Date"] = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%a, %d %b %Y %H:%M:%S GMT")
    resp.headers["Vary"] = "Cookie"
    # Only the moderator session gets the cookie back (the edge strips it from
    # the stored copy, as in the writeup); a normal visitor must not have their
    # own session overwritten when they read someone else's review.
    if request.cookies.get("session") == "bot-admin":
        resp.set_cookie("session", "bot-admin", httponly=True, samesite="Lax")
    if matched:
        resp.headers["X-Store-Review"] = "1"
    return resp


@app.get("/docs")
def docs():
    return html("""<h2>Docs</h2>
<p>The body accepts HTML and is displayed as submitted on the ticket page.
Inline fragments in the body are assembled by the edge when the page is served.</p>
<p>Escalated tickets are opened by staff at /admin/review/&lt;id&gt;. Reviews are
checked against the verified issue tracker during moderation.</p>""")


def _bot_visit(rid):
    """Stand-in for the Playwright admin bot: 'open' the review after a delay.
    Structured so a real browser bot can be swapped in (see bot/bot.py).

    The bot browses through the edge (varnish), which is what makes a matched
    review land in the cache; set BOT_VIA_EDGE=0 to hit the app directly.
    """
    time.sleep(2.0)  # bot latency
    try:
        import urllib.request
        base = os.environ.get("BOT_BASE", "http://varnish")
        if os.environ.get("BOT_VIA_EDGE", "1") != "1":
            base = "http://app:8000"
        req = urllib.request.Request(f"{base}/admin/review/{rid}",
                                     headers={"Cookie": "session=bot-admin"})
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
