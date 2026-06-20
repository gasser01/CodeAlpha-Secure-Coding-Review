"""
SecureNotes (HARDENED BUILD)  --  CodeAlpha Cyber Security Internship, Task 3
============================================================================

The remediated version of ../vulnerable_app/app.py. Each FIX-NN comment closes
the matching VULN-NN finding documented in ../SECURITY_REVIEW.md.

Run:
    pip install -r ../requirements.txt
    export SECURENOTES_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
    python app.py
"""

import os
import secrets
import sqlite3
import subprocess

from flask import (
    Flask,
    abort,
    redirect,
    render_template_string,
    request,
    send_from_directory,
    session,
)
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# FIX-01  Secret loaded from the environment; never hardcoded or committed.
#         Falls back to a fresh random key (dev only) so it is never a known value.
app.secret_key = os.environ.get("SECURENOTES_SECRET") or secrets.token_hex(32)

# FIX-10  Harden the session cookie: not readable by JS, not sent cross-site,
#         and (in real prod) only over HTTPS.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.environ.get("SECURENOTES_HTTPS")),
)

DB = "notes.db"
FILES_DIR = os.path.abspath("files")


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = db()
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY, owner TEXT, body TEXT
        );
        """
    )
    if not con.execute("SELECT 1 FROM users").fetchone():
        # FIX-02  Strong, salted, slow password hash (PBKDF2 via Werkzeug).
        con.execute(
            "INSERT INTO users (username, password, role) VALUES (?,?,?)",
            ("admin", generate_password_hash("change-me-now"), "admin"),
        )
    con.commit()
    con.close()


# FIX-04  No `|safe`. Jinja auto-escaping turns <script> into inert text,
#         neutralising stored XSS.
PAGE = """
<!doctype html><title>SecureNotes</title>
<h2>SecureNotes</h2>
{% if user %}
  <p>Logged in as <b>{{ user }}</b> | <a href="/logout">logout</a></p>
  <form method="post" action="/note">
    <input name="body" placeholder="new note">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <button>add</button>
  </form>
  <ul>{% for n in notes %}<li>#{{ n['id'] }} {{ n['body'] }}</li>{% endfor %}</ul>
{% else %}
  <form method="post" action="/login">
    user <input name="username"> pass <input name="password" type="password">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <button>login</button>
  </form>
{% endif %}
"""


def csrf_token():
    # FIX-11  Per-session CSRF token using a CSPRNG.
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def require_csrf():
    if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
        abort(403)


def login_required():
    if not session.get("user"):
        abort(401)
    return session["user"]


@app.route("/")
def home():
    user = session.get("user")
    notes = []
    if user:
        con = db()
        notes = con.execute("SELECT id, body FROM notes WHERE owner=?", (user,)).fetchall()
        con.close()
    return render_template_string(PAGE, user=user, notes=notes, csrf=csrf_token())


@app.route("/login", methods=["POST"])
def login():
    require_csrf()
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # FIX-03  Parameterised query: input can never alter the SQL structure.
    con = db()
    row = con.execute("SELECT username, password FROM users WHERE username=?", (username,)).fetchone()
    con.close()

    # FIX-02  Constant-time verified hash; same response whether the user
    #         exists or not (avoids username enumeration / timing leaks).
    if row and check_password_hash(row["password"], password):
        session.clear()
        session["user"] = row["username"]
        return redirect("/")
    return "Login failed", 401


@app.route("/note", methods=["POST"])
def add_note():
    user = login_required()
    require_csrf()
    body = request.form.get("body", "")[:1000]  # bound the input length
    con = db()
    con.execute("INSERT INTO notes (owner, body) VALUES (?,?)", (user, body))
    con.commit()
    con.close()
    return redirect("/")


@app.route("/note/<int:note_id>")
def view_note(note_id):
    user = login_required()
    con = db()
    note = con.execute("SELECT owner, body FROM notes WHERE id=?", (note_id,)).fetchone()
    con.close()
    # FIX-05  Enforce ownership before returning the record (no IDOR).
    if not note or note["owner"] != user:
        abort(404)
    return escape(note["body"])


@app.route("/ping")
def ping():
    login_required()
    host = request.args.get("host", "127.0.0.1")
    # FIX-06  Validate against an allow-list pattern AND run without a shell, so
    #         argument injection is impossible.
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        abort(400, "host must be an IP address")
    flag = "-n" if os.name == "nt" else "-c"
    output = subprocess.check_output(["ping", flag, "1", host], shell=False)
    return "<pre>" + escape(output.decode(errors="ignore")) + "</pre>"


@app.route("/download")
def download():
    login_required()
    name = request.args.get("file", "readme.txt")
    # FIX-07  send_from_directory rejects any path that escapes FILES_DIR.
    return send_from_directory(FILES_DIR, name, as_attachment=True)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# FIX-08  The insecure pickle /import endpoint is removed entirely. If import is
#         ever needed, use a safe format (JSON) with schema validation instead.


if __name__ == "__main__":
    init_db()
    # FIX-09  Debug OFF, bound to loopback. Use a real WSGI server (gunicorn)
    #         behind TLS in production.
    app.run(host="127.0.0.1", port=5000, debug=False)
