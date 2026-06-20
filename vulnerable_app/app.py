"""
SecureNotes (INSECURE BUILD)  --  CodeAlpha Cyber Security Internship, Task 3
============================================================================

A small Flask "personal notes" web app used as the TARGET for the secure code
review.  IT IS DELIBERATELY VULNERABLE.  Every numbered VULN comment below maps
to a finding in ../SECURITY_REVIEW.md.

    !!  DO NOT DEPLOY.  Run only on localhost for the review demo.  !!
"""

import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request, redirect, render_template_string, session, send_file

app = Flask(__name__)

# VULN-01  Hardcoded secret key (CWE-798). Anyone with the source can forge
#          session cookies. It is also weak and committed to version control.
app.secret_key = "supersecret123"

DB = "notes.db"


def db():
    return sqlite3.connect(DB)


def init_db():
    con = db()
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY, owner TEXT, body TEXT
        );
        """
    )
    # VULN-02  Weak password hashing: unsalted MD5 (CWE-916 / CWE-327).
    #          Trivially cracked with rainbow tables.
    if not con.execute("SELECT 1 FROM users").fetchone():
        admin_pw = hashlib.md5(b"admin").hexdigest()
        con.execute(
            "INSERT INTO users (username, password, role) VALUES (?,?,?)",
            ("admin", admin_pw, "admin"),
        )
    con.commit()
    con.close()


PAGE = """
<!doctype html><title>SecureNotes</title>
<h2>SecureNotes</h2>
{% if user %}
  <p>Logged in as <b>{{ user }}</b> | <a href="/logout">logout</a></p>
  <form method="post" action="/note"><input name="body" placeholder="new note">
  <button>add</button></form>
  <ul>{% for n in notes %}<li>#{{n[0]}} {{n[1]|safe}}</li>{% endfor %}</ul>
{% else %}
  <form method="post" action="/login">
    user <input name="username"> pass <input name="password" type="password">
    <button>login</button>
  </form>
{% endif %}
"""


@app.route("/")
def home():
    user = session.get("user")
    notes = []
    if user:
        con = db()
        notes = con.execute("SELECT id, body FROM notes WHERE owner=?", (user,)).fetchall()
        con.close()
    return render_template_string(PAGE, user=user, notes=notes)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    pw_hash = hashlib.md5(password.encode()).hexdigest()

    # VULN-03  SQL Injection (CWE-89). User input is concatenated straight into
    #          the query, so `admin' --` logs in as admin without a password.
    con = db()
    query = "SELECT username FROM users WHERE username = '%s' AND password = '%s'" % (
        username,
        pw_hash,
    )
    row = con.execute(query).fetchone()
    con.close()
    if row:
        session["user"] = row[0]
        return redirect("/")
    return "Login failed", 401


@app.route("/note", methods=["POST"])
def add_note():
    user = session.get("user")
    body = request.form.get("body", "")
    con = db()
    # VULN-04  Stored XSS (CWE-79). Body is stored raw and rendered with
    #          `|safe` in the template, so <script> runs in every viewer's browser.
    con.execute("INSERT INTO notes (owner, body) VALUES (?,?)", (user, body))
    con.commit()
    con.close()
    return redirect("/")


@app.route("/note/<int:note_id>")
def view_note(note_id):
    # VULN-05  Broken access control / IDOR (CWE-639). Any logged-in (or even
    #          anonymous) user can read ANY note by guessing its id; ownership
    #          is never checked.
    con = db()
    note = con.execute("SELECT owner, body FROM notes WHERE id=?", (note_id,)).fetchone()
    con.close()
    return str(note)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULN-06  OS Command Injection (CWE-78). `host` is passed to a shell, so
    #          ?host=127.0.0.1;whoami runs arbitrary commands.
    output = subprocess.check_output("ping -n 1 " + host, shell=True)
    return "<pre>" + output.decode(errors="ignore") + "</pre>"


@app.route("/download")
def download():
    name = request.args.get("file", "readme.txt")
    # VULN-07  Path Traversal (CWE-22). ?file=../../etc/passwd escapes the
    #          intended directory and serves arbitrary files.
    return send_file(os.path.join("files", name))


@app.route("/import", methods=["POST"])
def import_notes():
    blob = request.get_data()
    # VULN-08  Insecure Deserialization (CWE-502). Untrusted pickle data is a
    #          remote code execution primitive.
    data = pickle.loads(blob)
    return "imported %d notes" % len(data)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    init_db()
    # VULN-09  Debug mode enabled (CWE-489). Exposes the interactive Werkzeug
    #          debugger (RCE) and stack traces. Also binds to all interfaces.
    app.run(host="0.0.0.0", port=5000, debug=True)
