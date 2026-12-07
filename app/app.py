"""Notes API: an intentionally vulnerable demo target for the security pipeline.

DO NOT DEPLOY. Each flaw is labelled VULN-n and listed in docs/vulnerabilities.md
with the scanner expected to catch it and the fix.
"""

import hashlib
import os
import sqlite3
import subprocess

from flask import Flask, g, jsonify, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-change-me"  # VULN-1: hard-coded secret

DB_PATH = os.environ.get("NOTES_DB", "/tmp/notes.db")
TOKENS = {"token-alice": 1, "token-bob": 2}  # demo users


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS notes;
        DROP TABLE IF EXISTS users;
        CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, password_hash TEXT);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
        """
    )
    # VULN-2: unsalted MD5 password hashes
    conn.execute("INSERT INTO users VALUES (1, 'alice', ?)", (hashlib.md5(b"alice123").hexdigest(),))
    conn.execute("INSERT INTO users VALUES (2, 'bob', ?)", (hashlib.md5(b"bob123").hexdigest(),))
    conn.execute("INSERT INTO notes VALUES (1, 1, 'alice todo', 'renew passport')")
    conn.execute("INSERT INTO notes VALUES (2, 2, 'bob secret', 'bank PIN hint: birthday')")
    conn.commit()
    conn.close()


def current_user():
    header = request.headers.get("Authorization", "")
    token = header[len("Bearer "):] if header.startswith("Bearer ") else header
    return TOKENS.get(token)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/notes/<note_id>")
def get_note(note_id):
    if current_user() is None:
        return {"error": "unauthorized"}, 401
    # VULN-3: SQL injection (string formatting) and
    # VULN-4: broken object level authorization (no owner check)
    row = db().execute(f"SELECT * FROM notes WHERE id = {note_id}").fetchone()
    if row is None:
        return {"error": "not found"}, 404
    return dict(row)


@app.get("/search")
def search():
    if current_user() is None:
        return {"error": "unauthorized"}, 401
    q = request.args.get("q", "")
    # VULN-5: reflected XSS, user input returned as HTML without escaping
    return f"<h1>Results for {q}</h1>"


@app.post("/admin/ping")
def ping():
    host = request.json.get("host", "127.0.0.1")
    # VULN-6: OS command injection via shell=True
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return jsonify(output=out.stdout)


if __name__ == "__main__":
    init_db()
    # VULN-7: debug mode exposes the Werkzeug console; binds to all interfaces
    app.run(host="0.0.0.0", port=5000, debug=True)
