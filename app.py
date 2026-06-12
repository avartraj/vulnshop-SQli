"""
vulnerable_target/app.py — "VulnShop" — Intentionally VULNERABLE Flask REST API

VulnShop is a standalone target for exercising the SQLSlayer scanner. It is
decoupled from the tool entirely — run it on its own and point the scanner at it.

WARNING: Deliberately insecure. Every endpoint uses raw string interpolation
instead of parameterised queries. Run ONLY on localhost for authorised testing.

──────────────────────────────────────────────────────────────────────────────
 ENDPOINT                         METHOD  PARAM(S)         SQLi CATEGORY
──────────────────────────────────────────────────────────────────────────────
 /api/users          ?id=         GET     id (query)       TAUTOLOGY / UNION / BOOLEAN
 /api/products       ?name=       GET     name (query)     IN_BAND_UNION / ERROR_BASED
 /api/orders         ?order_id=   GET     order_id (query) BOOLEAN_BLIND / TIME_BASED
 /api/categories     ?cat=        GET     cat (query)      ERROR_BASED (leaks DB error)
 /api/login                       POST    username/password COMMENT_STRIP (auth bypass)
 /api/audit                       GET     User-Agent/XFF    HEADER_INJECT
 /api/reports                     POST    report_id/format  JSON body injection / UNION
 /api/profile                     PUT     bio/user_id       SECOND_ORDER (stored)
 /api/leaderboard    ?sort=       GET     sort/order        ORDERBY injection
 /api/messages       ?msg_id=     DELETE  msg_id (query)    STACKED (multi-statement)
──────────────────────────────────────────────────────────────────────────────
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import sqlite3
from flask import Flask, request, jsonify, g

from db import init_db, DB_PATH

app = Flask(__name__)
app.config["TESTING"] = True


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db:
        db.close()


# ── Landing page (links carry params so crawlers/param-discovery find them) ──
@app.route("/", methods=["GET"])
def index():
    return (
        "<html><body><h1>VulnShop API — deliberately vulnerable</h1><ul>"
        "<li><a href='/api/users?id=1'>users</a></li>"
        "<li><a href='/api/products?name=laptop'>products</a></li>"
        "<li><a href='/api/orders?order_id=1'>orders</a></li>"
        "<li><a href='/api/categories?cat=electronics'>categories</a></li>"
        "<li><a href='/api/leaderboard?sort=score&order=DESC'>leaderboard</a></li>"
        "</ul>"
        "<form action='/api/login' method='post'>"
        "<input name='username'><input name='password' type='password'>"
        "<button>login</button></form>"
        "</body></html>"
    )


# ── 1. TAUTOLOGY / UNION / BOOLEAN — numeric WHERE clause ─────────────────────
@app.route("/api/users", methods=["GET"])
def get_user():
    user_id = request.args.get("id", "")
    try:
        query = f"SELECT id, username, email FROM users WHERE id = {user_id}"
        rows = [dict(r) for r in get_db().execute(query).fetchall()]
        return jsonify({"status": "ok", "data": rows, "query": query})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "query": query}), 500


# ── 2. IN-BAND UNION / ERROR — string LIKE clause ────────────────────────────
@app.route("/api/products", methods=["GET"])
def search_products():
    name = request.args.get("name", "")
    try:
        query = f"SELECT id, name, price FROM products WHERE name LIKE '%{name}%'"
        rows = [dict(r) for r in get_db().execute(query).fetchall()]
        return jsonify({"status": "ok", "data": rows})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "query": query}), 500


# ── 3. BOOLEAN BLIND / TIME-BASED — numeric WHERE clause ─────────────────────
@app.route("/api/orders", methods=["GET"])
def get_order():
    order_id = request.args.get("order_id", "")
    try:
        # randomblob() in time-based payloads forces a measurable CPU delay.
        query = f"SELECT * FROM orders WHERE order_id = {order_id}"
        rows = [dict(r) for r in get_db().execute(query).fetchall()]
        return jsonify({"status": "ok", "data": rows})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ── 4. ERROR-BASED — leaks full DB error to client ───────────────────────────
@app.route("/api/categories", methods=["GET"])
def get_category():
    cat = request.args.get("cat", "")
    try:
        query = f"SELECT * FROM categories WHERE name = '{cat}'"
        rows = [dict(r) for r in get_db().execute(query).fetchall()]
        return jsonify({"status": "ok", "data": rows})
    except Exception as e:
        # ❌ Full error message + query leaked → error-based extraction
        return jsonify({"status": "error", "message": str(e), "query": query}), 500


# ── 5. COMMENT-STRIP / AUTH BYPASS ───────────────────────────────────────────
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(force=True, silent=True) or request.form or {}
    username = data.get("username", "")
    password = data.get("password", "")
    try:
        query = (f"SELECT id, username, role FROM users "
                 f"WHERE username = '{username}' AND password = '{password}'")
        row = get_db().execute(query).fetchone()
        if row:
            return jsonify({"status": "ok", "user": dict(row), "token": "jwt_mock"})
        return jsonify({"status": "fail", "message": "Invalid credentials"}), 401
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "query": query}), 500


# ── 6. HTTP HEADER INJECTION (User-Agent / X-Forwarded-For) ──────────────────
@app.route("/api/audit", methods=["GET"])
def audit_log():
    user_agent = request.headers.get("User-Agent", "unknown")
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    try:
        query = (f"SELECT * FROM audit_log WHERE user_agent = '{user_agent}' "
                 f"OR ip = '{ip}'")
        rows = [dict(r) for r in get_db().execute(query).fetchall()]
        return jsonify({"status": "ok", "data": rows})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "query": query}), 500


# ── 7. JSON BODY INJECTION / UNION ───────────────────────────────────────────
@app.route("/api/reports", methods=["POST"])
def get_report():
    data = request.get_json(force=True, silent=True) or {}
    report_id = data.get("report_id", "")
    fmt = data.get("format", "pdf")
    try:
        query = f"SELECT * FROM reports WHERE id = {report_id} AND format = '{fmt}'"
        rows = [dict(r) for r in get_db().execute(query).fetchall()]
        return jsonify({"status": "ok", "data": rows})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "query": query}), 500


# ── 8. SECOND-ORDER (stored, then re-evaluated) ──────────────────────────────
@app.route("/api/profile", methods=["PUT"])
def update_profile():
    data = request.get_json(force=True, silent=True) or {}
    user_id = data.get("user_id", "")
    bio = data.get("bio", "")
    try:
        update_q = f"UPDATE users SET bio = '{bio}' WHERE id = {user_id}"
        get_db().execute(update_q)
        get_db().commit()
        read_q = f"SELECT username, bio FROM users WHERE id = {user_id}"
        row = get_db().execute(read_q).fetchone()
        return jsonify({"status": "ok", "profile": dict(row) if row else {}})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ── 9. ORDER BY INJECTION ────────────────────────────────────────────────────
@app.route("/api/leaderboard", methods=["GET"])
def leaderboard():
    sort_col = request.args.get("sort", "score")
    order = request.args.get("order", "DESC")
    try:
        query = f"SELECT username, score FROM users ORDER BY {sort_col} {order}"
        rows = [dict(r) for r in get_db().execute(query).fetchall()]
        return jsonify({"status": "ok", "data": rows})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "query": query}), 500


# ── 10. STACKED QUERIES (multi-statement via executescript) ──────────────────
@app.route("/api/messages", methods=["DELETE"])
def delete_message():
    msg_id = request.args.get("msg_id", "")
    try:
        # ❌ executescript permits multiple statements → genuine stacked injection
        query = f"DELETE FROM messages WHERE id = {msg_id}"
        get_db().executescript(query)
        get_db().commit()
        return jsonify({"status": "ok", "deleted": msg_id})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "query": query}), 500


# ── Health check (safe baseline) ─────────────────────────────────────────────
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy", "service": "VulnShop", "name": "VulnShop"})


if __name__ == "__main__":
    init_db()
    print("[VulnShop] Starting deliberately-vulnerable API on http://127.0.0.1:5050")
    app.run(host="127.0.0.1", port=5050, debug=False, use_reloader=False)
