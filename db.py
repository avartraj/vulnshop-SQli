"""
vulnerable_target/db.py — SQLite database for the deliberately-vulnerable demo API

Standalone: this package has NO dependency on the SQLSlayer tool. It exists only
as a realistic target to exercise the scanner against. Idempotent seeding.

WARNING: For authorised security testing / education only.
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "vulnerable_app.db")


def init_db():
    """Create tables and seed mock data. Idempotent (drops + reseeds rows)."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email    TEXT,
            password TEXT,
            role     TEXT DEFAULT 'user',
            bio      TEXT DEFAULT '',
            score    INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS products (
            id    INTEGER PRIMARY KEY AUTOINCREMENT,
            name  TEXT NOT NULL,
            price REAL,
            cat   TEXT
        );
        CREATE TABLE IF NOT EXISTS categories (
            id   INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS orders (
            order_id   INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER,
            product_id INTEGER,
            total      REAL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_agent TEXT,
            ip         TEXT,
            action     TEXT,
            ts         TEXT
        );
        CREATE TABLE IF NOT EXISTS reports (
            id     INTEGER PRIMARY KEY AUTOINCREMENT,
            name   TEXT,
            format TEXT
        );
        CREATE TABLE IF NOT EXISTS messages (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            content TEXT
        );
        CREATE TABLE IF NOT EXISTS secrets (
            id    INTEGER PRIMARY KEY AUTOINCREMENT,
            name  TEXT,
            value TEXT
        );

        DELETE FROM users;
        DELETE FROM products;
        DELETE FROM categories;
        DELETE FROM orders;
        DELETE FROM audit_log;
        DELETE FROM reports;
        DELETE FROM messages;
        DELETE FROM secrets;

        -- Reset AUTOINCREMENT counters so ids restart at 1 every run; otherwise
        -- DELETE leaves sqlite_sequence climbing and baseline ids (id=1) drift.
        DELETE FROM sqlite_sequence;
    """)

    c.executemany(
        "INSERT INTO users (username,email,password,role,bio,score) VALUES (?,?,?,?,?,?)",
        [
            ("admin", "admin@corp.com", "admin123", "admin", "CEO", 9999),
            ("alice", "alice@corp.com", "alice456", "user",  "Dev", 1200),
            ("bob",   "bob@corp.com",   "bob789",   "user",  "QA",  800),
        ],
    )
    c.executemany("INSERT INTO products (name,price,cat) VALUES (?,?,?)", [
        ("Laptop Pro", 1299.99, "electronics"),
        ("Wireless Mouse", 29.99, "electronics"),
        ("Coffee Maker", 89.99, "kitchen"),
        ("Desk Chair", 349.99, "furniture"),
    ])
    c.executemany("INSERT INTO categories (name) VALUES (?)",
                  [("electronics",), ("kitchen",), ("furniture",)])
    c.executemany("INSERT INTO orders (user_id,product_id,total) VALUES (?,?,?)",
                  [(1, 1, 1299.99), (2, 2, 29.99), (3, 3, 89.99)])
    c.execute("INSERT INTO audit_log (user_agent,ip,action,ts) VALUES (?,?,?,?)",
              ("Mozilla/5.0", "192.168.1.1", "LOGIN", "2024-01-01 10:00:00"))
    c.executemany("INSERT INTO reports (name,format) VALUES (?,?)",
                  [("Q1 Sales", "pdf"), ("Q2 Sales", "csv")])
    c.executemany("INSERT INTO messages (user_id,content) VALUES (?,?)",
                  [(1, "Hello admin"), (2, "Test message")])
    c.executemany("INSERT INTO secrets (name,value) VALUES (?,?)",
                  [("api_key", "sk-live-DEADBEEF-secret"),
                   ("db_root_pw", "S3cr3tR00tP@ss")])

    conn.commit()
    conn.close()
    print(f"[DB] Initialised vulnerable SQLite DB -> {DB_PATH}")


if __name__ == "__main__":
    init_db()
