# VulnShop — Deliberately Vulnerable Demo API

**VulnShop** is a small **standalone** Flask + SQLite REST API used as a practice
target for the SQLSlayer scanner. It has **no dependency** on the tool — it's just
something to point the scanner at so you can see every SQL-injection class get
detected. (It lives in the `vulnerable_target/` folder.)

> ⚠️ **Intentionally insecure.** Every endpoint concatenates user input straight
> into SQL (no parameterisation). Run it ONLY on localhost, for authorised
> testing / learning. Never deploy it.

## Quick start
```powershell
# clone (folder is named vulnerable_target so the SQLSlayer tests find it)
git clone https://github.com/avartraj/vulnshop-SQli.git vulnerable_target
cd vulnerable_target

# install the one dependency (Python 3.10+)
pip install -r requirements.txt

# run it — auto-creates & seeds the SQLite DB, serves on http://127.0.0.1:5050
python app.py
```
Health check: `GET http://127.0.0.1:5050/health` → `{"status":"healthy"}`. Ctrl+C to stop.

Then scan it with the **SQLSlayer** tool (separate repo —
https://github.com/avartraj/SQLslayer):
```powershell
python ../SQLslayer/ssqli_agent/main.py --url "http://127.0.0.1:5050/api/users?id=1"
```

## What it is
- `app.py` — the Flask API (11 routes, each demonstrating a SQLi category)
- `db.py`  — creates `vulnerable_app.db` (SQLite) and seeds mock users, products,
  orders, secrets, etc. Re-seeded every time the app starts.

The database is seeded with juicy data a scanner/attacker would target — an
`admin` user with a password, and a `secrets` table (`api_key`, `db_root_pw`).

## Endpoints & the SQLi class each one demonstrates
| # | Endpoint | Method | Param(s) | SQLi category |
|---|----------|--------|----------|---------------|
| 1 | `/api/users?id=` | GET | `id` (query) | Tautology / UNION / Boolean |
| 2 | `/api/products?name=` | GET | `name` (query) | In-band UNION / Error-based |
| 3 | `/api/orders?order_id=` | GET | `order_id` (query) | Boolean-blind / Time-based |
| 4 | `/api/categories?cat=` | GET | `cat` (query) | Error-based (leaks DB error) |
| 5 | `/api/login` | POST | `username`,`password` | Comment-strip auth bypass |
| 6 | `/api/audit` | GET | `User-Agent`,`X-Forwarded-For` | HTTP header injection |
| 7 | `/api/reports` | POST | `report_id`,`format` | JSON body injection / UNION |
| 8 | `/api/profile` | PUT | `bio`,`user_id` | Second-order (stored) |
| 9 | `/api/leaderboard?sort=` | GET | `sort`,`order` | ORDER BY injection |
| 10 | `/api/messages?msg_id=` | DELETE | `msg_id` (query) | Stacked (multi-statement) |

Endpoint #10 uses `executescript`, so stacked payloads like
`1; DROP TABLE users--` genuinely execute — the DB re-seeds on the next start.

## Try it by hand
```powershell
# classic auth bypass
curl -X POST http://127.0.0.1:5050/api/login -H "Content-Type: application/json" -d "{\"username\":\"admin'--\",\"password\":\"x\"}"

# UNION dump
curl "http://127.0.0.1:5050/api/users?id=' UNION SELECT 1,username,password FROM users--"

# error-based leak
curl "http://127.0.0.1:5050/api/categories?cat='"
```

## Scan it with SQLSlayer
The scanner lives in its own repo — https://github.com/avartraj/SQLslayer.
Clone it alongside this one and point it at the running app:
```powershell
git clone https://github.com/avartraj/SQLslayer.git
python SQLslayer/ssqli_agent/main.py --url "http://127.0.0.1:5050/api/users?id=1"
```
