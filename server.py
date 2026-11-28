from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from http.cookies import SimpleCookie
import hashlib
import hmac
import json
import secrets
import sqlite3
import re
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DB = ROOT / "vocabulary_quiz.db"
HOST = "0.0.0.0"
PORT = int(__import__("os").environ.get("PORT", 8000))
SESSIONS = {}  # In-memory sessions; server restart logs users out.

def init_db():
    with sqlite3.connect(DB) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS materials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                text TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS quiz_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                score INTEGER NOT NULL,
                total INTEGER NOT NULL,
                date TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 240000).hex()

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def send_json(self, status, data, cookie=None, clear_cookie=False):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", f"vquiz_session={cookie}; HttpOnly; SameSite=Lax; Path=/")
        if clear_cookie:
            self.send_header("Set-Cookie", "vquiz_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 2_000_000:
            raise ValueError("So‘rov juda katta")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8") or "{}")

    def current_user(self):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        morsel = cookie.get("vquiz_session")
        if not morsel:
            return None
        user_id = SESSIONS.get(morsel.value)
        if not user_id:
            return None
        with sqlite3.connect(DB) as conn:
            row = conn.execute("SELECT id,username,display_name FROM users WHERE id=?", (user_id,)).fetchone()
        return {"id": row[0], "username": row[1], "name": row[2]} if row else None

    def require_user(self):
        user = self.current_user()
        if not user:
            self.send_json(401, {"error": "Avval akkauntingizga kiring."})
            return None
        return user

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/me":
            user = self.current_user()
            return self.send_json(200, {"user": {"username": user["username"], "name": user["name"]} if user else None})
        if path == "/api/material":
            user = self.require_user()
            if not user: return
            with sqlite3.connect(DB) as conn:
                row = conn.execute("SELECT text FROM materials WHERE user_id=?", (user["id"],)).fetchone()
            return self.send_json(200, {"text": row[0] if row else ""})
        if path == "/api/history":
            user = self.require_user()
            if not user: return
            with sqlite3.connect(DB) as conn:
                rows = conn.execute(
                    "SELECT score,total,date FROM quiz_history WHERE user_id=? ORDER BY id DESC LIMIT 100",
                    (user["id"],)
                ).fetchall()
            return self.send_json(200, {"entries": [{"score":r[0],"total":r[1],"date":r[2]} for r in rows]})
        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self.read_json()
        except Exception:
            return self.send_json(400, {"error": "JSON ma’lumot noto‘g‘ri"})
        if path == "/api/register":
            username = str(data.get("username", "")).strip()
            password = data.get("password", "")
            name = str(data.get("name", "")).strip()[:60] or username
            if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
                return self.send_json(400, {"error": "Login 3–32 belgidan iborat bo‘lsin: harf, raqam, _ . -"})
            if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
                return self.send_json(400, {"error": "Parol kamida 8, ko‘pi bilan 128 belgi bo‘lsin."})
            salt = secrets.token_hex(16)
            pw_hash = hash_password(password, salt)
            try:
                with sqlite3.connect(DB) as conn:
                    cur = conn.execute(
                        "INSERT INTO users(username,display_name,password_hash,password_salt) VALUES(?,?,?,?)",
                        (username, name, pw_hash, salt)
                    )
                    user_id = cur.lastrowid
            except sqlite3.IntegrityError:
                return self.send_json(409, {"error": "Bu login band. Boshqa login tanlang."})
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = user_id
            return self.send_json(201, {"message": "Akkaunt yaratildi va tizimga kirdingiz."}, cookie=token)
        if path == "/api/login":
            username = str(data.get("username", "")).strip()
            password = data.get("password", "")
            with sqlite3.connect(DB) as conn:
                row = conn.execute(
                    "SELECT id,password_hash,password_salt FROM users WHERE username=? COLLATE NOCASE",
                    (username,)
                ).fetchone()
            if not row or not isinstance(password, str) or not hmac.compare_digest(hash_password(password, row[2]), row[1]):
                return self.send_json(401, {"error": "Login yoki parol noto‘g‘ri."})
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = row[0]
            return self.send_json(200, {"message": "Akkauntga kirdingiz."}, cookie=token)
        if path == "/api/logout":
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            morsel = cookie.get("vquiz_session")
            if morsel:
                SESSIONS.pop(morsel.value, None)
            return self.send_json(200, {"message": "Akkauntdan chiqdingiz."}, clear_cookie=True)
        user = self.require_user()
        if not user: return
        if path == "/api/material":
            text = data.get("text", "")
            if not isinstance(text, str) or len(text) > 1_000_000:
                return self.send_json(400, {"error": "Material noto‘g‘ri yoki juda katta"})
            with sqlite3.connect(DB) as conn:
                conn.execute(
                    "INSERT INTO materials(user_id,text,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) "
                    "ON CONFLICT(user_id) DO UPDATE SET text=excluded.text,updated_at=CURRENT_TIMESTAMP",
                    (user["id"], text)
                )
            return self.send_json(200, {"message": "Material akkauntingiz bazasiga saqlandi."})
        if path == "/api/history":
            entries = data.get("entries", [])
            if not isinstance(entries, list) or len(entries) > 100:
                return self.send_json(400, {"error": "Test tarixi formati noto‘g‘ri"})
            with sqlite3.connect(DB) as conn:
                for item in entries:
                    try:
                        score, total = int(item["score"]), int(item["total"])
                        date = str(item["date"])[:80]
                        if total > 0 and 0 <= score <= total:
                            conn.execute("INSERT INTO quiz_history(user_id,score,total,date) VALUES(?,?,?,?)",
                                         (user["id"],score,total,date))
                    except (KeyError, TypeError, ValueError):
                        continue
            return self.send_json(200, {"message": "Test tarixi akkauntingizga saqlandi."})
        return self.send_json(404, {"error": "API yo‘li topilmadi"})

if __name__ == "__main__":
    init_db()
    print(f"Vocabulary Quiz server: http://{HOST}:{PORT}")
    print("Akkauntlar lokal demo rejimida. Serverni to‘xtatish: Ctrl+C.")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
