import os
import ssl
import json
import time
import sqlite3
import socket
import threading
from dataclasses import dataclass
from typing import Dict, List, Tuple, Optional

from security_utils import load_or_create_fernet, hash_password, verify_password, PasswordHash

BASE_DIR = os.path.dirname(__file__)
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "ids_logs.db")
ENC_LOG_PATH = os.path.join(DATA_DIR, "ids_log.enc")
CERT_DIR = os.path.join(BASE_DIR, "cert")
CERT_PATH = os.path.join(CERT_DIR, "server.crt")
KEY_PATH = os.path.join(CERT_DIR, "server.key")

# IDS policy
WINDOW_SECONDS = 60
MAX_ATTEMPTS = 3
BLOCK_SECONDS = 3600  # 1 hour

@dataclass
class BlockInfo:
    until_ts: float

class IDSDatabase:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self._init()

    def _init(self):
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute("""
                CREATE TABLE IF NOT EXISTS logs(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    level TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    ip TEXT,
                    username TEXT,
                    message_enc BLOB NOT NULL
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS blocked_ips(
                    ip TEXT PRIMARY KEY,
                    blocked_until REAL NOT NULL
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS users(
                    username TEXT PRIMARY KEY,
                    salt_b64 TEXT NOT NULL,
                    hash_b64 TEXT NOT NULL,
                    iterations INTEGER NOT NULL,
                    role TEXT NOT NULL
                )
            """)
            conn.commit()

    def admin_exists(self) -> bool:
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1")
            return c.fetchone() is not None

    def ensure_admin(self, username: str, password: str):
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute("SELECT username FROM users WHERE username=?", (username,))
            if c.fetchone():
                return
            ph = hash_password(password)
            c.execute(
                "INSERT INTO users(username, salt_b64, hash_b64, iterations, role) VALUES(?,?,?,?,?)",
                (username, ph.salt_b64, ph.hash_b64, ph.iterations, "admin"),
            )
            conn.commit()

    def update_password(self, username: str, new_password: str):
        ph = hash_password(new_password)
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute(
                "UPDATE users SET salt_b64=?, hash_b64=?, iterations=? WHERE username=?",
                (ph.salt_b64, ph.hash_b64, ph.iterations, username),
            )
            conn.commit()

    def verify_user(self, username: str, password: str) -> Tuple[bool, Optional[str]]:
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute("SELECT salt_b64, hash_b64, iterations, role FROM users WHERE username=?", (username,))
            row = c.fetchone()
            if not row:
                return False, None
            ph = PasswordHash(salt_b64=row[0], hash_b64=row[1], iterations=row[2])
            ok = verify_password(password, ph)
            return ok, row[3] if ok else None

    def write_log(self, ts: str, level: str, event_type: str, ip: str, username: str, msg_enc: bytes):
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute(
                "INSERT INTO logs(ts, level, event_type, ip, username, message_enc) VALUES(?,?,?,?,?,?)",
                (ts, level, event_type, ip, username, msg_enc),
            )
            conn.commit()

    def set_block(self, ip: str, until_ts: float):
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute("INSERT OR REPLACE INTO blocked_ips(ip, blocked_until) VALUES(?,?)", (ip, until_ts))
            conn.commit()

    def remove_block(self, ip: str):
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute("DELETE FROM blocked_ips WHERE ip=?", (ip,))
            conn.commit()

    def get_blocks(self) -> List[Tuple[str, float]]:
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute("SELECT ip, blocked_until FROM blocked_ips ORDER BY blocked_until DESC")
            return c.fetchall()

    def get_recent_logs(self, limit: int = 200) -> List[Tuple]:
        with sqlite3.connect(self.path) as conn:
            c = conn.cursor()
            c.execute("SELECT ts, level, event_type, ip, username, message_enc FROM logs ORDER BY id DESC LIMIT ?", (limit,))
            return c.fetchall()

class IDSEngine:
    def __init__(self, db: IDSDatabase):
        self.db = db
        self.fernet = load_or_create_fernet()
        self.attempts: Dict[str, List[float]] = {}
        self.blocks: Dict[str, BlockInfo] = {}
        self.lock = threading.Lock()
        self._load_blocks_from_db()

    def _load_blocks_from_db(self):
        now = time.time()
        for ip, until_ts in self.db.get_blocks():
            if until_ts > now:
                self.blocks[ip] = BlockInfo(until_ts=until_ts)

    def _enc(self, s: str) -> bytes:
        return self.fernet.encrypt(s.encode("utf-8"))

    def _append_encrypted_file(self, line: bytes):
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(ENC_LOG_PATH, "ab") as f:
            f.write(line + b"\n")

    def log(self, level: str, event_type: str, ip: str, username: str, message: str):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        enc = self._enc(message)
        self.db.write_log(ts, level, event_type, ip, username, enc)
        self._append_encrypted_file(self._enc(f"[{ts}] {level} {event_type} ip={ip} user={username} msg={message}"))

    def is_blocked(self, ip: str) -> bool:
        with self.lock:
            info = self.blocks.get(ip)
            return bool(info and info.until_ts > time.time())

    def unblock(self, ip: str):
        with self.lock:
            if ip in self.blocks:
                del self.blocks[ip]
            self.db.remove_block(ip)
        self.log("INFO", "UNBLOCK", ip, "", "IP manually unblocked by admin.")

    def tick_auto_unblock(self):
        now = time.time()
        expired = []
        with self.lock:
            for ip, info in self.blocks.items():
                if info.until_ts <= now:
                    expired.append(ip)
            for ip in expired:
                del self.blocks[ip]
                self.db.remove_block(ip)
        for ip in expired:
            self.log("INFO", "AUTO_UNBLOCK", ip, "", "IP auto-unblocked after block duration.")

    def record_login_attempt(self, ip: str, username: str, success: bool):
        if self.is_blocked(ip):
            self.log("WARNING", "BLOCKED_ATTEMPT", ip, username, "Blocked IP tried to authenticate.")
            return {"status": "blocked", "message": "IP is blocked."}

        if success:
            self.log("INFO", "LOGIN_SUCCESS", ip, username, "Successful login.")
            return {"status": "ok", "message": "Login ok."}

        now = time.time()
        with self.lock:
            ts_list = self.attempts.setdefault(ip, [])
            ts_list.append(now)
            cutoff = now - WINDOW_SECONDS
            self.attempts[ip] = [t for t in ts_list if t >= cutoff]
            count = len(self.attempts[ip])

        self.log("INFO", "LOGIN_FAIL", ip, username, f"Failed login attempt (count={count} in {WINDOW_SECONDS}s).")

        if count >= MAX_ATTEMPTS:
            until_ts = now + BLOCK_SECONDS
            with self.lock:
                self.blocks[ip] = BlockInfo(until_ts=until_ts)
                self.attempts[ip] = []
            self.db.set_block(ip, until_ts)
            self.log("CRITICAL", "BRUTE_FORCE", ip, username, f"Brute-force suspected. IP blocked for {BLOCK_SECONDS}s.")
            return {"status": "blocked", "message": "Too many failures. IP blocked."}

        return {"status": "fail", "message": "Invalid credentials."}

class TLSServer:
    def __init__(self, host="127.0.0.1", port=8443):
        self.host = host
        self.port = port
        self.db = IDSDatabase(DB_PATH)

        # First-run admin creation (NO hardcoded password)
        if not self.db.admin_exists():
            admin_user = os.environ.get("IDS_ADMIN_USER", "admin")
            admin_pass = os.environ.get("IDS_ADMIN_PASS")
            if not admin_pass:
                admin_pass = input("First run setup: Create admin password (8+ chars): ").strip()
                if len(admin_pass) < 8:
                    raise ValueError("Admin password must be at least 8 characters.")
            self.db.ensure_admin(admin_user, admin_pass)

        self.engine = IDSEngine(self.db)

        # replay prevention
        self.seen_nonces = {}  # nonce -> expiry_ts
        self.nonce_lock = threading.Lock()
        self.REPLAY_WINDOW = 30  # seconds

        self._stop = threading.Event()

    def _ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)
        return ctx

    def _replay_check(self, req: dict) -> bool:
        ts = req.get("ts")
        nonce = req.get("nonce")
        if not isinstance(ts, int) or not isinstance(nonce, str) or len(nonce) < 16:
            return False

        now = int(time.time())
        if abs(now - ts) > self.REPLAY_WINDOW:
            return False

        with self.nonce_lock:
            expired = [n for n, exp in self.seen_nonces.items() if exp <= now]
            for n in expired:
                del self.seen_nonces[n]

            if nonce in self.seen_nonces:
                return False

            self.seen_nonces[nonce] = now + self.REPLAY_WINDOW

        return True

    def serve_forever(self):
        if not os.path.exists(CERT_PATH) or not os.path.exists(KEY_PATH):
            raise FileNotFoundError("Missing TLS cert/key. Generate cert/server.crt and cert/server.key first.")

        ctx = self._ssl_context()

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((self.host, self.port))
            sock.listen(5)
            sock.settimeout(1.0)

            with ctx.wrap_socket(sock, server_side=True) as ssock:
                print(f"[IDS Server] TLS listening on {self.host}:{self.port}")
                while not self._stop.is_set():
                    self.engine.tick_auto_unblock()
                    try:
                        conn, addr = ssock.accept()
                    except socket.timeout:
                        continue
                    threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True).start()

    def stop(self):
        self._stop.set()

    def _handle_client(self, conn: ssl.SSLSocket, addr):
        with conn:
            try:
                raw = conn.recv(65535)
                if not raw:
                    return
                req = json.loads(raw.decode("utf-8"))
            except Exception:
                return

            if not self._replay_check(req):
                conn.sendall(json.dumps({"ok": False, "error": "replay_or_invalid"}).encode("utf-8"))
                return

            action = req.get("action")

            # Admin API
            if action in ("admin_login", "admin_get_logs", "admin_get_blocks", "admin_unblock", "admin_change_password"):
                username = req.get("username", "")
                password = req.get("password", "")
                ok, role = self.db.verify_user(username, password)
                if not ok or role != "admin":
                    conn.sendall(json.dumps({"ok": False, "error": "auth_failed"}).encode("utf-8"))
                    return

                if action == "admin_login":
                    conn.sendall(json.dumps({"ok": True, "role": role}).encode("utf-8"))
                    return

                if action == "admin_get_blocks":
                    blocks = self.db.get_blocks()
                    conn.sendall(json.dumps({"ok": True, "blocks": blocks}).encode("utf-8"))
                    return

                if action == "admin_unblock":
                    ip = req.get("ip", "")
                    self.engine.unblock(ip)
                    conn.sendall(json.dumps({"ok": True}).encode("utf-8"))
                    return

                if action == "admin_get_logs":
                    rows = self.db.get_recent_logs(limit=int(req.get("limit", 200)))
                    out = []
                    for ts, level, event_type, ip, user, msg_enc in rows:
                        msg = self.engine.fernet.decrypt(msg_enc).decode("utf-8")
                        out.append((ts, level, event_type, ip, user, msg))
                    conn.sendall(json.dumps({"ok": True, "logs": out}).encode("utf-8"))
                    return

                if action == "admin_change_password":
                    new_password = req.get("new_password", "")
                    if len(new_password) < 8:
                        conn.sendall(json.dumps({"ok": False, "error": "weak_password"}).encode("utf-8"))
                        return
                    self.db.update_password(username, new_password)
                    self.engine.log("INFO", "PASS_CHANGE", "", username, "Admin password changed.")
                    conn.sendall(json.dumps({"ok": True}).encode("utf-8"))
                    return

            # Client event API (protected by TLS + replay prevention)
            if action == "login_attempt":
                ip = req.get("ip", addr[0])
                user = req.get("login_user", "")
                success = bool(req.get("success", False))
                result = self.engine.record_login_attempt(ip, user, success)
                conn.sendall(json.dumps({"ok": True, "result": result}).encode("utf-8"))
                return

            conn.sendall(json.dumps({"ok": False, "error": "unknown_action"}).encode("utf-8"))

if __name__ == "__main__":
    TLSServer().serve_forever()
