import os
import re
import secrets
from functools import wraps

import pymysql
import pymysql.cursors
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, g, make_response, jsonify, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeSerializer, BadSignature, BadData
from dotenv import load_dotenv

# ─── Load .env (lokal). Di Railway, env var sudah di-inject otomatis. ────────
load_dotenv()

app = Flask(__name__)

# [FIX VULN-01] Secret key kuat & acak.
# Sebaiknya selalu di-set lewat env var FLASK_SECRET_KEY agar session tidak
# invalid setiap kali aplikasi restart. Jika tidak ada, generate token acak
# (lebih aman daripada nilai default yang bisa ditebak/hardcoded).
_secret = os.environ.get("FLASK_SECRET_KEY")
if not _secret:
    _secret = secrets.token_hex(32)
    print("[WARNING] FLASK_SECRET_KEY tidak diset di environment. "
          "Menggunakan secret key acak sementara (session akan invalid "
          "setiap restart). Set FLASK_SECRET_KEY untuk produksi.")
app.secret_key = _secret

# ─── Cookie & Session Hardening ───────────────────────────────────────────────
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Aktifkan cookie Secure (HTTPS-only) di production (Railway selalu HTTPS)
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_DEBUG", "False") == "False",
)

# [FIX VULN-06] Serializer untuk preferensi (ganti pickle yang rawan RCE)
prefs_serializer = URLSafeSerializer(app.secret_key, salt="user-prefs")


@app.after_request
def set_security_headers(response):
    # [FIX VULN-04] Tambahan: Content-Security-Policy untuk mitigasi XSS
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:;"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def admin_required(f):
    """[FIX VULN-05] Decorator: hanya untuk user dengan role 'admin'."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorated


# ─── DB Config ───────────────────────────────────────────────────────────────
# Railway menyediakan MYSQL_URL (format: mysql://user:pass@host:port/db)
# Kalau tidak ada, fallback ke variabel individual dari .env

def _parse_db_config():
    # Coba MYSQL_URL dulu (Railway reference format)
    url = os.environ.get("MYSQL_URL") or os.environ.get("DATABASE_URL", "")
    if url and (url.startswith("mysql://") or url.startswith("mysql+pymysql://")):
        m = re.match(
            r"mysql(?:\+pymysql)?://([^:]+):([^@]*)@([^:/]+):?(\d*)/(.+)", url
        )
        if m:
            cfg = {
                "host":     m.group(3),
                "port":     int(m.group(4)) if m.group(4) else 3306,
                "user":     m.group(1),
                "password": m.group(2),
                "db":       m.group(5).split("?")[0],
                "charset":  "utf8mb4",
                "cursorclass": pymysql.cursors.DictCursor,
                "autocommit": False,
            }
            print(f"[db] Konek via MYSQL_URL ke host: {cfg['host']}")
            return cfg

    # Fallback: baca variabel individual (Railway inject MYSQL_HOST dll, atau dari .env lokal)
    host = os.environ.get("MYSQL_HOST") or os.environ.get("MYSQLHOST", "localhost")
    port = int(os.environ.get("MYSQL_PORT") or os.environ.get("MYSQLPORT", 3306))
    user = os.environ.get("MYSQL_USER") or os.environ.get("MYSQLUSER", "root")
    password = os.environ.get("MYSQL_PASSWORD") or os.environ.get("MYSQLPASSWORD", "")
    db = os.environ.get("MYSQL_DB") or os.environ.get("MYSQLDATABASE", "edutask")

    print(f"[db] Konek via variabel individual ke host: {host}")
    return {
        "host":     host,
        "port":     port,
        "user":     user,
        "password": password,
        "db":       db,
        "charset":  "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "autocommit": False,
    }

DB_CONFIG = _parse_db_config()


# ─── DB Helpers ──────────────────────────────────────────────────────────────

def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = pymysql.connect(**DB_CONFIG)
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


def init_db():
    """Buat tabel jika belum ada, lalu seed data awal.
    Di Railway, database sudah dibuat otomatis.
    Di lokal, coba buat database terlebih dahulu.
    """
    if not os.environ.get("RAILWAY_ENVIRONMENT"):
        try:
            cfg = {k: v for k, v in DB_CONFIG.items() if k not in ("db", "cursorclass", "autocommit")}
            cfg["cursorclass"] = pymysql.cursors.DictCursor
            conn_tmp = pymysql.connect(**cfg)
            with conn_tmp.cursor() as cur:
                cur.execute(
                    f"CREATE DATABASE IF NOT EXISTS `{DB_CONFIG['db']}` "
                    f"CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                )
            conn_tmp.commit()
            conn_tmp.close()
        except Exception as e:
            print(f"[init_db] Lewati CREATE DATABASE: {e}")

    conn = pymysql.connect(**DB_CONFIG)
    try:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id        INT AUTO_INCREMENT PRIMARY KEY,
                    username  VARCHAR(100) UNIQUE NOT NULL,
                    password  VARCHAR(255) NOT NULL,
                    role      VARCHAR(20) DEFAULT 'student',
                    bio       TEXT DEFAULT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS tasks (
                    id          INT AUTO_INCREMENT PRIMARY KEY,
                    user_id     INT NOT NULL,
                    title       VARCHAR(255) NOT NULL,
                    description TEXT,
                    subject     VARCHAR(100),
                    due_date    VARCHAR(20),
                    priority    VARCHAR(20) DEFAULT 'medium',
                    status      VARCHAR(20) DEFAULT 'pending',
                    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS notes (
                    id         INT AUTO_INCREMENT PRIMARY KEY,
                    user_id    INT NOT NULL,
                    title      VARCHAR(255) NOT NULL,
                    content    TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            # Seed default users
            # [FIX VULN-01] Password di-hash sebelum disimpan (bukan plaintext)
            cur.execute("SELECT COUNT(*) AS c FROM users")
            if cur.fetchone()["c"] == 0:
                admin_hash = generate_password_hash("admin123", method="pbkdf2:sha256", salt_length=16)
                student_hash = generate_password_hash("password1", method="pbkdf2:sha256", salt_length=16)
                cur.execute(
                    "INSERT INTO users (username, password, role) VALUES (%s, %s, %s), (%s, %s, %s)",
                    ("admin", admin_hash, "admin", "student1", student_hash, "student"),
                )
        conn.commit()
        print("[init_db] Database MySQL berhasil diinisialisasi.")
    finally:
        conn.close()


# ─── Auth ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # [FIX VULN-02] Gunakan parameterized query, hanya cari berdasarkan username
        db = get_db()
        with db.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE username=%s", (username,))
            user = cur.fetchone()

        # [FIX VULN-01] Verifikasi password menggunakan hash, bukan plaintext
        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        else:
            error = "Username atau password salah."

    return render_template("login.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            error = "Semua field wajib diisi."
        elif len(password) < 6:
            error = "Password minimal 6 karakter."
        else:
            db = get_db()
            try:
                # [FIX VULN-01] Hash password sebelum disimpan
                hashed = generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)
                with db.cursor() as cur:
                    cur.execute(
                        "INSERT INTO users (username, password) VALUES (%s, %s)",
                        (username, hashed),
                    )
                db.commit()
                return redirect(url_for("login"))
            except pymysql.err.IntegrityError:
                error = "Username sudah digunakan."

    return render_template("register.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ─── Dashboard ───────────────────────────────────────────────────────────────

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    with db.cursor() as cur:
        cur.execute(
            "SELECT * FROM tasks WHERE user_id=%s ORDER BY created_at DESC LIMIT 5",
            (session["user_id"],),
        )
        tasks = cur.fetchall()

        cur.execute(
            "SELECT * FROM notes WHERE user_id=%s ORDER BY created_at DESC LIMIT 3",
            (session["user_id"],),
        )
        notes = cur.fetchall()

        cur.execute(
            "SELECT COUNT(*) as c FROM tasks WHERE user_id=%s", (session["user_id"],)
        )
        total_tasks = cur.fetchone()["c"]

        cur.execute(
            "SELECT COUNT(*) as c FROM tasks WHERE user_id=%s AND status='done'",
            (session["user_id"],),
        )
        done_tasks = cur.fetchone()["c"]

    return render_template(
        "dashboard.html",
        tasks=tasks,
        notes=notes,
        total_tasks=total_tasks,
        done_tasks=done_tasks,
    )


# ─── Tasks ───────────────────────────────────────────────────────────────────

@app.route("/tasks")
def tasks():
    if "user_id" not in session:
        return redirect(url_for("login"))

    status_filter = request.args.get("status", "all")
    db = get_db()
    with db.cursor() as cur:
        if status_filter == "all":
            cur.execute(
                "SELECT * FROM tasks WHERE user_id=%s ORDER BY due_date ASC",
                (session["user_id"],),
            )
        else:
            cur.execute(
                "SELECT * FROM tasks WHERE user_id=%s AND status=%s ORDER BY due_date ASC",
                (session["user_id"], status_filter),
            )
        rows = cur.fetchall()

    return render_template("tasks.html", tasks=rows, status_filter=status_filter)


@app.route("/tasks/add", methods=["GET", "POST"])
def add_task():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        title       = request.form.get("title", "")
        description = request.form.get("description", "")
        subject     = request.form.get("subject", "")
        due_date    = request.form.get("due_date", "")
        priority    = request.form.get("priority", "medium")

        db = get_db()
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO tasks (user_id,title,description,subject,due_date,priority) "
                "VALUES (%s,%s,%s,%s,%s,%s)",
                (session["user_id"], title, description, subject, due_date, priority),
            )
        db.commit()
        return redirect(url_for("tasks"))

    return render_template("add_task.html")


@app.route("/tasks/edit/<int:task_id>", methods=["GET", "POST"])
def edit_task(task_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    with db.cursor() as cur:
        # [FIX VULN-03] Pastikan task milik user yang sedang login
        cur.execute("SELECT * FROM tasks WHERE id=%s AND user_id=%s", (task_id, session["user_id"]))
        task = cur.fetchone()

    if not task:
        abort(404)

    if request.method == "POST":
        title       = request.form.get("title", "")
        description = request.form.get("description", "")
        subject     = request.form.get("subject", "")
        due_date    = request.form.get("due_date", "")
        priority    = request.form.get("priority", "medium")
        status      = request.form.get("status", "pending")

        with db.cursor() as cur:
            cur.execute(
                "UPDATE tasks SET title=%s,description=%s,subject=%s,"
                "due_date=%s,priority=%s,status=%s WHERE id=%s AND user_id=%s",
                (title, description, subject, due_date, priority, status, task_id, session["user_id"]),
            )
        db.commit()
        return redirect(url_for("tasks"))

    return render_template("edit_task.html", task=task)


@app.route("/tasks/delete/<int:task_id>")
def delete_task(task_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    with db.cursor() as cur:
        # [FIX VULN-03] Hanya hapus task milik user yang sedang login
        cur.execute("DELETE FROM tasks WHERE id=%s AND user_id=%s", (task_id, session["user_id"]))
    db.commit()
    return redirect(url_for("tasks"))


@app.route("/tasks/status/<int:task_id>", methods=["POST"])
def update_status(task_id):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    new_status = request.form.get("status", "pending")
    db = get_db()
    with db.cursor() as cur:
        # [FIX VULN-03] Hanya update task milik user yang sedang login
        cur.execute(
            "UPDATE tasks SET status=%s WHERE id=%s AND user_id=%s",
            (new_status, task_id, session["user_id"]),
        )
        affected = cur.rowcount
    db.commit()
    if affected == 0:
        return jsonify({"error": "Forbidden"}), 403
    return jsonify({"ok": True})


# ─── Notes ───────────────────────────────────────────────────────────────────

@app.route("/notes")
def notes():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    with db.cursor() as cur:
        cur.execute(
            "SELECT * FROM notes WHERE user_id=%s ORDER BY created_at DESC",
            (session["user_id"],),
        )
        rows = cur.fetchall()

    return render_template("notes.html", notes=rows)


@app.route("/notes/add", methods=["GET", "POST"])
def add_note():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        title   = request.form.get("title", "")
        content = request.form.get("content", "")
        db = get_db()
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO notes (user_id, title, content) VALUES (%s,%s,%s)",
                (session["user_id"], title, content),
            )
        db.commit()
        return redirect(url_for("notes"))

    return render_template("add_note.html")


@app.route("/notes/view/<int:note_id>")
def view_note(note_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    with db.cursor() as cur:
        # [FIX VULN-03] Pastikan note milik user yang sedang login
        cur.execute("SELECT * FROM notes WHERE id=%s AND user_id=%s", (note_id, session["user_id"]))
        note = cur.fetchone()

    if not note:
        abort(404)
    return render_template("view_note.html", note=note)


@app.route("/notes/delete/<int:note_id>")
def delete_note(note_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    with db.cursor() as cur:
        # [FIX VULN-03] Hanya hapus note milik user yang sedang login
        cur.execute("DELETE FROM notes WHERE id=%s AND user_id=%s", (note_id, session["user_id"]))
    db.commit()
    return redirect(url_for("notes"))


# ─── Profile ─────────────────────────────────────────────────────────────────

@app.route("/profile", methods=["GET", "POST"])
def profile():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    with db.cursor() as cur:
        cur.execute("SELECT * FROM users WHERE id=%s", (session["user_id"],))
        user = cur.fetchone()

    success = None
    if request.method == "POST":
        # [FIX VULN-04] Bio disimpan apa adanya; output di template TIDAK
        # menggunakan filter |safe lagi sehingga Jinja2 auto-escape aktif
        # dan mencegah Stored XSS.
        bio = request.form.get("bio", "")[:1000]
        with db.cursor() as cur:
            cur.execute(
                "UPDATE users SET bio=%s WHERE id=%s", (bio, session["user_id"])
            )
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE id=%s", (session["user_id"],))
            user = cur.fetchone()
        success = "Profil berhasil diperbarui."

    return render_template("profile.html", user=user, success=success)


# ─── Search ──────────────────────────────────────────────────────────────────

@app.route("/search")
def search():
    if "user_id" not in session:
        return redirect(url_for("login"))

    # [FIX VULN-04] query akan di-escape otomatis oleh Jinja2 di template
    # (filter |safe sudah dihapus dari search.html)
    query = request.args.get("q", "")
    db = get_db()

    # [FIX VULN-02] Gunakan parameterized query untuk mencegah SQL Injection
    with db.cursor() as cur:
        cur.execute(
            "SELECT * FROM tasks WHERE user_id=%s AND title LIKE %s",
            (session["user_id"], f"%{query}%"),
        )
        results = cur.fetchall()

    return render_template("search.html", query=query, results=results)


# ─── Admin ───────────────────────────────────────────────────────────────────

@app.route("/admin")
@admin_required
def admin():
    # [FIX VULN-05] Hanya role 'admin' yang dapat mengakses panel ini
    db = get_db()
    with db.cursor() as cur:
        cur.execute("SELECT id,username,role,bio FROM users")
        users = cur.fetchall()

        cur.execute(
            "SELECT t.*,u.username FROM tasks t "
            "JOIN users u ON t.user_id=u.id ORDER BY t.created_at DESC"
        )
        all_tasks = cur.fetchall()

    return render_template("admin.html", users=users, all_tasks=all_tasks)


@app.route("/admin/delete_user/<int:user_id>")
@admin_required
def delete_user(user_id):
    # [FIX VULN-05] Hanya role 'admin' yang dapat menghapus user
    if user_id == session["user_id"]:
        abort(400)  # cegah admin menghapus akunnya sendiri
    db = get_db()
    with db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE id=%s", (user_id,))
    db.commit()
    return redirect(url_for("admin"))


# ─── Preferences ──────────────────────────────────────────────────────────────

ALLOWED_THEMES = {"light", "dark"}
ALLOWED_LANGS = {"id", "en"}


def _load_prefs():
    """[FIX VULN-06] Muat preferensi dari cookie dengan aman.
    Menggunakan itsdangerous (JSON + tanda tangan HMAC) sebagai pengganti
    pickle, sehingga cookie tidak bisa dimanipulasi untuk RCE."""
    prefs = {"theme": "light", "lang": "id", "notif": True}
    raw = request.cookies.get("prefs")
    if raw:
        try:
            loaded = prefs_serializer.loads(raw)
            if isinstance(loaded, dict):
                prefs.update({k: loaded[k] for k in ("theme", "lang", "notif") if k in loaded})
        except (BadSignature, BadData, Exception):
            pass
    return prefs


@app.route("/preferences", methods=["GET", "POST"])
def preferences():
    if "user_id" not in session:
        return redirect(url_for("login"))

    error = None
    prefs = _load_prefs()

    if request.method == "POST":
        # [FIX VULN-06] Validasi nilai input sebelum disimpan
        theme = request.form.get("theme", "light")
        lang = request.form.get("lang", "id")
        prefs["theme"] = theme if theme in ALLOWED_THEMES else "light"
        prefs["lang"] = lang if lang in ALLOWED_LANGS else "id"
        prefs["notif"] = request.form.get("notif") == "on"

        # Tanda tangani data dengan secret key aplikasi sebelum disimpan ke cookie
        encoded = prefs_serializer.dumps(prefs)
        resp = make_response(redirect(url_for("preferences")))
        resp.set_cookie(
            "prefs", encoded,
            httponly=True, samesite="Lax",
            secure=app.config["SESSION_COOKIE_SECURE"],
        )
        return resp

    return render_template("preferences.html", prefs=prefs, error=error)


# ─── API Endpoints ───────────────────────────────────────────────────────────

@app.route("/api/tasks")
def api_tasks():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401
    db = get_db()
    with db.cursor() as cur:
        cur.execute("SELECT * FROM tasks WHERE user_id=%s", (session["user_id"],))
        rows = cur.fetchall()
    return jsonify(rows)


@app.route("/api/users")
@admin_required
def api_users():
    # [FIX VULN-05] Hanya admin yang dapat mengakses daftar user
    db = get_db()
    with db.cursor() as cur:
        cur.execute("SELECT id,username,role FROM users")
        rows = cur.fetchall()
    return jsonify(rows)


# ─── Health Check (Railway ping) ─────────────────────────────────────────────

@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"}), 200


# ─── Init DB (dipanggil saat startup, kompatibel dengan gunicorn) ─────────────

with app.app_context():
    try:
        init_db()
    except Exception as e:
        print(f"[startup] init_db gagal: {e}")


# ─── Entry Point (lokal) ──────────────────────────────────────────────────────

if __name__ == "__main__":
    # [FIX VULN-01] Debug mode default-nya OFF (aman untuk produksi).
    # Set FLASK_DEBUG=True hanya untuk pengembangan lokal.
    app.run(
        debug=os.environ.get("FLASK_DEBUG", "False") == "True",
        host=os.environ.get("FLASK_HOST", "0.0.0.0"),
        port=int(os.environ.get("FLASK_PORT", 5000)),
    )
