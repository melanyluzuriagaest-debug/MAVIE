import base64
import calendar
import io
import os
import sqlite3
import time
import uuid
from datetime import date, datetime, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template_string,
    request,
    send_from_directory,
    session,
    url_for,
)
from PIL import Image, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
secret_key = os.environ.get("FLASK_SECRET_KEY", "").strip()
if not secret_key:
    raise RuntimeError("Falta FLASK_SECRET_KEY en el entorno o archivo .env.")

app.secret_key = secret_key

max_upload_mb = int(os.environ.get("MAX_UPLOAD_MB", "10"))
app.config["MAX_CONTENT_LENGTH"] = max_upload_mb * 1024 * 1024

https_enabled = os.environ.get("HTTPS_ENABLED", "false").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = https_enabled

# Persistent storage: on Railway set DATA_DIR=/data. Locally, use the project folder.
DATA_DIR = os.environ.get("DATA_DIR", BASE_DIR).strip() or BASE_DIR
os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)

db_env = os.environ.get("DATABASE_PATH", "vinculo_pareja.db").strip()
DB_PATH = db_env if os.path.isabs(db_env) else os.path.join(DATA_DIR, db_env)
os.makedirs(os.path.dirname(DB_PATH) or DATA_DIR, mode=0o700, exist_ok=True)

# Keep uploaded files on the same persistent volume as the SQLite database.
UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
INSTANT_FOLDER = os.path.join(DATA_DIR, "instant_uploads")
os.makedirs(UPLOAD_FOLDER, mode=0o700, exist_ok=True)
os.makedirs(INSTANT_FOLDER, mode=0o700, exist_ok=True)

ALLOWED_PIL_FORMATS = {
    "JPEG": "jpg",
    "PNG": "png",
    "WEBP": "webp",
    "GIF": "gif",
}

MAX_COUPLE_MEMBERS = 2
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCK_SECONDS = 300
FAILED_LOGINS: dict[str, list[float]] = {}


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def harden_db_permissions() -> None:
    if os.path.exists(DB_PATH):
        os.chmod(DB_PATH, 0o600)
    os.chmod(UPLOAD_FOLDER, 0o700)
    os.chmod(INSTANT_FOLDER, 0o700)


def log_activity(conn: sqlite3.Connection, couple_id: int, actor_id: int, summary: str) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    conn.execute(
        """
        INSERT INTO activity_alerts (couple_id, actor_id, summary, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (couple_id, actor_id, summary, now),
    )


def seed_default_options(conn: sqlite3.Connection, couple_id: int, actor_id: int) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")

    default_categories = [
        "Mejorar la relación",
        "Darnos amor",
        "Comunicación",
        "Comunicación sexual",
        "Ideas y planes",
        "Recomendaciones",
    ]
    for name in default_categories:
        conn.execute(
            """
            INSERT OR IGNORE INTO custom_options (couple_id, option_type, label, created_by, created_at)
            VALUES (?, 'category', ?, ?, ?)
            """,
            (couple_id, name, actor_id, now),
        )

    default_badges = [
        "Me encanta",
        "A conversar",
        "Plan pendiente",
        "Deseo / Intimidad",
        "Para hoy",
    ]
    for label in default_badges:
        conn.execute(
            """
            INSERT OR IGNORE INTO custom_options (couple_id, option_type, label, created_by, created_at)
            VALUES (?, 'badge', ?, ?, ?)
            """,
            (couple_id, label, actor_id, now),
        )

    default_spaces = [
        ("Acuerdos y metas", "Compromisos, hábitos y cosas que queremos construir juntos."),
        ("Comunicación sexual", "Deseos, confianza, límites y qué nos hace sentir mejor."),
        ("Recomendaciones", "Lugares, películas, series, comidas, música o ideas para guardar."),
    ]
    for title, desc in default_spaces:
        conn.execute(
            """
            INSERT OR IGNORE INTO custom_spaces (couple_id, title, description, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (couple_id, title, desc, actor_id, now),
        )

    default_lists = [
        ("Planes juntos", "Citas, salidas y escapadas que queremos hacer."),
        ("Ideas de amor y conexión", "Detalles, sorpresas y momentos para cuidarnos."),
        ("Comunicación íntima y deseos", "Cosas que queremos conversar o probar con cariño y confianza."),
        ("Recomendaciones", "Películas, cafeterías, libros o lugares por probar."),
    ]
    for title, desc in default_lists:
        conn.execute(
            """
            INSERT OR IGNORE INTO checklists (couple_id, title, description, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (couple_id, title, desc, actor_id, now),
        )


def init_db() -> None:
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS couples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            invite_code TEXT UNIQUE NOT NULL,
            recovery_phrase TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            couple_id INTEGER NOT NULL,
            welcome_note TEXT NOT NULL DEFAULT '',
            welcome_updated_at TEXT NOT NULL DEFAULT '',
            quick_login_enabled INTEGER NOT NULL DEFAULT 0,
            quick_login_token TEXT NOT NULL DEFAULT '',
            last_login_at TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS custom_options (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            option_type TEXT NOT NULL CHECK(option_type IN ('category', 'badge')),
            label TEXT NOT NULL,
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(couple_id, option_type, label),
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS custom_spaces (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(couple_id, title),
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS space_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            space_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (space_id) REFERENCES custom_spaces (id) ON DELETE CASCADE,
            FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS checklists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(couple_id, title),
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS checklist_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            checklist_id INTEGER NOT NULL,
            text TEXT NOT NULL,
            author_id INTEGER NOT NULL,
            done INTEGER NOT NULL DEFAULT 0,
            done_by_name TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (checklist_id) REFERENCES checklists (id) ON DELETE CASCADE,
            FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            loved INTEGER NOT NULL DEFAULT 0,
            selected_badge TEXT DEFAULT '',
            reply_text TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS memories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            caption TEXT NOT NULL,
            liked INTEGER NOT NULL DEFAULT 0,
            comment_text TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS instant_photos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            caption TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS important_dates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            event_date TEXT NOT NULL,
            event_type TEXT NOT NULL CHECK(event_type IN ('importante', 'cumplemes')),
            title TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS intimacy_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            log_date TEXT NOT NULL,
            mood_tag TEXT NOT NULL DEFAULT 'Conexión',
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS activity_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            couple_id INTEGER NOT NULL,
            actor_id INTEGER NOT NULL,
            summary TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (couple_id) REFERENCES couples (id) ON DELETE CASCADE,
            FOREIGN KEY (actor_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    conn.commit()
    conn.close()
    harden_db_permissions()


def has_any_users() -> bool:
    conn = get_db()
    row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
    conn.close()
    return bool(row and row["cnt"] > 0)


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = uuid.uuid4().hex
        session["csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = get_csrf_token


def verify_csrf() -> None:
    sent_token = request.form.get("csrf_token", "")
    expected_token = session.get("csrf_token", "")
    if not sent_token or not expected_token or sent_token != expected_token:
        abort(403, description="Token CSRF inválido.")


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return user


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("index"))
        if user["role"] != "admin":
            abort(403, description="Se requieren permisos de administrador.")
        return fn(*args, **kwargs)

    return wrapper


def is_login_locked(key: str) -> bool:
    now = time.time()
    attempts = [t for t in FAILED_LOGINS.get(key, []) if now - t < LOGIN_LOCK_SECONDS]
    FAILED_LOGINS[key] = attempts
    return len(attempts) >= MAX_LOGIN_ATTEMPTS


def record_failed_login(key: str) -> None:
    now = time.time()
    attempts = [t for t in FAILED_LOGINS.get(key, []) if now - t < LOGIN_LOCK_SECONDS]
    attempts.append(now)
    FAILED_LOGINS[key] = attempts


def clear_failed_login(key: str) -> None:
    FAILED_LOGINS.pop(key, None)


def validate_and_save_image(file_storage, folder: str = UPLOAD_FOLDER) -> str | None:
    if not file_storage or not file_storage.filename:
        return None

    file_storage.stream.seek(0)
    try:
        with Image.open(file_storage.stream) as img:
            img.verify()
        file_storage.stream.seek(0)
        with Image.open(file_storage.stream) as img_check:
            fmt = (img_check.format or "").upper()
            ext = ALLOWED_PIL_FORMATS.get(fmt)
            if not ext:
                return None
            safe_name = f"{uuid.uuid4().hex}.{ext}"
            out_path = os.path.join(folder, safe_name)
            img_check.save(out_path, format=fmt)
            os.chmod(out_path, 0o600)
            return safe_name
    except (UnidentifiedImageError, OSError, ValueError):
        return None


def save_base64_instant_photo(data_url: str) -> str | None:
    if not data_url or "," not in data_url:
        return None
    header, b64_data = data_url.split(",", 1)
    if "image/jpeg" not in header and "image/png" not in header and "image/webp" not in header:
        return None
    try:
        raw = base64.b64decode(b64_data, validate=True)
        if len(raw) > max_upload_mb * 1024 * 1024:
            return None
        with Image.open(io.BytesIO(raw)) as img:
            img.verify()
        with Image.open(io.BytesIO(raw)) as img_check:
            fmt = (img_check.format or "").upper()
            ext = ALLOWED_PIL_FORMATS.get(fmt)
            if not ext:
                return None
            safe_name = f"{uuid.uuid4().hex}.{ext}"
            out_path = os.path.join(INSTANT_FOLDER, safe_name)
            img_check.save(out_path, format=fmt)
            os.chmod(out_path, 0o600)
            return safe_name
    except (ValueError, UnidentifiedImageError, OSError):
        return None


def safe_remove_file(folder: str, filename: str) -> None:
    safe_base = os.path.basename(filename or "")
    if not safe_base or safe_base != filename:
        return
    target = os.path.join(folder, safe_base)
    if os.path.exists(target):
        try:
            os.remove(target)
        except OSError:
            pass


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none';"
    )
    return response


@app.route("/manifest.json")
def pwa_manifest():
    manifest = {
        "name": "MAVIE",
        "short_name": "MAVIE",
        "start_url": "/dashboard?tab=inicio",
        "display": "standalone",
        "background_color": "#ffeef4",
        "theme_color": "#e889a8",
        "orientation": "portrait-primary",
        "prefer_related_applications": False,
        "icons": [
            {"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}
        ],
    }
    return jsonify(manifest)


@app.route("/service-worker.js")
def pwa_service_worker():
    sw_js = """
self.addEventListener("install", event => {
  self.skipWaiting();
});

self.addEventListener("activate", event => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const targetUrl = (event.notification && event.notification.data && event.notification.data.url)
    ? event.notification.data.url
    : "/dashboard?tab=inicio";
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(clientList => {
      for (const client of clientList) {
        if ("focus" in client) {
          client.navigate(targetUrl);
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
    })
  );
});
"""
    return Response(sw_js, mimetype="application/javascript")


PASTEL_THEME_CSS = """
    :root {
      --bg-grad-start: #ffeef4;
      --bg-grad-mid: #fff4f2;
      --bg-grad-end: #eaf6ff;
      --surface: #ffffff;
      --surface-soft: #fff9fb;
      --surface-sky: #f2f9ff;
      --text: #33394a;
      --muted: #687086;
      --border: #f3dce6;
      --border-sky: #cde6f8;
      --rose-pastel: #f7b2c8;
      --rose-text: #7c3650;
      --red-pastel: #f4979c;
      --red-text: #7d2f36;
      --sky-pastel: #9fd3f5;
      --sky-text: #24577a;
      --btn-rose: #e889a8;
      --btn-rose-hover: #dc7496;
      --btn-sky: #7cc0eb;
      --btn-sky-hover: #64b0e0;
    }
"""

AUTH_TEMPLATE = """
<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="manifest" href="/manifest.json">
  <meta name="theme-color" content="#e889a8">
  <meta name="mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-status-bar-style" content="default">
  <meta name="apple-mobile-web-app-title" content="MAVIE">
  <link rel="apple-touch-icon" href="/static/apple-touch-icon.png">
  <title>MAVIE</title>
  <style>
    """ + PASTEL_THEME_CSS + """
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px;
      background: linear-gradient(135deg, var(--bg-grad-start) 0%, var(--bg-grad-mid) 52%, var(--bg-grad-end) 100%);
      color: var(--text);
    }
    .card {
      width: 100%; max-width: 450px; background: var(--surface); border-radius: 22px;
      padding: 26px; box-shadow: 0 14px 34px rgba(124, 54, 80, 0.08);
      border: 1px solid var(--border);
    }
    h1 { margin: 0 0 6px; font-size: 1.8rem; color: var(--rose-text); }
    p.sub { margin: 0 0 18px; color: var(--muted); font-size: 0.92rem; line-height: 1.45; }
    label { display: block; font-size: 0.84rem; font-weight: 600; margin-top: 12px; }
    input, select {
      width: 100%; padding: 10px 12px; margin-top: 4px; border-radius: 12px;
      border: 1px solid var(--border); font-size: 0.94rem; background: var(--surface-soft);
      color: var(--text);
    }
    button {
      width: 100%; margin-top: 16px; padding: 11px; border: 0; border-radius: 12px;
      background: var(--btn-sky); color: #1b3c54; font-weight: 700; font-size: 0.95rem; cursor: pointer;
    }
    button:hover { background: var(--btn-sky-hover); }
    button.secondary { background: var(--btn-rose); color: #571d33; }
    button.secondary:hover { background: var(--btn-rose-hover); }
    .flash {
      background: #fff0f1; color: var(--red-text); padding: 10px 12px; border-radius: 12px;
      margin-bottom: 12px; font-size: 0.88rem; border: 1px solid var(--red-pastel);
    }
    details { margin-top: 16px; font-size: 0.86rem; color: var(--muted); }
    summary { cursor: pointer; font-weight: 700; color: var(--sky-text); }
  </style>
</head>
<body>
  <div class="card">
    <h1>MAVIE</h1>
    <p class="sub">Crea tu propio espacio privado o inicia sesión si ya tienes una cuenta.</p>
    {% with messages = get_flashed_messages() %}
      {% if messages %}{% for m in messages %}<div class="flash">{{ m }}</div>{% endfor %}{% endif %}
    {% endwith %}

    <details open>
      <summary>Crear una nueva cuenta y un vínculo privado</summary>
      <form method="post" action="{{ url_for('register') }}">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <input type="hidden" name="mode" value="create">
        <label>Usuario único</label>
        <input name="username" required maxlength="40" autocomplete="username" placeholder="ej. soledad">
        <label>Nombre visible</label>
        <input name="display_name" required maxlength="60" placeholder="Cómo quieres aparecer">
        <label>Contraseña (mínimo 8 caracteres)</label>
        <input type="password" name="password" required minlength="8" autocomplete="new-password">
        <label>Nombre del vínculo</label>
        <input name="couple_name" required maxlength="80" placeholder="ej. Nuestro espacio">
        <button type="submit" class="secondary">Crear mi espacio privado</button>
      </form>
    </details>

    <details open>
      <summary>Ya tengo una cuenta</summary>
      <form method="post" action="{{ url_for('login') }}">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label>Usuario</label>
        <input name="username" required autocomplete="username" placeholder="Tu usuario">
        <label>Contraseña</label>
        <input type="password" name="password" required autocomplete="current-password" placeholder="Tu contraseña">
        <button type="submit">Entrar</button>
      </form>
    </details>

    {% if quick_users %}
      <details style="margin-top:18px;">
        <summary>Acceso directo sin contraseña (vínculo activo)</summary>
        <p style="margin:8px 0;">Disponible solo para cuentas dentro de un vínculo ya creado con acceso directo activado:</p>
        {% for qu in quick_users %}
          <a href="{{ url_for('quick_enter', token=qu['quick_login_token']) }}"
             style="display:block; margin-top:8px; padding:10px 12px; border-radius:11px; text-decoration:none; font-weight:700; background:#f2f9ff; color:#24577a; border:1px solid #cde6f8;">
            Entrar directo como {{ qu['display_name'] }}
          </a>
        {% endfor %}
      </details>
    {% endif %}

    <details>
      <summary>¿Olvidaste tu contraseña?</summary>
      <p style="margin:8px 0;">Restablécela usando el <strong>Código de vínculo</strong> o la <strong>Clave de recuperación</strong>.</p>
      <form method="post" action="{{ url_for('forgot_password') }}">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label>Tu usuario</label>
        <input name="username" required placeholder="ej. soledad">
        <label>Código de vínculo o Clave de recuperación</label>
        <input name="secret_code" required placeholder="Código o clave de recuperación">
        <label>Nueva contraseña (mínimo 8 caracteres)</label>
        <input type="password" name="new_password" required minlength="8">
        <button type="submit" class="secondary">Restablecer contraseña</button>
      </form>
    </details>
  </div>
</body>
</html>
"""

DASHBOARD_TEMPLATE = """
<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="manifest" href="/manifest.json">
  <meta name="theme-color" content="#e889a8">
  <meta name="mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-status-bar-style" content="default">
  <meta name="apple-mobile-web-app-title" content="MAVIE">
  <link rel="apple-touch-icon" href="/static/apple-touch-icon.png">
  <title>{{ couple['name'] }}</title>
  <style>
    """ + PASTEL_THEME_CSS + """
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body {
      margin: 0;
      background: linear-gradient(180deg, var(--bg-grad-start) 0%, var(--bg-grad-mid) 45%, var(--bg-grad-end) 100%);
      color: var(--text); min-height: 100vh;
    }
    header {
      background: rgba(255, 255, 255, 0.95); backdrop-filter: blur(8px);
      border-bottom: 1px solid var(--border); padding: 14px 20px;
      text-align: center;
    }
    .header-link-name {
      font-size: 1.35rem; font-weight: 800; color: var(--rose-text); letter-spacing: 0.03em;
    }
    nav.menu {
      max-width: 1220px; margin: 14px auto 0; padding: 0 16px;
      display: flex; flex-wrap: wrap; gap: 8px;
    }
    nav.menu a {
      text-decoration: none; padding: 8px 13px; border-radius: 999px; font-size: 0.84rem;
      font-weight: 700; background: var(--surface); color: var(--text); border: 1px solid var(--border-sky);
    }
    nav.menu a.active {
      background: var(--btn-rose); color: #571d33; border-color: var(--btn-rose);
    }
    .container { max-width: 1220px; margin: 16px auto 34px; padding: 0 16px; display: grid; gap: 18px; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 18px; }
    .card {
      background: var(--surface); border-radius: 20px; padding: 18px;
      box-shadow: 0 8px 24px rgba(124, 54, 80, 0.05); border: 1px solid var(--border);
    }
    .welcome-box {
      background: linear-gradient(120deg, #ffeef4 0%, #f2f9ff 100%);
      border: 1px solid var(--rose-pastel); border-radius: 20px; padding: 18px;
    }
    .partner-msg {
      background: #fff; border: 1px solid var(--border-sky); border-radius: 14px;
      padding: 12px 14px; margin-top: 10px;
    }
    h2 { margin: 0 0 12px; font-size: 1.15rem; }
    h3 { margin: 0 0 8px; font-size: 1rem; color: var(--rose-text); }
    label { display: block; font-size: 0.82rem; font-weight: 600; margin-top: 10px; }
    input, select, textarea {
      width: 100%; padding: 9px 11px; margin-top: 4px; border-radius: 11px;
      border: 1px solid var(--border-sky); font-size: 0.92rem; background: var(--surface-soft);
      color: var(--text);
    }
    textarea { min-height: 72px; resize: vertical; }
    button {
      margin-top: 10px; padding: 9px 14px; border: 0; border-radius: 11px;
      background: var(--btn-sky); color: #1b3c54; font-weight: 700; cursor: pointer; font-size: 0.85rem;
    }
    button:hover { background: var(--btn-sky-hover); }
    button.pink { background: var(--btn-rose); color: #571d33; }
    button.pink:hover { background: var(--btn-rose-hover); }
    button.soft { background: #ffeef4; color: var(--rose-text); border: 1px solid var(--rose-pastel); }
    button.del-btn {
      margin-top: 0; padding: 5px 10px; font-size: 0.78rem; border-radius: 8px;
      background: #fff0f1; color: var(--red-text); border: 1px solid var(--red-pastel);
    }
    button.del-btn:hover { background: #ffdde0; }
    button.check-btn {
      margin-top: 0; padding: 5px 10px; font-size: 0.78rem; border-radius: 8px;
      background: var(--surface-sky); color: var(--sky-text); border: 1px solid var(--border-sky);
    }
    button.check-btn.done { background: #e6f7ed; color: #1f633b; border-color: #9cd6b4; }
    .note, .space-box, .list-card, .date-item {
      border: 1px solid var(--border); border-radius: 15px; padding: 14px;
      margin-bottom: 12px; background: var(--surface-soft);
    }
    .meta {
      font-size: 0.78rem; color: var(--muted); display: flex;
      justify-content: space-between; gap: 8px; flex-wrap: wrap; align-items: center;
    }
    .tag {
      background: #ffeef4; color: var(--rose-text); border: 1px solid var(--rose-pastel);
      padding: 2px 8px; border-radius: 8px; font-weight: 600;
    }
    .badge-pill {
      background: var(--surface-sky); color: var(--sky-text); border: 1px solid var(--border-sky);
      padding: 2px 8px; border-radius: 8px; font-weight: 600; font-size: 0.78rem;
    }
    .reply-box {
      margin-top: 8px; font-size: 0.86rem; background: var(--surface-sky);
      border: 1px solid var(--border-sky); padding: 8px 10px; border-radius: 11px;
    }
    .inline-form { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
    .inline-form input, .inline-form select { width: auto; flex: 1; min-width: 150px; margin-top: 0; }
    .inline-form button { margin-top: 0; }
    .checklist-row {
      display: flex; justify-content: space-between; align-items: center; gap: 10px;
      padding: 8px 10px; border-radius: 11px; background: #fff; border: 1px solid var(--border-sky);
      margin-bottom: 8px; flex-wrap: wrap;
    }
    .item-done { text-decoration: line-through; color: var(--muted); }
    .filters a {
      display: inline-block; margin-right: 8px; margin-bottom: 8px; padding: 5px 11px;
      border-radius: 999px; text-decoration: none; font-size: 0.82rem;
      background: var(--surface-sky); color: var(--sky-text); border: 1px solid var(--border-sky); font-weight: 600;
    }
    .filters a.active { background: var(--btn-rose); color: #571d33; border-color: var(--btn-rose); }
    .chip-list { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
    .chip {
      display: inline-flex; align-items: center; gap: 6px;
      background: var(--surface-sky); border: 1px solid var(--border-sky); color: var(--sky-text);
      border-radius: 999px; padding: 4px 10px; font-size: 0.8rem; font-weight: 600;
    }

    /* Polaroid y vista tipo publicación */
    .polaroid-reel {
      display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 18px;
    }
    .polaroid {
      background: #fff; padding: 12px 12px 18px; border-radius: 10px;
      box-shadow: 0 10px 24px rgba(51, 57, 74, 0.11); border: 1px solid var(--border);
      transform: rotate(-0.6deg); transition: transform 0.18s ease;
    }
    .polaroid:nth-child(even) { transform: rotate(0.7deg); }
    .polaroid:hover { transform: rotate(0deg) translateY(-3px); }
    .polaroid img {
      width: 100%; height: 210px; object-fit: cover; border-radius: 6px;
      display: block; cursor: pointer;
    }
    .polaroid-caption {
      margin: 10px 2px 6px; font-size: 0.9rem; font-weight: 600; color: var(--text);
    }
    .polaroid-actions {
      display: flex; justify-content: space-between; align-items: center; gap: 6px; flex-wrap: wrap;
      margin-top: 8px;
    }
    .feed-modal {
      display: none; position: fixed; inset: 0; background: rgba(36, 40, 54, 0.68);
      z-index: 999; padding: 18px; overflow-y: auto;
    }
    .feed-modal.open { display: grid; place-items: center; }
    .feed-post {
      width: 100%; max-width: 540px; background: #fff; border-radius: 20px;
      padding: 18px; border: 1px solid var(--border);
    }
    .feed-post img { width: 100%; max-height: 380px; object-fit: contain; border-radius: 14px; background: #fff9fb; }

    /* Cámara instantánea */
    .camera-box {
      display: grid; gap: 12px; background: var(--surface-soft);
      border: 1px solid var(--border-sky); border-radius: 16px; padding: 14px;
    }
    video#camVideo, canvas#camCanvas, img#camPreview {
      width: 100%; max-height: 340px; border-radius: 14px; object-fit: cover;
      background: #1f2430;
    }
    /* La vista frontal se corrige horizontalmente; la trasera queda normal. */
    video#camVideo.front-camera { transform: scaleX(-1); }

    /* Calendario mensual */
    .cal-grid {
      display: grid; grid-template-columns: repeat(7, 1fr); gap: 6px; margin-top: 10px;
    }
    .cal-head {
      text-align: center; font-size: 0.76rem; font-weight: 700; color: var(--muted); padding: 4px;
    }
    .cal-day {
      min-height: 68px; border-radius: 10px; padding: 6px; font-size: 0.8rem;
      background: var(--surface-soft); border: 1px solid var(--border-sky);
    }
    .cal-day.empty { background: transparent; border-color: transparent; }
    .cal-mark-date {
      display: block; margin-top: 3px; font-size: 0.7rem; font-weight: 700;
      background: #ffeef4; color: var(--rose-text); padding: 2px 5px; border-radius: 6px;
    }
    .cal-mark-int {
      display: block; margin-top: 3px; font-size: 0.7rem; font-weight: 700;
      background: var(--surface-sky); color: var(--sky-text); padding: 2px 5px; border-radius: 6px;
    }

    /* Menú interno de Configuración */
    .config-layout {
      display: grid; grid-template-columns: minmax(220px, 270px) 1fr; gap: 18px;
    }
    @media (max-width: 760px) {
      .config-layout { grid-template-columns: 1fr; }
    }
    .config-menu {
      display: flex; flex-direction: column; gap: 8px;
    }
    .config-menu a {
      text-decoration: none; padding: 10px 14px; border-radius: 12px;
      font-weight: 700; font-size: 0.88rem; background: var(--surface-soft);
      color: var(--text); border: 1px solid var(--border);
    }
    .config-menu a.active {
      background: var(--btn-sky); color: #1b3c54; border-color: var(--btn-sky);
    }
    .config-menu a.exit-link {
      background: #fff0f1; color: var(--red-text); border-color: var(--red-pastel);
    }

    .flash {
      background: var(--surface-sky); color: var(--sky-text); padding: 10px 14px; border-radius: 12px;
      border: 1px solid var(--sky-pastel); font-size: 0.88rem; font-weight: 600;
    }
  </style>
</head>
<body data-latest-alert="{{ latest_alert_text }}" data-latest-tab="{{ latest_alert_tab }}">
  <header>
    <span class="header-link-name">{{ couple['name'] }}</span>
  </header>

  <nav class="menu">
    <a class="{% if tab == 'inicio' %}active{% endif %}" href="{{ url_for('dashboard', tab='inicio') }}">Inicio</a>
    <a class="{% if tab == 'notas' %}active{% endif %}" href="{{ url_for('dashboard', tab='notas') }}">Notas e Ideas</a>
    <a class="{% if tab == 'checklists' %}active{% endif %}" href="{{ url_for('dashboard', tab='checklists') }}">Checklists</a>
    <a class="{% if tab == 'espacios' %}active{% endif %}" href="{{ url_for('dashboard', tab='espacios') }}">Espacios</a>
    <a class="{% if tab == 'recuerdos' %}active{% endif %}" href="{{ url_for('dashboard', tab='recuerdos') }}">Recuerdos</a>
    <a class="{% if tab == 'instantaneas' %}active{% endif %}" href="{{ url_for('dashboard', tab='instantaneas') }}">Instantáneas</a>
    <a class="{% if tab == 'calendario' %}active{% endif %}" href="{{ url_for('dashboard', tab='calendario') }}">Calendario</a>
    <a class="{% if tab == 'opciones' %}active{% endif %}" href="{{ url_for('dashboard', tab='opciones') }}">Opciones y Pareja</a>
    <a class="{% if tab == 'configuracion' %}active{% endif %}" href="{{ url_for('dashboard', tab='configuracion', cfg='vinculo') }}">Configuración</a>
  </nav>

  <div class="container">
    {% with messages = get_flashed_messages() %}
      {% if messages %}{% for m in messages %}<div class="flash">{{ m }}</div>{% endfor %}{% endif %}
    {% endwith %}

    {% if tab == 'inicio' %}
      <div class="welcome-box">
        <div class="meta">
          <strong>Mensaje al entrar a {{ couple['name'] }}</strong>
          <button type="button" class="soft" id="btnEnableNotif">Activar notificaciones en celular</button>
        </div>

        {% if partner %}
          <div class="partner-msg">
            <div class="meta">
              <span><strong>Lo que te dejó {{ partner['display_name'] }}:</strong></span>
              <span>{{ partner['welcome_updated_at'] or 'Sin fecha' }}</span>
            </div>
            <p style="margin: 6px 0 0; font-size: 0.96rem;">
              {{ partner['welcome_note'] or 'Aún no ha dejado un mensaje de entrada.' }}
            </p>
          </div>
        {% else %}
          <div class="partner-msg">
            <p style="margin: 0 0 8px; font-size: 0.9rem; color: var(--muted);">
              Aún falta el segundo integrante (máximo 2). Si ya creaste tu cuenta o tienes un código de vínculo, entra aquí:
            </p>
            <form method="post" action="{{ url_for('join_by_code_from_home') }}" class="inline-form">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <input name="invite_code" required maxlength="20" placeholder="Ingresa código de vínculo">
              <button type="submit" class="pink">Entrar mediante código de vínculo</button>
            </form>
          </div>
        {% endif %}

        <form method="post" action="{{ url_for('update_welcome_note') }}" class="inline-form">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <input name="welcome_note" maxlength="500" value="{{ user['welcome_note'] or '' }}"
                 placeholder="Escribe un mensaje para cuando tu pareja entre...">
          <button type="submit" class="pink">Guardar mensaje para tu pareja</button>
        </form>
      </div>

      <div class="card">
        <h2>Novedades recientes</h2>
        {% for al in alerts %}
          <div class="date-item" style="padding: 10px 12px; margin-bottom: 8px;">
            <div class="meta">
              <span><strong>{{ al['actor_name'] }}:</strong> {{ al['summary'] }}</span>
              <span>{{ al['created_at'] }}</span>
            </div>
          </div>
        {% else %}
          <p style="color: var(--muted); font-size: 0.88rem;">Aún no hay movimientos registrados.</p>
        {% endfor %}
      </div>
    {% endif %}

    {% if tab == 'notas' %}
      <div class="card">
        <div class="meta" style="align-items:center;">
          <h2 style="margin:0;">Agregar nota o idea</h2>
          <button type="button" class="soft" id="btnNewNote" style="display:none;">+ Nueva nota</button>
        </div>
        <form method="post" action="{{ url_for('add_note') }}" id="noteForm">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <label>Categoría</label>
          <select name="category" required>
            {% for c in categories %}
              <option value="{{ c['label'] }}">{{ c['label'] }}</option>
            {% endfor %}
          </select>
          <label>Título</label>
          <input name="title" required maxlength="150" placeholder="ej. Idea de comunicación, deseo o plan">
          <label>Contenido</label>
          <textarea name="content" required maxlength="5000" placeholder="Escribe lo que quieras guardar..."></textarea>
          <div class="inline-form">
            <button type="submit" class="pink">Guardar nota</button>
            <button type="button" class="soft" id="btnCancelNote">Cancelar nota</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h2>Notas e ideas</h2>
        <div class="filters">
          <a class="{% if selected_category == 'Todas' %}active{% endif %}"
             href="{{ url_for('dashboard', tab='notas', category='Todas') }}">Todas</a>
          {% for c in categories %}
            <a class="{% if selected_category == c['label'] %}active{% endif %}"
               href="{{ url_for('dashboard', tab='notas', category=c['label']) }}">{{ c['label'] }}</a>
          {% endfor %}
        </div>

        {% for n in notes %}
          <div class="note">
            <div class="meta">
              <span>
                <span class="tag">{{ n['category'] }}</span>
                {% if n['selected_badge'] %}<span class="badge-pill">{{ n['selected_badge'] }}</span>{% endif %}
                · Por <strong>{{ n['author_name'] }}</strong>
              </span>
              <div style="display:flex; gap:8px; align-items:center;">
                <span>{{ n['created_at'] }}</span>
                <form method="post" action="{{ url_for('delete_note', note_id=n['id']) }}" style="margin:0;">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <button type="submit" class="del-btn">Eliminar</button>
                </form>
              </div>
            </div>
            <h3 style="margin: 8px 0 4px;">{{ n['title'] }}</h3>
            <p style="margin: 0; white-space: pre-line;">{{ n['content'] }}</p>
            {% if n['reply_text'] %}
              <div class="reply-box"><strong>Respuesta:</strong> {{ n['reply_text'] }}</div>
            {% endif %}
            <form method="post" action="{{ url_for('react_note', note_id=n['id']) }}" class="inline-form">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <select name="badge_label">
                <option value="">Sin etiqueta</option>
                {% for b in badges %}
                  <option value="{{ b['label'] }}" {% if n['selected_badge'] == b['label'] %}selected{% endif %}>{{ b['label'] }}</option>
                {% endfor %}
              </select>
              <button type="submit" class="soft">♥ Cariño ({{ n['loved'] }}) y etiqueta</button>
            </form>
            <form method="post" action="{{ url_for('reply_note', note_id=n['id']) }}" class="inline-form">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <input name="reply_text" maxlength="2000" placeholder="Responder o comentar..." value="{{ n['reply_text'] or '' }}">
              <button type="submit">Responder</button>
            </form>
          </div>
        {% else %}
          <p style="color: var(--muted);">Sin notas en esta categoría todavía.</p>
        {% endfor %}
      </div>
    {% endif %}

    {% if tab == 'checklists' %}
      <div class="card">
        <h2>Crear nueva checklist</h2>
        <form method="post" action="{{ url_for('add_checklist') }}" class="inline-form">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <input name="title" required maxlength="80" placeholder="Nombre de lista">
          <input name="description" required maxlength="200" placeholder="Descripción">
          <button type="submit" class="pink">+ Nueva checklist</button>
        </form>
      </div>

      {% for chk in checklists %}
        <div class="card">
          <div class="meta" style="margin-bottom:6px;">
            <h2 style="margin:0;">{{ chk['title'] }}</h2>
            <form method="post" action="{{ url_for('delete_checklist', checklist_id=chk['id']) }}" style="margin:0;">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <button type="submit" class="del-btn">Eliminar lista</button>
            </form>
          </div>
          <p style="margin: 0 0 10px; color: var(--muted); font-size: 0.86rem;">{{ chk['description'] }}</p>
          {% for it in items_by_list.get(chk['id'], []) %}
            <div class="checklist-row">
              <div>
                <span class="{% if it['done'] %}item-done{% endif %}" style="font-size: 0.92rem; font-weight: 600;">{{ it['text'] }}</span>
                <div style="font-size: 0.76rem; color: var(--muted);">
                  Por {{ it['author_name'] }} · {{ it['created_at'] }}
                  {% if it['done'] and it['done_by_name'] %}· Hecho por {{ it['done_by_name'] }}{% endif %}
                </div>
              </div>
              <div style="display:flex; gap:6px; align-items:center;">
                <form method="post" action="{{ url_for('toggle_checklist_item', item_id=it['id']) }}" style="margin:0;">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <button type="submit" class="check-btn {% if it['done'] %}done{% endif %}">
                    {% if it['done'] %}✓ Hecho{% else %}Marcar hecho{% endif %}
                  </button>
                </form>
                <form method="post" action="{{ url_for('delete_checklist_item', item_id=it['id']) }}" style="margin:0;">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <button type="submit" class="del-btn">Eliminar</button>
                </form>
              </div>
            </div>
          {% else %}
            <p style="color: var(--muted); font-size: 0.86rem;">Aún no hay elementos en esta checklist.</p>
          {% endfor %}

          <form method="post" action="{{ url_for('add_checklist_item', checklist_id=chk['id']) }}" class="inline-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input name="text" required maxlength="400" placeholder="Añadir elemento a {{ chk['title'] }}...">
            <button type="submit">+ Añadir</button>
          </form>
        </div>
      {% endfor %}
    {% endif %}

    {% if tab == 'espacios' %}
      <div class="card">
        <h2>Crear espacio personalizado</h2>
        <form method="post" action="{{ url_for('add_space') }}" class="inline-form">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <input name="title" required maxlength="80" placeholder="Nombre del espacio">
          <input name="description" required maxlength="200" placeholder="Descripción">
          <button type="submit">+ Crear espacio</button>
        </form>
      </div>

      {% for sp in spaces %}
        <div class="card">
          <div class="meta" style="margin-bottom:6px;">
            <h2 style="margin:0;">{{ sp['title'] }}</h2>
            <form method="post" action="{{ url_for('delete_space', space_id=sp['id']) }}" style="margin:0;">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <button type="submit" class="del-btn">Eliminar espacio</button>
            </form>
          </div>
          <p style="margin: 0 0 10px; color: var(--muted); font-size: 0.86rem;">{{ sp['description'] }}</p>
          {% for entry in entries_by_space.get(sp['id'], []) %}
            <div class="space-box" style="padding:10px 12px; margin-bottom:8px;">
              <div class="meta">
                <span style="font-size:0.92rem; color:var(--text);"><strong>{{ entry['author_name'] }}:</strong> {{ entry['content'] }}</span>
                <form method="post" action="{{ url_for('delete_space_entry', entry_id=entry['id']) }}" style="margin:0;">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <button type="submit" class="del-btn">Eliminar</button>
                </form>
              </div>
              <div style="font-size:0.75rem; color:var(--muted); margin-top:4px;">{{ entry['created_at'] }}</div>
            </div>
          {% else %}
            <p style="color:var(--muted); font-size:0.86rem;">Sin aportes todavía.</p>
          {% endfor %}
          <form method="post" action="{{ url_for('add_space_entry', space_id=sp['id']) }}" class="inline-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input name="content" required maxlength="2000" placeholder="Aportar a {{ sp['title'] }}...">
            <button type="submit" class="soft">Guardar aporte</button>
          </form>
        </div>
      {% endfor %}
    {% endif %}

    {% if tab == 'recuerdos' %}
      <div class="card">
        <h2>Subir foto a Recuerdos</h2>
        <form method="post" action="{{ url_for('add_memory') }}" enctype="multipart/form-data">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <label>Foto (PNG, JPG, WEBP o GIF — máx. {{ max_upload_mb }} MB)</label>
          <input type="file" name="photo" accept="image/png,image/jpeg,image/webp,image/gif" required>
          <label>Nota de la Polaroid</label>
          <textarea name="caption" required maxlength="800" placeholder="Escribe la historia o nota de este recuerdo..."></textarea>
          <button type="submit" class="pink">Publicar en Recuerdos</button>
        </form>
      </div>

      <div class="card">
        <h2>Carrete Polaroid de recuerdos</h2>
        <p style="margin: 0 0 14px; color: var(--muted); font-size: 0.86rem;">
          Toca cualquier foto para verla en grande como publicación y dejar reacción o comentario.
        </p>
        <div class="polaroid-reel">
          {% for m in memories %}
            <div class="polaroid">
              <img src="{{ url_for('uploaded_file', filename=m['filename']) }}"
                   alt="Recuerdo Polaroid"
                   class="open-polaroid"
                   data-src="{{ url_for('uploaded_file', filename=m['filename']) }}"
                   data-caption="{{ m['caption'] }}"
                   data-author="{{ m['author_name'] }}"
                   data-date="{{ m['created_at'] }}"
                   data-comment="{{ m['comment_text'] or '' }}">
              <div class="polaroid-caption">{{ m['caption'] }}</div>
              <div class="meta">
                <span>{{ m['author_name'] }}</span>
                <span>{{ m['created_at'] }}</span>
              </div>
              {% if m['comment_text'] %}
                <div class="reply-box"><strong>Nota:</strong> {{ m['comment_text'] }}</div>
              {% endif %}
              <div class="polaroid-actions">
                <form method="post" action="{{ url_for('like_memory', memory_id=m['id']) }}" style="margin:0;">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <button type="submit" class="soft" style="margin:0; padding:6px 10px;">♥ ({{ m['liked'] }})</button>
                </form>
                <button type="button" class="check-btn open-polaroid"
                        data-src="{{ url_for('uploaded_file', filename=m['filename']) }}"
                        data-caption="{{ m['caption'] }}"
                        data-author="{{ m['author_name'] }}"
                        data-date="{{ m['created_at'] }}"
                        data-comment="{{ m['comment_text'] or '' }}">
                  Ver publicación
                </button>
                <form method="post" action="{{ url_for('delete_memory', memory_id=m['id']) }}" style="margin:0;">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <button type="submit" class="del-btn">Eliminar</button>
                </form>
              </div>
              <form method="post" action="{{ url_for('comment_memory', memory_id=m['id']) }}" class="inline-form">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input name="comment_text" maxlength="500" placeholder="Comentario en la foto..." value="{{ m['comment_text'] or '' }}">
                <button type="submit">Guardar</button>
              </form>
            </div>
          {% else %}
            <p style="color: var(--muted);">Aún no hay Polaroids en Recuerdos.</p>
          {% endfor %}
        </div>
      </div>
    {% endif %}

    {% if tab == 'instantaneas' %}
      <div class="card">
        <h2>Fotos instantáneas (cámara PWA en el momento)</h2>
        <p style="margin: 0 0 12px; color: var(--muted); font-size: 0.88rem;">
          Toma una foto en vivo con la cámara de tu teléfono o equipo para guardarla en el carrete de instantáneas.
        </p>

        <div class="camera-box">
          <div class="inline-form" style="margin-top:0;">
            <button type="button" class="pink" id="btnStartCam">Abrir cámara</button>
            <button type="button" id="btnSwitchCam">Cambiar cámara</button>
            <button type="button" class="soft" id="btnSnapPhoto">Tomar foto ahora</button>
          </div>
          <video id="camVideo" autoplay playsinline></video>
          <canvas id="camCanvas" style="display:none;"></canvas>
          <img id="camPreview" alt="Vista previa instantánea" style="display:none;">

          <form method="post" action="{{ url_for('add_instant_photo') }}" id="instantForm">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input type="hidden" name="image_data" id="instantImageData">
            <label>Nota de la foto instantánea (opcional)</label>
            <input name="caption" maxlength="400" placeholder="Escribe un detalle del momento...">
            <button type="submit" class="pink">Guardar instantánea en carrete</button>
          </form>
        </div>
      </div>

      <div class="card">
        <h2>Carrete de fotos instantáneas</h2>
        <div class="polaroid-reel">
          {% for ip in instant_photos %}
            <div class="polaroid">
              <img src="{{ url_for('instant_file', filename=ip['filename']) }}"
                   alt="Foto instantánea"
                   class="open-polaroid"
                   data-src="{{ url_for('instant_file', filename=ip['filename']) }}"
                   data-caption="{{ ip['caption'] or 'Foto instantánea' }}"
                   data-author="{{ ip['author_name'] }}"
                   data-date="{{ ip['created_at'] }}"
                   data-comment="">
              <div class="polaroid-caption">{{ ip['caption'] or 'Foto instantánea' }}</div>
              <div class="meta">
                <span>{{ ip['author_name'] }}</span>
                <span>{{ ip['created_at'] }}</span>
              </div>
              <div class="polaroid-actions">
                <button type="button" class="check-btn open-polaroid"
                        data-src="{{ url_for('instant_file', filename=ip['filename']) }}"
                        data-caption="{{ ip['caption'] or 'Foto instantánea' }}"
                        data-author="{{ ip['author_name'] }}"
                        data-date="{{ ip['created_at'] }}"
                        data-comment="">
                  Ver publicación
                </button>
                <form method="post" action="{{ url_for('delete_instant_photo', photo_id=ip['id']) }}" style="margin:0;">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <button type="submit" class="del-btn">Eliminar</button>
                </form>
              </div>
            </div>
          {% else %}
            <p style="color: var(--muted);">Aún no hay fotos instantáneas en el carrete.</p>
          {% endfor %}
        </div>
      </div>
    {% endif %}

    {% if tab == 'calendario' %}
      <div class="card">
        <h2>Calendario ({{ year }}-{{ '%02d' % month }})</h2>
        <div class="filters">
          <a href="{{ url_for('dashboard', tab='calendario', year=prev_year, month=prev_month) }}">← Mes anterior</a>
          <a class="active" href="{{ url_for('dashboard', tab='calendario', year=year, month=month) }}">{{ year }}-{{ '%02d' % month }}</a>
          <a href="{{ url_for('dashboard', tab='calendario', year=next_year, month=next_month) }}">Mes siguiente →</a>
        </div>

        <div class="cal-grid">
          <div class="cal-head">Lun</div>
          <div class="cal-head">Mar</div>
          <div class="cal-head">Mié</div>
          <div class="cal-head">Jue</div>
          <div class="cal-head">Vie</div>
          <div class="cal-head">Sáb</div>
          <div class="cal-head">Dom</div>

          {% for week in month_weeks %}
            {% for day_num in week %}
              {% if day_num == 0 %}
                <div class="cal-day empty"></div>
              {% else %}
                {% set iso_d = '%04d-%02d-%02d' % (year, month, day_num) %}
                <div class="cal-day">
                  <strong>{{ day_num }}</strong>
                  {% for ev in dates_by_day.get(iso_d, []) %}
                    <span class="cal-mark-date">★ {{ ev['title'] }}</span>
                  {% endfor %}
                  {% for il in intimacy_by_day.get(iso_d, []) %}
                    <span class="cal-mark-int">● {{ il['mood_tag'] }}</span>
                  {% endfor %}
                </div>
              {% endif %}
            {% endfor %}
          {% endfor %}
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h2>Fechas importantes</h2>
          <form method="post" action="{{ url_for('add_important_date') }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label>Fecha</label>
            <input type="date" name="event_date" required value="{{ today_iso }}">
            <label>Tipo de fecha</label>
            <select name="event_type">
              <option value="cumplemes">Cumplemes</option>
              <option value="importante">Fecha importante</option>
            </select>
            <label>Título</label>
            <input name="title" required maxlength="100" placeholder="ej. Cumplemes o aniversario">
            <label>Nota</label>
            <input name="notes" maxlength="300" placeholder="Detalle para recordar...">
            <button type="submit" class="pink">Guardar fecha importante</button>
          </form>

          <div style="margin-top:14px;">
            <h3>Fechas guardadas</h3>
            {% for d in important_dates %}
              <div class="date-item" style="padding:10px 12px; margin-bottom:8px;">
                <div class="meta">
                  <span><span class="tag">{{ d['event_type'] }}</span> <strong>{{ d['event_date'] }}</strong></span>
                  <div style="display:flex; gap:6px; align-items:center;">
                    <span>Por {{ d['author_name'] }}</span>
                    <form method="post" action="{{ url_for('delete_important_date', date_id=d['id']) }}" style="margin:0;">
                      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                      <button type="submit" class="del-btn">Eliminar</button>
                    </form>
                  </div>
                </div>
                <div style="margin-top:4px; font-weight:700;">{{ d['title'] }}</div>
                {% if d['notes'] %}<div style="font-size:0.85rem; color:var(--muted);">{{ d['notes'] }}</div>{% endif %}
              </div>
            {% else %}
              <p style="color:var(--muted); font-size:0.86rem;">Sin fechas guardadas aún.</p>
            {% endfor %}
          </div>
        </div>

        <div class="card">
          <h2>Calendario íntimo</h2>
          <form method="post" action="{{ url_for('add_intimacy_log') }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label>Fecha</label>
            <input type="date" name="log_date" required value="{{ today_iso }}">
            <label>Sensación / conexión</label>
            <select name="mood_tag">
              <option value="Conexión">Conexión</option>
              <option value="Apasionado">Apasionado</option>
              <option value="Tierno">Tierno</option>
              <option value="Especial">Especial</option>
            </select>
            <label>Nota</label>
            <input name="notes" maxlength="400" placeholder="Nota del momento...">
            <button type="submit">Guardar en calendario íntimo</button>
          </form>

          <div style="margin-top:14px;">
            <h3>Registros de calendario íntimo</h3>
            {% for il in intimacy_logs %}
              <div class="date-item" style="padding:10px 12px; margin-bottom:8px;">
                <div class="meta">
                  <span><span class="badge-pill">{{ il['log_date'] }}</span> · <strong>{{ il['mood_tag'] }}</strong></span>
                  <div style="display:flex; gap:6px; align-items:center;">
                    <span>Por {{ il['author_name'] }}</span>
                    <form method="post" action="{{ url_for('delete_intimacy_log', log_id=il['id']) }}" style="margin:0;">
                      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                      <button type="submit" class="del-btn">Eliminar</button>
                    </form>
                  </div>
                </div>
                {% if il['notes'] %}<div style="font-size:0.85rem; margin-top:4px;">{{ il['notes'] }}</div>{% endif %}
              </div>
            {% else %}
              <p style="color:var(--muted); font-size:0.86rem;">Sin registros aún.</p>
            {% endfor %}
          </div>
        </div>
      </div>
    {% endif %}

    {% if tab == 'opciones' %}
      <div class="card">
        <h2>Opciones de MAVIE</h2>
        <div class="grid-2">
          <div>
            <h3>Categorías de notas</h3>
            <form method="post" action="{{ url_for('add_option') }}" class="inline-form">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <input type="hidden" name="option_type" value="category">
              <input name="label" required maxlength="60" placeholder="Nueva categoría">
              <button type="submit">+ Categoría</button>
            </form>
            <div class="chip-list">
              {% for c in categories %}
                <span class="chip">
                  {{ c['label'] }}
                  <form method="post" action="{{ url_for('delete_option', option_id=c['id']) }}" style="display:inline; margin:0;">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <button type="submit" class="del-btn" style="padding:2px 6px; font-size:0.7rem;">×</button>
                  </form>
                </span>
              {% endfor %}
            </div>
          </div>

          <div>
            <h3>Etiquetas de notas</h3>
            <form method="post" action="{{ url_for('add_option') }}" class="inline-form">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <input type="hidden" name="option_type" value="badge">
              <input name="label" required maxlength="50" placeholder="Nueva etiqueta">
              <button type="submit" class="pink">+ Etiqueta</button>
            </form>
            <div class="chip-list">
              {% for b in badges %}
                <span class="chip">
                  {{ b['label'] }}
                  <form method="post" action="{{ url_for('delete_option', option_id=b['id']) }}" style="display:inline; margin:0;">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <button type="submit" class="del-btn" style="padding:2px 6px; font-size:0.7rem;">×</button>
                  </form>
                </span>
              {% endfor %}
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>Pareja</h2>
        <p style="margin:0; font-size:0.92rem;">
          Integrantes del vínculo ({{ members | length }} / 2, ambos administradores):
          <strong>{{ members | map(attribute='display_name') | join(' & ') }}</strong>.
        </p>
      </div>
    {% endif %}

    {% if tab == 'configuracion' %}
      <div class="card">
        <h2>Configuración</h2>
        <div class="config-layout">
          <div class="config-menu">
            <a class="{% if cfg == 'vinculo' %}active{% endif %}"
               href="{{ url_for('dashboard', tab='configuracion', cfg='vinculo') }}">Vínculo</a>
            <a class="{% if cfg == 'codigo' %}active{% endif %}"
               href="{{ url_for('dashboard', tab='configuracion', cfg='codigo') }}">Código del vínculo</a>
            <a class="{% if cfg == 'perfil' %}active{% endif %}"
               href="{{ url_for('dashboard', tab='configuracion', cfg='perfil') }}">Perfil</a>
            <a class="{% if cfg == 'password' %}active{% endif %}"
               href="{{ url_for('dashboard', tab='configuracion', cfg='password') }}">Restablecer contraseña</a>
            <a class="exit-link" href="{{ url_for('logout') }}">Salir</a>
          </div>

          <div>
            {% if cfg == 'vinculo' %}
              <h3>Vínculo</h3>
              <p style="margin:0 0 10px;">
                Nombre del vínculo: <strong>{{ couple['name'] }}</strong> · Integrantes: <strong>{{ members | length }} / 2</strong> (ambos administradores).
              </p>
              <p style="margin:0 0 12px;">
                Persona dentro del vínculo:
                {% if partner %}
                  <strong>{{ partner['display_name'] }}</strong> (@{{ partner['username'] }}) — ADMIN
                {% else %}
                  <span style="color:var(--muted);">Aún no se ha unido la segunda persona.</span>
                {% endif %}
              </p>

              <form method="post" action="{{ url_for('update_couple_name') }}" class="inline-form">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input name="couple_name" required maxlength="80" value="{{ couple['name'] }}" placeholder="Nombre del vínculo">
                <button type="submit">Guardar nombre del vínculo</button>
              </form>

              {% if (members | length) < 2 %}
                <hr style="border:0; border-top:1px solid var(--border); margin:18px 0;">
                <h3>Registrar segundo integrante (cupo disponible: 1)</h3>
                <form method="post" action="{{ url_for('register') }}">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <input type="hidden" name="mode" value="join">
                  <input type="hidden" name="invite_code" value="{{ couple['invite_code'] }}">
                  <label>Usuario</label>
                  <input name="username" required placeholder="Usuario del segundo integrante">
                  <label>Nombre visible</label>
                  <input name="display_name" required placeholder="Nombre de tu pareja">
                  <label>Contraseña (mínimo 8 caracteres)</label>
                  <input type="password" name="password" required minlength="8">
                  <button type="submit" class="pink">Vincular segundo integrante</button>
                </form>
              {% else %}
                <p style="margin-top:14px; font-size:0.86rem; color:var(--muted);">
                  Este vínculo ya alcanzó el máximo de 2 integrantes administradores.
                </p>
              {% endif %}
            {% endif %}

            {% if cfg == 'codigo' %}
              <h3>Código del vínculo</h3>
              <p style="margin:0 0 10px;">Código de vínculo: <strong>{{ couple['invite_code'] }}</strong></p>
              <p style="margin:0; font-size:0.86rem; color:var(--muted);">
                Clave de recuperación del vínculo: <strong>{{ couple['recovery_phrase'] }}</strong>
              </p>
            {% endif %}

            {% if cfg == 'perfil' %}
              <h3>Perfil</h3>
              <p style="margin:0 0 10px; font-size:0.88rem; color:var(--muted);">
                Usuario actual: <strong>@{{ user['username'] }}</strong> · Rol: <strong>ADMIN</strong>
              </p>
              <form method="post" action="{{ url_for('update_profile') }}">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <label>Nombre visible</label>
                <input name="display_name" required maxlength="60" value="{{ user['display_name'] }}">
                <button type="submit">Guardar perfil</button>
              </form>

              <hr style="border:0; border-top:1px solid var(--border); margin:18px 0;">
              <h3>Acceso directo sin contraseña (solo dentro del vínculo creado)</h3>
              {% if (members | length) == 2 %}
                <form method="post" action="{{ url_for('toggle_quick_login') }}">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <p style="margin:0 0 10px; font-size:0.88rem;">
                    Estado actual:
                    <strong>{{ 'Activado' if user['quick_login_enabled'] else 'Desactivado' }}</strong>
                  </p>
                  <button type="submit" class="pink">
                    {{ 'Desactivar acceso directo' if user['quick_login_enabled'] else 'Activar acceso directo sin contraseña' }}
                  </button>
                </form>
                {% if user['quick_login_enabled'] and user['quick_login_token'] %}
                  <p style="margin:10px 0 0; font-size:0.84rem; color:var(--sky-text);">
                    Enlace directo de este vínculo:
                    <a href="{{ url_for('quick_enter', token=user['quick_login_token'], _external=True) }}">
                      {{ url_for('quick_enter', token=user['quick_login_token'], _external=True) }}
                    </a>
                  </p>
                {% endif %}
              {% else %}
                <p style="margin:0; font-size:0.86rem; color:var(--muted);">
                  Se habilita una vez que el vínculo tenga sus 2 integrantes creados.
                </p>
              {% endif %}
            {% endif %}

            {% if cfg == 'password' %}
              <h3>Cambiar contraseña</h3>
              <form method="post" action="{{ url_for('change_password') }}">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <label>Contraseña actual</label>
                <input type="password" name="current_password" required>
                <label>Nueva contraseña (mínimo 8 caracteres)</label>
                <input type="password" name="new_password" required minlength="8">
                <button type="submit">Cambiar contraseña</button>
              </form>

              <hr style="border:0; border-top:1px solid var(--border); margin:18px 0;">
              <h3>Restablecer contraseña si se olvida</h3>
              <form method="post" action="{{ url_for('reset_password_with_recovery') }}">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <label>Integrante del vínculo</label>
                <select name="target_username">
                  {% for m in members %}
                    <option value="{{ m['username'] }}">{{ m['display_name'] }} (@{{ m['username'] }})</option>
                  {% endfor %}
                </select>
                <label>Clave de recuperación del vínculo</label>
                <input name="recovery_phrase" required placeholder="Clave de recuperación">
                <label>Nueva contraseña (mínimo 8 caracteres)</label>
                <input type="password" name="new_password" required minlength="8">
                <button type="submit" class="pink">Restablecer contraseña</button>
              </form>
            {% endif %}
          </div>
        </div>
      </div>
    {% endif %}
  </div>

  <div class="feed-modal" id="polaroidModal">
    <div class="feed-post">
      <div class="meta" style="margin-bottom:10px;">
        <strong id="modalAuthor"></strong>
        <span id="modalDate"></span>
      </div>
      <img id="modalImg" src="" alt="Publicación">
      <p id="modalCaption" style="margin:12px 0 6px; font-weight:700;"></p>
      <p id="modalComment" style="margin:0 0 12px; font-size:0.88rem; color:var(--sky-text);"></p>
      <button type="button" class="pink" id="closeModalBtn">Cerrar</button>
    </div>
  </div>

  <script>
    (function() {
      if ("serviceWorker" in navigator) {
        navigator.serviceWorker.register("/service-worker.js").catch(() => {});
      }

      const modal = document.getElementById("polaroidModal");
      const closeBtn = document.getElementById("closeModalBtn");
      document.querySelectorAll(".open-polaroid").forEach(el => {
        el.addEventListener("click", () => {
          if (!modal) return;
          document.getElementById("modalImg").src = el.dataset.src || "";
          document.getElementById("modalCaption").textContent = el.dataset.caption || "";
          document.getElementById("modalAuthor").textContent = "Por " + (el.dataset.author || "");
          document.getElementById("modalDate").textContent = el.dataset.date || "";
          const cmt = el.dataset.comment || "";
          document.getElementById("modalComment").textContent = cmt ? ("Comentario: " + cmt) : "";
          modal.classList.add("open");
        });
      });
      if (closeBtn && modal) {
        closeBtn.addEventListener("click", () => modal.classList.remove("open"));
        modal.addEventListener("click", (e) => {
          if (e.target === modal) modal.classList.remove("open");
        });
      }

      const notifBtn = document.getElementById("btnEnableNotif");
      if (notifBtn && "Notification" in window) {
        notifBtn.addEventListener("click", async () => {
          const perm = await Notification.requestPermission();
          if (perm === "granted") {
            const latestText = document.body.dataset.latestAlert || "Notificaciones activadas en MAVIE.";
            const latestTab = document.body.dataset.latestTab || "inicio";
            if (navigator.serviceWorker && navigator.serviceWorker.ready) {
              const reg = await navigator.serviceWorker.ready;
              reg.showNotification("MAVIE", {
                body: latestText,
                data: { url: "/dashboard?tab=" + encodeURIComponent(latestTab) }
              });
            } else {
              new Notification("MAVIE", { body: latestText });
            }
          }
        });
      }

      // Cámara instantánea PWA
      const btnStartCam = document.getElementById("btnStartCam");
      const btnSwitchCam = document.getElementById("btnSwitchCam");
      const btnSnapPhoto = document.getElementById("btnSnapPhoto");
      const video = document.getElementById("camVideo");
      const canvas = document.getElementById("camCanvas");
      const preview = document.getElementById("camPreview");
      const instantInput = document.getElementById("instantImageData");
      const instantForm = document.getElementById("instantForm");
      let stream = null;
      let facingMode = "environment";

      function stopCamera() {
        if (stream) {
          stream.getTracks().forEach(track => track.stop());
          stream = null;
        }
        if (video) video.srcObject = null;
      }

      async function startCamera() {
        if (!video) return;
        if (!window.isSecureContext) {
          alert("Para usar la cámara, abre MAVIE mediante una dirección HTTPS segura.");
          return;
        }
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
          alert("Este navegador no permite acceder a la cámara. Actualiza Safari o Chrome y abre MAVIE desde su icono instalado.");
          return;
        }
        stopCamera();
        try {
          stream = await navigator.mediaDevices.getUserMedia({
            video: { facingMode: { ideal: facingMode } },
            audio: false
          });
          video.srcObject = stream;
          video.classList.toggle("front-camera", facingMode === "user");
          await video.play();
        } catch (err) {
          console.error("Error al abrir la cámara:", err);
          const messages = {
            NotAllowedError: "No se autorizó el acceso a la cámara. Revisa los permisos del navegador o del dispositivo.",
            NotFoundError: "No se encontró una cámara disponible en este dispositivo.",
            NotReadableError: "La cámara está siendo utilizada por otra aplicación. Ciérrala e inténtalo nuevamente.",
            OverconstrainedError: "La cámara solicitada no está disponible. Intenta cambiar de cámara."
          };
          alert(messages[err.name] || ("No se pudo iniciar la cámara: " + (err.message || "error desconocido")));
          stopCamera();
        }
      }

      if (btnStartCam) btnStartCam.addEventListener("click", startCamera);
      if (btnSwitchCam) {
        btnSwitchCam.addEventListener("click", () => {
          facingMode = (facingMode === "environment") ? "user" : "environment";
          startCamera();
        });
      }
      if (btnSnapPhoto && video && canvas && preview && instantInput) {
        btnSnapPhoto.addEventListener("click", () => {
          if (!video.videoWidth) return;
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          const ctx = canvas.getContext("2d");
          if (facingMode === "user") {
            // Invierte horizontalmente la captura frontal para guardar la foto sin efecto espejo.
            ctx.translate(canvas.width, 0);
            ctx.scale(-1, 1);
          }
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const dataUrl = canvas.toDataURL("image/jpeg", 0.9);
          instantInput.value = dataUrl;
          preview.src = dataUrl;
          preview.style.display = "block";
        });
      }
      if (instantForm && instantInput) {
        instantForm.addEventListener("submit", (e) => {
          if (!instantInput.value) {
            e.preventDefault();
            alert("Primero abre la cámara y toma una foto.");
          }
        });
      }

      // Detener la cámara al abandonar la página.
      window.addEventListener("pagehide", stopCamera);

      // Cancelar una nota sin guardarla y permitir abrir una nueva.
      const noteForm = document.getElementById("noteForm");
      const btnCancelNote = document.getElementById("btnCancelNote");
      const btnNewNote = document.getElementById("btnNewNote");
      if (noteForm && btnCancelNote && btnNewNote) {
        btnCancelNote.addEventListener("click", () => {
          noteForm.reset();
          noteForm.style.display = "none";
          btnNewNote.style.display = "inline-block";
        });
        btnNewNote.addEventListener("click", () => {
          noteForm.style.display = "block";
          btnNewNote.style.display = "none";
          const firstField = noteForm.querySelector("select, input, textarea");
          if (firstField) firstField.focus();
        });
      }
    })();
  </script>
</body>
</html>
"""


@app.route("/")
def index():
    if current_user():
        return redirect(url_for("dashboard", tab="inicio"))
    show_setup = True  # El registro público está disponible aunque ya existan otras parejas.
    conn = get_db()
    quick_users = []
    if not show_setup:
        quick_users = conn.execute(
            """
            SELECT u.id, u.display_name, u.quick_login_token
            FROM users u
            WHERE u.quick_login_enabled = 1
              AND u.quick_login_token != ''
              AND (SELECT COUNT(*) FROM users u2 WHERE u2.couple_id = u.couple_id) = 2
            ORDER BY u.id ASC
            """
        ).fetchall()
    conn.close()
    return render_template_string(AUTH_TEMPLATE, show_setup=show_setup, quick_users=quick_users)


@app.route("/quick-enter/<token>")
def quick_enter(token: str):
    clean_token = (token or "").strip()
    if not clean_token:
        return redirect(url_for("index"))

    conn = get_db()
    user = conn.execute(
        """
        SELECT * FROM users
        WHERE quick_login_enabled = 1
          AND quick_login_token = ?
          AND (SELECT COUNT(*) FROM users u2 WHERE u2.couple_id = users.couple_id) = 2
        """,
        (clean_token,),
    ).fetchone()

    if not user:
        conn.close()
        flash("Acceso directo no disponible o vínculo incompleto.")
        return redirect(url_for("index"))

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_str, user["id"]))
    conn.commit()
    conn.close()

    session.clear()
    session["user_id"] = user["id"]
    session["csrf_token"] = uuid.uuid4().hex
    return redirect(url_for("dashboard", tab="inicio"))


@app.route("/login", methods=["POST"])
def login():
    verify_csrf()
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    client_ip = request.remote_addr or "local"
    lock_key = f"{client_ip}:{username}"

    if is_login_locked(lock_key):
        flash("Demasiados intentos fallidos. Espera 5 minutos.")
        return redirect(url_for("index"))

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        conn.close()
        record_failed_login(lock_key)
        flash("Usuario o contraseña incorrectos.")
        return redirect(url_for("index"))

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_str, user["id"]))
    conn.commit()
    conn.close()

    clear_failed_login(lock_key)
    session.clear()
    session["user_id"] = user["id"]
    session["csrf_token"] = uuid.uuid4().hex
    return redirect(url_for("dashboard", tab="inicio"))


@app.route("/forgot-password", methods=["POST"])
def forgot_password():
    verify_csrf()
    username = request.form.get("username", "").strip().lower()
    secret_code = request.form.get("secret_code", "").strip()
    new_password = request.form.get("new_password", "")

    if not username or not secret_code or len(new_password) < 8:
        flash("Completa usuario, código/clave y nueva contraseña de al menos 8 caracteres.")
        return redirect(url_for("index"))

    conn = get_db()
    user = conn.execute(
        """
        SELECT u.*, c.invite_code, c.recovery_phrase
        FROM users u
        JOIN couples c ON u.couple_id = c.id
        WHERE u.username = ?
        """,
        (username,),
    ).fetchone()

    if not user or (
        secret_code.upper() != user["invite_code"].upper()
        and secret_code != user["recovery_phrase"]
    ):
        conn.close()
        flash("No coinciden el usuario y el código de vínculo o clave de recuperación.")
        return redirect(url_for("index"))

    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), user["id"]),
    )
    conn.commit()
    conn.close()
    flash("Contraseña restablecida. Ya puedes iniciar sesión.")
    return redirect(url_for("index"))


@app.route("/register", methods=["POST"])
def register():
    verify_csrf()
    username = request.form.get("username", "").strip().lower()
    display_name = request.form.get("display_name", "").strip()
    password = request.form.get("password", "")
    mode = request.form.get("mode", "create")
    couple_name = request.form.get("couple_name", "").strip() or "MAVIE"
    invite_code = request.form.get("invite_code", "").strip().upper()

    if not username or not display_name or len(password) < 8:
        flash("Completa usuario, nombre visible y una contraseña de al menos 8 caracteres.")
        return redirect(url_for("dashboard", tab="configuracion", cfg="vinculo") if current_user() else url_for("index"))

    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing:
        conn.close()
        flash("Ese nombre de usuario ya existe.")
        return redirect(url_for("dashboard", tab="configuracion", cfg="vinculo") if current_user() else url_for("index"))

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")

    if mode == "join":
        couple = conn.execute("SELECT * FROM couples WHERE invite_code = ?", (invite_code,)).fetchone()
        if not couple:
            conn.close()
            flash("Código de vínculo no válido.")
            return redirect(url_for("dashboard", tab="configuracion", cfg="vinculo") if current_user() else url_for("index"))

        member_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM users WHERE couple_id = ?",
            (couple["id"],),
        ).fetchone()["cnt"]
        if member_count >= MAX_COUPLE_MEMBERS:
            conn.close()
            flash("Este vínculo ya tiene el máximo de 2 integrantes permitidos.")
            return redirect(url_for("dashboard", tab="configuracion", cfg="vinculo") if current_user() else url_for("index"))

        couple_id = couple["id"]
        cur = conn.execute(
            """
            INSERT INTO users (username, display_name, password_hash, role, couple_id, last_login_at)
            VALUES (?, ?, ?, 'admin', ?, ?)
            """,
            (username, display_name, generate_password_hash(password), couple_id, now),
        )
        user_id = cur.lastrowid
        log_activity(conn, couple_id, user_id, f"se unió al vínculo como {display_name}")
    else:
        # Cada registro público crea un vínculo nuevo e independiente.
        # No se reutiliza el couple_id de ninguna otra pareja.
        if current_user():
            conn.close()
            flash("Cierra sesión para crear un vínculo nuevo e independiente.")
            return redirect(url_for("dashboard", tab="inicio"))

        new_code = uuid.uuid4().hex[:8].upper()
        recovery = f"MAVIE-{uuid.uuid4().hex[:6].upper()}"
        cur_c = conn.execute(
            "INSERT INTO couples (name, invite_code, recovery_phrase, created_at) VALUES (?, ?, ?, ?)",
            (couple_name, new_code, recovery, now),
        )
        couple_id = cur_c.lastrowid
        cur_u = conn.execute(
            """
            INSERT INTO users (username, display_name, password_hash, role, couple_id, last_login_at)
            VALUES (?, ?, ?, 'admin', ?, ?)
            """,
            (username, display_name, generate_password_hash(password), couple_id, now),
        )
        user_id = cur_u.lastrowid
        seed_default_options(conn, couple_id, user_id)

    conn.commit()
    conn.close()
    harden_db_permissions()

    if not current_user():
        session.clear()
        session["user_id"] = user_id
        session["csrf_token"] = uuid.uuid4().hex
        return redirect(url_for("dashboard", tab="inicio"))

    flash(f"Integrante '{display_name}' vinculado con rol administrador.")
    return redirect(url_for("dashboard", tab="inicio"))


@app.route("/join-by-code", methods=["POST"])
@admin_required
def join_by_code_from_home():
    verify_csrf()
    user = current_user()
    invite_code = request.form.get("invite_code", "").strip().upper()

    conn = get_db()
    target_couple = conn.execute("SELECT * FROM couples WHERE invite_code = ?", (invite_code,)).fetchone()
    if not target_couple:
        conn.close()
        flash("Código de vínculo no encontrado.")
        return redirect(url_for("dashboard", tab="inicio"))

    if target_couple["id"] == user["couple_id"]:
        conn.close()
        flash("Ya perteneces a este vínculo.")
        return redirect(url_for("dashboard", tab="inicio"))

    member_count = conn.execute(
        "SELECT COUNT(*) AS cnt FROM users WHERE couple_id = ?",
        (target_couple["id"],),
    ).fetchone()["cnt"]
    if member_count >= MAX_COUPLE_MEMBERS:
        conn.close()
        flash("Ese vínculo ya alcanzó el máximo de 2 integrantes.")
        return redirect(url_for("dashboard", tab="inicio"))

    conn.execute(
        "UPDATE users SET couple_id = ?, role = 'admin', quick_login_enabled = 0, quick_login_token = '' WHERE id = ?",
        (target_couple["id"], user["id"]),
    )
    log_activity(conn, target_couple["id"], user["id"], f"se unió mediante código al vínculo {target_couple['name']}")
    conn.commit()
    conn.close()
    flash(f"Te uniste al vínculo '{target_couple['name']}'.")
    return redirect(url_for("dashboard", tab="inicio"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/dashboard")
@admin_required
def dashboard():
    user = current_user()
    couple_id = user["couple_id"]
    valid_tabs = {
        "inicio",
        "notas",
        "checklists",
        "espacios",
        "recuerdos",
        "instantaneas",
        "calendario",
        "opciones",
        "configuracion",
    }
    tab = request.args.get("tab", "inicio")
    if tab not in valid_tabs:
        tab = "inicio"

    valid_cfg = {"vinculo", "codigo", "perfil", "password"}
    cfg = request.args.get("cfg", "vinculo")
    if cfg not in valid_cfg:
        cfg = "vinculo"

    selected_category = request.args.get("category", "Todas")

    today = date.today()
    year = int(request.args.get("year", today.year))
    month = int(request.args.get("month", today.month))
    if month < 1:
        month, year = 12, year - 1
    elif month > 12:
        month, year = 1, year + 1

    prev_month, prev_year = (12, year - 1) if month == 1 else (month - 1, year)
    next_month, next_year = (1, year + 1) if month == 12 else (month + 1, year)

    cal = calendar.Calendar(firstweekday=0)
    month_weeks = cal.monthdayscalendar(year, month)

    conn = get_db()
    couple = conn.execute("SELECT * FROM couples WHERE id = ?", (couple_id,)).fetchone()
    members = conn.execute(
        """
        SELECT id, username, display_name, role, welcome_note, welcome_updated_at
        FROM users WHERE couple_id = ? ORDER BY id ASC LIMIT 2
        """,
        (couple_id,),
    ).fetchall()

    partner = next((m for m in members if m["id"] != user["id"]), None)

    alerts = conn.execute(
        """
        SELECT a.*, u.display_name AS actor_name
        FROM activity_alerts a
        JOIN users u ON a.actor_id = u.id
        WHERE a.couple_id = ?
        ORDER BY a.id DESC LIMIT 20
        """,
        (couple_id,),
    ).fetchall()

    latest_alert_text = ""
    latest_alert_tab = "inicio"
    if alerts:
        latest_alert_text = f"{alerts[0]['actor_name']}: {alerts[0]['summary']}"
        s_low = alerts[0]["summary"].lower()
        if "nota" in s_low:
            latest_alert_tab = "notas"
        elif "checklist" in s_low or "completó" in s_low:
            latest_alert_tab = "checklists"
        elif "espacio" in s_low or "aportó" in s_low:
            latest_alert_tab = "espacios"
        elif "polaroid" in s_low or "recuerdos" in s_low:
            latest_alert_tab = "recuerdos"
        elif "instantánea" in s_low:
            latest_alert_tab = "instantaneas"
        elif "fecha" in s_low or "íntimo" in s_low:
            latest_alert_tab = "calendario"

    categories = conn.execute(
        """
        SELECT * FROM custom_options
        WHERE couple_id = ? AND option_type = 'category'
        ORDER BY id ASC
        """,
        (couple_id,),
    ).fetchall()

    badges = conn.execute(
        """
        SELECT * FROM custom_options
        WHERE couple_id = ? AND option_type = 'badge'
        ORDER BY id ASC
        """,
        (couple_id,),
    ).fetchall()

    valid_cat_labels = {c["label"] for c in categories}
    if selected_category != "Todas" and selected_category in valid_cat_labels:
        notes = conn.execute(
            """
            SELECT n.*, u.display_name AS author_name
            FROM notes n
            JOIN users u ON n.author_id = u.id
            WHERE n.couple_id = ? AND n.category = ?
            ORDER BY n.id DESC
            """,
            (couple_id, selected_category),
        ).fetchall()
    else:
        selected_category = "Todas"
        notes = conn.execute(
            """
            SELECT n.*, u.display_name AS author_name
            FROM notes n
            JOIN users u ON n.author_id = u.id
            WHERE n.couple_id = ?
            ORDER BY n.id DESC
            """,
            (couple_id,),
        ).fetchall()

    spaces = conn.execute(
        "SELECT * FROM custom_spaces WHERE couple_id = ? ORDER BY id ASC",
        (couple_id,),
    ).fetchall()

    entries = conn.execute(
        """
        SELECT e.*, u.display_name AS author_name
        FROM space_entries e
        JOIN users u ON e.author_id = u.id
        WHERE e.couple_id = ?
        ORDER BY e.id ASC
        """,
        (couple_id,),
    ).fetchall()

    checklists = conn.execute(
        "SELECT * FROM checklists WHERE couple_id = ? ORDER BY id ASC",
        (couple_id,),
    ).fetchall()

    checklist_items = conn.execute(
        """
        SELECT ci.*, u.display_name AS author_name
        FROM checklist_items ci
        JOIN users u ON ci.author_id = u.id
        WHERE ci.couple_id = ?
        ORDER BY ci.id ASC
        """,
        (couple_id,),
    ).fetchall()

    memories = conn.execute(
        """
        SELECT m.*, u.display_name AS author_name
        FROM memories m
        JOIN users u ON m.author_id = u.id
        WHERE m.couple_id = ?
        ORDER BY m.id DESC
        """,
        (couple_id,),
    ).fetchall()

    instant_photos = conn.execute(
        """
        SELECT ip.*, u.display_name AS author_name
        FROM instant_photos ip
        JOIN users u ON ip.author_id = u.id
        WHERE ip.couple_id = ?
        ORDER BY ip.id DESC
        """,
        (couple_id,),
    ).fetchall()

    important_dates = conn.execute(
        """
        SELECT d.*, u.display_name AS author_name
        FROM important_dates d
        JOIN users u ON d.author_id = u.id
        WHERE d.couple_id = ?
        ORDER BY d.event_date ASC, d.id DESC
        """,
        (couple_id,),
    ).fetchall()

    intimacy_logs = conn.execute(
        """
        SELECT il.*, u.display_name AS author_name
        FROM intimacy_logs il
        JOIN users u ON il.author_id = u.id
        WHERE il.couple_id = ?
        ORDER BY il.log_date DESC, il.id DESC
        """,
        (couple_id,),
    ).fetchall()

    conn.close()

    entries_by_space = {}
    for e in entries:
        entries_by_space.setdefault(e["space_id"], []).append(e)

    items_by_list = {}
    for it in checklist_items:
        items_by_list.setdefault(it["checklist_id"], []).append(it)

    dates_by_day = {}
    for ev in important_dates:
        dates_by_day.setdefault(ev["event_date"], []).append(ev)

    intimacy_by_day = {}
    for il in intimacy_logs:
        intimacy_by_day.setdefault(il["log_date"], []).append(il)

    return render_template_string(
        DASHBOARD_TEMPLATE,
        tab=tab,
        cfg=cfg,
        user=user,
        partner=partner,
        alerts=alerts,
        latest_alert_text=latest_alert_text,
        latest_alert_tab=latest_alert_tab,
        couple=couple,
        members=members,
        categories=categories,
        badges=badges,
        notes=notes,
        spaces=spaces,
        entries_by_space=entries_by_space,
        checklists=checklists,
        items_by_list=items_by_list,
        memories=memories,
        instant_photos=instant_photos,
        important_dates=important_dates,
        intimacy_logs=intimacy_logs,
        dates_by_day=dates_by_day,
        intimacy_by_day=intimacy_by_day,
        selected_category=selected_category,
        max_upload_mb=max_upload_mb,
        year=year,
        month=month,
        prev_year=prev_year,
        prev_month=prev_month,
        next_year=next_year,
        next_month=next_month,
        month_weeks=month_weeks,
        today_iso=today.isoformat(),
    )


@app.route("/welcome-note", methods=["POST"])
@admin_required
def update_welcome_note():
    verify_csrf()
    user = current_user()
    msg = request.form.get("welcome_note", "").strip()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")

    conn = get_db()
    conn.execute(
        "UPDATE users SET welcome_note = ?, welcome_updated_at = ? WHERE id = ? AND couple_id = ?",
        (msg, now, user["id"], user["couple_id"]),
    )
    log_activity(conn, user["couple_id"], user["id"], "dejó un mensaje de entrada en Inicio")
    conn.commit()
    conn.close()
    flash("Mensaje guardado para cuando entre tu pareja.")
    return redirect(url_for("dashboard", tab="inicio"))


@app.route("/notes/add", methods=["POST"])
@admin_required
def add_note():
    verify_csrf()
    user = current_user()
    category = request.form.get("category", "").strip()
    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()

    conn = get_db()
    valid_cat = conn.execute(
        "SELECT label FROM custom_options WHERE couple_id = ? AND option_type = 'category' AND label = ?",
        (user["couple_id"], category),
    ).fetchone()
    if valid_cat and title and content:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn.execute(
            """
            INSERT INTO notes (couple_id, author_id, category, title, content, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user["couple_id"], user["id"], valid_cat["label"], title, content, now),
        )
        log_activity(conn, user["couple_id"], user["id"], f"agregó una nota en '{valid_cat['label']}': {title}")
        conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="notas"))


@app.route("/notes/<int:note_id>/delete", methods=["POST"])
@admin_required
def delete_note(note_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute("DELETE FROM notes WHERE id = ? AND couple_id = ?", (note_id, user["couple_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="notas"))


@app.route("/notes/<int:note_id>/react", methods=["POST"])
@admin_required
def react_note(note_id: int):
    verify_csrf()
    user = current_user()
    badge_label = request.form.get("badge_label", "").strip()

    conn = get_db()
    valid_badge = ""
    if badge_label:
        found = conn.execute(
            "SELECT label FROM custom_options WHERE couple_id = ? AND option_type = 'badge' AND label = ?",
            (user["couple_id"], badge_label),
        ).fetchone()
        if found:
            valid_badge = found["label"]

    conn.execute(
        "UPDATE notes SET loved = loved + 1, selected_badge = ? WHERE id = ? AND couple_id = ?",
        (valid_badge, note_id, user["couple_id"]),
    )
    log_activity(conn, user["couple_id"], user["id"], "reaccionó a una nota")
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="notas"))


@app.route("/notes/<int:note_id>/reply", methods=["POST"])
@admin_required
def reply_note(note_id: int):
    verify_csrf()
    user = current_user()
    reply_text = request.form.get("reply_text", "").strip()

    conn = get_db()
    conn.execute(
        "UPDATE notes SET reply_text = ? WHERE id = ? AND couple_id = ?",
        (reply_text, note_id, user["couple_id"]),
    )
    log_activity(conn, user["couple_id"], user["id"], "respondió a una nota")
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="notas"))


@app.route("/checklists/add", methods=["POST"])
@admin_required
def add_checklist():
    verify_csrf()
    user = current_user()
    title = " ".join(request.form.get("title", "").strip().split())
    description = request.form.get("description", "").strip()

    if title and description:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        conn.execute(
            """
            INSERT OR IGNORE INTO checklists (couple_id, title, description, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user["couple_id"], title, description, user["id"], now),
        )
        log_activity(conn, user["couple_id"], user["id"], f"creó la checklist '{title}'")
        conn.commit()
        conn.close()
    return redirect(url_for("dashboard", tab="checklists"))


@app.route("/checklists/<int:checklist_id>/delete", methods=["POST"])
@admin_required
def delete_checklist(checklist_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute("DELETE FROM checklists WHERE id = ? AND couple_id = ?", (checklist_id, user["couple_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="checklists"))


@app.route("/checklists/<int:checklist_id>/items/add", methods=["POST"])
@admin_required
def add_checklist_item(checklist_id: int):
    verify_csrf()
    user = current_user()
    text = request.form.get("text", "").strip()

    if text:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        chk = conn.execute(
            "SELECT id, title FROM checklists WHERE id = ? AND couple_id = ?",
            (checklist_id, user["couple_id"]),
        ).fetchone()
        if chk:
            conn.execute(
                """
                INSERT INTO checklist_items (couple_id, checklist_id, text, author_id, done, created_at)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (user["couple_id"], checklist_id, text, user["id"], now),
            )
            log_activity(conn, user["couple_id"], user["id"], f"añadió '{text}' en {chk['title']}")
            conn.commit()
        conn.close()
    return redirect(url_for("dashboard", tab="checklists"))


@app.route("/checklists/items/<int:item_id>/toggle", methods=["POST"])
@admin_required
def toggle_checklist_item(item_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    item = conn.execute(
        "SELECT id, done, text FROM checklist_items WHERE id = ? AND couple_id = ?",
        (item_id, user["couple_id"]),
    ).fetchone()
    if item:
        new_done = 0 if item["done"] else 1
        done_by = user["display_name"] if new_done else ""
        conn.execute(
            "UPDATE checklist_items SET done = ?, done_by_name = ? WHERE id = ? AND couple_id = ?",
            (new_done, done_by, item_id, user["couple_id"]),
        )
        estado = "completó" if new_done else "desmarcó"
        log_activity(conn, user["couple_id"], user["id"], f"{estado} '{item['text']}'")
        conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="checklists"))


@app.route("/checklists/items/<int:item_id>/delete", methods=["POST"])
@admin_required
def delete_checklist_item(item_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute("DELETE FROM checklist_items WHERE id = ? AND couple_id = ?", (item_id, user["couple_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="checklists"))


@app.route("/spaces/add", methods=["POST"])
@admin_required
def add_space():
    verify_csrf()
    user = current_user()
    title = " ".join(request.form.get("title", "").strip().split())
    description = request.form.get("description", "").strip()

    if title and description:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        conn.execute(
            """
            INSERT OR IGNORE INTO custom_spaces (couple_id, title, description, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user["couple_id"], title, description, user["id"], now),
        )
        log_activity(conn, user["couple_id"], user["id"], f"creó el espacio '{title}'")
        conn.commit()
        conn.close()
    return redirect(url_for("dashboard", tab="espacios"))


@app.route("/spaces/<int:space_id>/delete", methods=["POST"])
@admin_required
def delete_space(space_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute("DELETE FROM custom_spaces WHERE id = ? AND couple_id = ?", (space_id, user["couple_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="espacios"))


@app.route("/spaces/<int:space_id>/entries/add", methods=["POST"])
@admin_required
def add_space_entry(space_id: int):
    verify_csrf()
    user = current_user()
    content = request.form.get("content", "").strip()

    if content:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        sp = conn.execute(
            "SELECT id, title FROM custom_spaces WHERE id = ? AND couple_id = ?",
            (space_id, user["couple_id"]),
        ).fetchone()
        if sp:
            conn.execute(
                """
                INSERT INTO space_entries (couple_id, space_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (user["couple_id"], space_id, user["id"], content, now),
            )
            log_activity(conn, user["couple_id"], user["id"], f"aportó en '{sp['title']}'")
            conn.commit()
        conn.close()
    return redirect(url_for("dashboard", tab="espacios"))


@app.route("/spaces/entries/<int:entry_id>/delete", methods=["POST"])
@admin_required
def delete_space_entry(entry_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute("DELETE FROM space_entries WHERE id = ? AND couple_id = ?", (entry_id, user["couple_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="espacios"))


@app.route("/memories/add", methods=["POST"])
@admin_required
def add_memory():
    verify_csrf()
    user = current_user()
    file = request.files.get("photo")
    caption = request.form.get("caption", "").strip()

    safe_name = validate_and_save_image(file, UPLOAD_FOLDER)
    if safe_name and caption:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        conn.execute(
            """
            INSERT INTO memories (couple_id, author_id, filename, caption, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user["couple_id"], user["id"], safe_name, caption, now),
        )
        log_activity(conn, user["couple_id"], user["id"], "subió una foto Polaroid a Recuerdos")
        conn.commit()
        conn.close()
        harden_db_permissions()
        flash("Polaroid agregada a Recuerdos.")
    else:
        flash("Verifica que sea una imagen válida (PNG, JPG, WEBP o GIF) y no supere el límite.")
    return redirect(url_for("dashboard", tab="recuerdos"))


@app.route("/memories/<int:memory_id>/delete", methods=["POST"])
@admin_required
def delete_memory(memory_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    row = conn.execute(
        "SELECT filename FROM memories WHERE id = ? AND couple_id = ?",
        (memory_id, user["couple_id"]),
    ).fetchone()
    if row:
        safe_remove_file(UPLOAD_FOLDER, row["filename"])
        conn.execute("DELETE FROM memories WHERE id = ? AND couple_id = ?", (memory_id, user["couple_id"]))
        conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="recuerdos"))


@app.route("/memories/<int:memory_id>/like", methods=["POST"])
@admin_required
def like_memory(memory_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute(
        "UPDATE memories SET liked = liked + 1 WHERE id = ? AND couple_id = ?",
        (memory_id, user["couple_id"]),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="recuerdos"))


@app.route("/memories/<int:memory_id>/comment", methods=["POST"])
@admin_required
def comment_memory(memory_id: int):
    verify_csrf()
    user = current_user()
    comment_text = request.form.get("comment_text", "").strip()
    conn = get_db()
    conn.execute(
        "UPDATE memories SET comment_text = ? WHERE id = ? AND couple_id = ?",
        (comment_text, memory_id, user["couple_id"]),
    )
    log_activity(conn, user["couple_id"], user["id"], "comentó en una foto Polaroid")
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="recuerdos"))


@app.route("/instant/add", methods=["POST"])
@admin_required
def add_instant_photo():
    verify_csrf()
    user = current_user()
    image_data = request.form.get("image_data", "").strip()
    caption = request.form.get("caption", "").strip()

    safe_name = save_base64_instant_photo(image_data)
    if safe_name:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        conn.execute(
            """
            INSERT INTO instant_photos (couple_id, author_id, filename, caption, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user["couple_id"], user["id"], safe_name, caption, now),
        )
        log_activity(conn, user["couple_id"], user["id"], "tomó una foto instantánea")
        conn.commit()
        conn.close()
        harden_db_permissions()
        flash("Foto instantánea guardada en su carrete.")
    else:
        flash("No se pudo capturar la imagen. Intenta tomar la foto nuevamente.")
    return redirect(url_for("dashboard", tab="instantaneas"))


@app.route("/instant/<int:photo_id>/delete", methods=["POST"])
@admin_required
def delete_instant_photo(photo_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    row = conn.execute(
        "SELECT filename FROM instant_photos WHERE id = ? AND couple_id = ?",
        (photo_id, user["couple_id"]),
    ).fetchone()
    if row:
        safe_remove_file(INSTANT_FOLDER, row["filename"])
        conn.execute("DELETE FROM instant_photos WHERE id = ? AND couple_id = ?", (photo_id, user["couple_id"]))
        conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="instantaneas"))


@app.route("/dates/add", methods=["POST"])
@admin_required
def add_important_date():
    verify_csrf()
    user = current_user()
    event_date = request.form.get("event_date", "").strip()
    event_type = request.form.get("event_type", "importante").strip()
    title = request.form.get("title", "").strip()
    notes = request.form.get("notes", "").strip()

    if event_type not in {"importante", "cumplemes"}:
        event_type = "importante"

    if event_date and title:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        conn.execute(
            """
            INSERT INTO important_dates (couple_id, author_id, event_date, event_type, title, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user["couple_id"], user["id"], event_date, event_type, title, notes, now),
        )
        log_activity(conn, user["couple_id"], user["id"], f"agregó fecha importante: {title} [{event_date}]")
        conn.commit()
        conn.close()
        flash("Fecha importante guardada.")
    return redirect(url_for("dashboard", tab="calendario"))


@app.route("/dates/<int:date_id>/delete", methods=["POST"])
@admin_required
def delete_important_date(date_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute("DELETE FROM important_dates WHERE id = ? AND couple_id = ?", (date_id, user["couple_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="calendario"))


@app.route("/intimacy/add", methods=["POST"])
@admin_required
def add_intimacy_log():
    verify_csrf()
    user = current_user()
    log_date = request.form.get("log_date", "").strip()
    mood_tag = request.form.get("mood_tag", "Conexión").strip()
    notes = request.form.get("notes", "").strip()

    if log_date:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        conn.execute(
            """
            INSERT INTO intimacy_logs (couple_id, author_id, log_date, mood_tag, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user["couple_id"], user["id"], log_date, mood_tag, notes, now),
        )
        log_activity(conn, user["couple_id"], user["id"], f"registró en calendario íntimo ({log_date})")
        conn.commit()
        conn.close()
        flash("Registro guardado en calendario íntimo.")
    return redirect(url_for("dashboard", tab="calendario"))


@app.route("/intimacy/<int:log_id>/delete", methods=["POST"])
@admin_required
def delete_intimacy_log(log_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute("DELETE FROM intimacy_logs WHERE id = ? AND couple_id = ?", (log_id, user["couple_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="calendario"))


@app.route("/options/add", methods=["POST"])
@admin_required
def add_option():
    verify_csrf()
    user = current_user()
    option_type = request.form.get("option_type", "").strip()
    label = " ".join(request.form.get("label", "").strip().split())

    if option_type in {"category", "badge"} and label:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        conn = get_db()
        conn.execute(
            """
            INSERT OR IGNORE INTO custom_options (couple_id, option_type, label, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user["couple_id"], option_type, label, user["id"], now),
        )
        conn.commit()
        conn.close()
        flash("Opción añadida.")
    return redirect(url_for("dashboard", tab="opciones"))


@app.route("/options/<int:option_id>/delete", methods=["POST"])
@admin_required
def delete_option(option_id: int):
    verify_csrf()
    user = current_user()
    conn = get_db()
    conn.execute("DELETE FROM custom_options WHERE id = ? AND couple_id = ?", (option_id, user["couple_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard", tab="opciones"))


@app.route("/config/couple-name", methods=["POST"])
@admin_required
def update_couple_name():
    verify_csrf()
    user = current_user()
    couple_name = " ".join(request.form.get("couple_name", "").strip().split())
    if couple_name:
        conn = get_db()
        conn.execute(
            "UPDATE couples SET name = ? WHERE id = ?",
            (couple_name, user["couple_id"]),
        )
        conn.commit()
        conn.close()
        flash("Nombre del vínculo actualizado.")
    return redirect(url_for("dashboard", tab="configuracion", cfg="vinculo"))


@app.route("/config/profile", methods=["POST"])
@admin_required
def update_profile():
    verify_csrf()
    user = current_user()
    display_name = " ".join(request.form.get("display_name", "").strip().split())
    if display_name:
        conn = get_db()
        conn.execute(
            "UPDATE users SET display_name = ? WHERE id = ? AND couple_id = ?",
            (display_name, user["id"], user["couple_id"]),
        )
        conn.commit()
        conn.close()
        flash("Perfil actualizado.")
    return redirect(url_for("dashboard", tab="configuracion", cfg="perfil"))


@app.route("/config/quick-login", methods=["POST"])
@admin_required
def toggle_quick_login():
    verify_csrf()
    user = current_user()
    conn = get_db()
    member_count = conn.execute(
        "SELECT COUNT(*) AS cnt FROM users WHERE couple_id = ?",
        (user["couple_id"],),
    ).fetchone()["cnt"]

    if member_count < MAX_COUPLE_MEMBERS:
        conn.close()
        flash("Solo se activa acceso directo cuando el vínculo ya tiene 2 integrantes.")
        return redirect(url_for("dashboard", tab="configuracion", cfg="perfil"))

    if user["quick_login_enabled"]:
        conn.execute(
            "UPDATE users SET quick_login_enabled = 0, quick_login_token = '' WHERE id = ? AND couple_id = ?",
            (user["id"], user["couple_id"]),
        )
        msg = "Acceso directo sin contraseña desactivado."
    else:
        token = uuid.uuid4().hex
        conn.execute(
            "UPDATE users SET quick_login_enabled = 1, quick_login_token = ? WHERE id = ? AND couple_id = ?",
            (token, user["id"], user["couple_id"]),
        )
        msg = "Acceso directo sin contraseña activado para este vínculo."

    conn.commit()
    conn.close()
    flash(msg)
    return redirect(url_for("dashboard", tab="configuracion", cfg="perfil"))


@app.route("/config/password", methods=["POST"])
@admin_required
def change_password():
    verify_csrf()
    user = current_user()
    current_pw = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")

    if not check_password_hash(user["password_hash"], current_pw):
        flash("La contraseña actual no es correcta.")
        return redirect(url_for("dashboard", tab="configuracion", cfg="password"))

    if len(new_pw) < 8:
        flash("La nueva contraseña debe tener al menos 8 caracteres.")
        return redirect(url_for("dashboard", tab="configuracion", cfg="password"))

    conn = get_db()
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ? AND couple_id = ?",
        (generate_password_hash(new_pw), user["id"], user["couple_id"]),
    )
    conn.commit()
    conn.close()
    flash("Contraseña actualizada.")
    return redirect(url_for("dashboard", tab="configuracion", cfg="password"))


@app.route("/config/reset-password", methods=["POST"])
@admin_required
def reset_password_with_recovery():
    verify_csrf()
    user = current_user()
    target_username = request.form.get("target_username", "").strip().lower()
    recovery_phrase = request.form.get("recovery_phrase", "").strip()
    new_pw = request.form.get("new_password", "")

    conn = get_db()
    couple = conn.execute("SELECT * FROM couples WHERE id = ?", (user["couple_id"],)).fetchone()
    if not couple or recovery_phrase != couple["recovery_phrase"]:
        conn.close()
        flash("La clave de recuperación no coincide.")
        return redirect(url_for("dashboard", tab="configuracion", cfg="password"))

    if len(new_pw) < 8:
        conn.close()
        flash("La nueva contraseña debe tener al menos 8 caracteres.")
        return redirect(url_for("dashboard", tab="configuracion", cfg="password"))

    conn.execute(
        "UPDATE users SET password_hash = ? WHERE username = ? AND couple_id = ?",
        (generate_password_hash(new_pw), target_username, user["couple_id"]),
    )
    conn.commit()
    conn.close()
    flash("Contraseña restablecida.")
    return redirect(url_for("dashboard", tab="configuracion", cfg="password"))


@app.route("/uploads/<filename>")
@admin_required
def uploaded_file(filename: str):
    user = current_user()
    safe_base = os.path.basename(filename)
    if safe_base != filename:
        abort(400)

    conn = get_db()
    mem = conn.execute(
        "SELECT id FROM memories WHERE filename = ? AND couple_id = ?",
        (safe_base, user["couple_id"]),
    ).fetchone()
    conn.close()

    if not mem:
        abort(404)

    return send_from_directory(UPLOAD_FOLDER, safe_base)


@app.route("/instant-uploads/<filename>")
@admin_required
def instant_file(filename: str):
    user = current_user()
    safe_base = os.path.basename(filename)
    if safe_base != filename:
        abort(400)

    conn = get_db()
    ip = conn.execute(
        "SELECT id FROM instant_photos WHERE filename = ? AND couple_id = ?",
        (safe_base, user["couple_id"]),
    ).fetchone()
    conn.close()

    if not ip:
        abort(404)

    return send_from_directory(INSTANT_FOLDER, safe_base)


# Initialize tables both for local execution and when Gunicorn imports app:app on Railway.
init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
