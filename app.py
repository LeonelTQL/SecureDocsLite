import hashlib
import hmac
import io
import os
import re
import secrets
import sqlite3
from base64 import b64encode
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click
import pyotp
import qrcode
from qrcode.image.svg import SvgPathImage
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import (
    Flask, abort, flash, g, redirect, render_template, request, send_file,
    session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

ROLES = ("administrador", "gerente", "empleado")
CLASSES = ("interno", "confidencial")
MAX_FILE = 5 * 1024 * 1024
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
 role TEXT NOT NULL, department TEXT NOT NULL, otp_nonce BLOB NOT NULL,
 otp_secret BLOB NOT NULL, last_step INTEGER NOT NULL DEFAULT -1
);
CREATE TABLE IF NOT EXISTS documents (
 id TEXT PRIMARY KEY, filename TEXT NOT NULL, owner INTEGER NOT NULL REFERENCES users(id),
 department TEXT NOT NULL, classification TEXT NOT NULL, nonce BLOB NOT NULL,
 ciphertext BLOB NOT NULL, digest TEXT NOT NULL, signature BLOB,
 signer INTEGER REFERENCES users(id), created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
 document TEXT NOT NULL REFERENCES documents(id), user INTEGER NOT NULL REFERENCES users(id),
 PRIMARY KEY (document, user)
);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY, time TEXT NOT NULL, username TEXT NOT NULL,
 action TEXT NOT NULL, resource TEXT NOT NULL, result TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS logins (
 token TEXT PRIMARY KEY, user INTEGER NOT NULL REFERENCES users(id), expires TEXT NOT NULL
);
"""


def now():
    return datetime.now(timezone.utc)


def secret_file(path, create):
    if path.exists():
        return path.read_bytes()
    with path.open("xb") as output:
        value = create()
        output.write(value)
    return value


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(
        DATA_DIR=os.environ.get("SECUREDOCS_DATA_DIR", app.instance_path),
        MAX_CONTENT_LENGTH=MAX_FILE + 64 * 1024,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )
    app.config.update(config or {})
    data = Path(app.config["DATA_DIR"])
    data.mkdir(parents=True, exist_ok=True)
    app.secret_key = secret_file(data / "session.key", lambda: secrets.token_bytes(32))
    aes = AESGCM(secret_file(data / "storage.key", lambda: AESGCM.generate_key(bit_length=256)))
    private_key = serialization.load_pem_private_key(
        secret_file(
            data / "rsa.pem",
            lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        ),
        password=None,
    )
    dummy_password = generate_password_hash(secrets.token_hex(32))
    with closing(sqlite3.connect(data / "securedocs.sqlite3")) as connection:
        connection.executescript(SCHEMA)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(data / "securedocs.sqlite3")
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    @app.teardown_appcontext
    def close_db(error):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    def audit(action, resource, result, username=None):
        actor = username or (g.user["username"] if g.get("user") else "anónimo")
        db().execute(
            "INSERT INTO audit(time, username, action, resource, result) VALUES (?, ?, ?, ?, ?)",
            (now().isoformat(timespec="seconds"), actor, action, str(resource), result),
        )
        db().commit()

    def deny(action, resource, status=403):
        audit(action, resource, "denegado")
        abort(status)

    def require_role(action, resource, *roles):
        if not g.user or g.user["role"] not in roles:
            deny(action, resource)

    @app.before_request
    def load_user():
        g.user = None
        token = session.get("login")
        if token:
            g.user = db().execute(
                "SELECT users.* FROM logins JOIN users ON users.id = logins.user "
                "WHERE token = ? AND expires > ?", (token, now().isoformat()),
            ).fetchone()
        if request.method == "POST":
            expected = session.get("csrf", "")
            supplied = request.form.get("csrf", "")
            if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
                deny("csrf", request.path)

    @app.context_processor
    def template_context():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return dict(csrf=session["csrf"], roles=ROLES, classes=CLASSES)

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'"
        )
        return response

    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(409)
    @app.errorhandler(413)
    def error_page(error):
        messages = {
            403: "Acceso denegado.", 404: "Recurso no disponible.",
            409: "La verificación criptográfica falló.", 413: "El archivo supera el límite.",
        }
        return render_template("app.html", page="message", message=messages[error.code]), error.code

    def add_user(username, password, role, department):
        if not re.fullmatch(r"[a-z0-9_.-]{3,40}", username):
            raise ValueError("Escribe un usuario de 3 a 40 caracteres (a–z, 0–9, punto, guion o guion bajo).")
        if not 12 <= len(password) <= 128 or role not in ROLES or not 1 <= len(department) <= 60:
            raise ValueError("Revisa el rol, el departamento y la longitud de la contraseña (12 a 128).")
        otp = pyotp.random_base32()
        nonce = secrets.token_bytes(12)
        try:
            db().execute(
                "INSERT INTO users(username,password,role,department,otp_nonce,otp_secret) VALUES (?,?,?,?,?,?)",
                (username, generate_password_hash(password), role, department, nonce,
                 aes.encrypt(nonce, otp.encode(), f"totp:{username}".encode())),
            )
            db().commit()
        except sqlite3.IntegrityError as exc:
            db().rollback()
            raise ValueError("Ese usuario ya existe.") from exc
        return otp

    @app.cli.command("crear-admin")
    @click.argument("username")
    @click.option("--department", default="administracion")
    @click.password_option(confirmation_prompt=True)
    def create_admin(username, password, department):
        if db().execute("SELECT 1 FROM users LIMIT 1").fetchone():
            raise click.ClickException("La base de datos ya tiene usuarios.")
        try:
            otp = add_user(username.strip().lower(), password, "administrador", department.strip().lower())
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        audit("crear_usuario", username, "permitido", "consola local")
        click.echo(f"Clave TOTP para la cuenta {username}: {otp}")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("index"))
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()[:40]
            password = request.form.get("password", "")
            user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            recent = db().execute(
                "SELECT COUNT(*) FROM audit WHERE username=? AND action='credenciales' "
                "AND result='denegado' AND time>=?",
                (username, (now() - timedelta(minutes=5)).isoformat(timespec="seconds")),
            ).fetchone()[0]
            session.pop("pending", None)
            if recent >= 5:
                flash("Demasiados intentos. Vuelve a intentarlo en cinco minutos.")
                return render_template("app.html", page="login"), 429
            valid = len(password) <= 128 and check_password_hash(user["password"] if user else dummy_password, password)
            if not user or not valid:
                audit("credenciales", "sesión", "denegado", username or "anónimo")
                flash("Credenciales incorrectas.")
                return render_template("app.html", page="login"), 401
            session.clear()
            session["pending"] = [user["id"], int(now().timestamp())]
            audit("credenciales", "sesión", "MFA pendiente", username)
            return redirect(url_for("mfa"))
        return render_template("app.html", page="login")

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        pending = session.get("pending")
        if not pending or now().timestamp() - pending[1] > 180:
            session.pop("pending", None)
            return redirect(url_for("login"))
        if request.method == "POST":
            user = db().execute("SELECT * FROM users WHERE id=?", (pending[0],)).fetchone()
            code = request.form.get("code", "")
            step = int(now().timestamp()) // 30
            recent = db().execute(
                "SELECT COUNT(*) FROM audit WHERE username=? AND action='inicio_sesion' "
                "AND result='denegado' AND time>=?",
                (user["username"], (now() - timedelta(minutes=5)).isoformat(timespec="seconds")),
            ).fetchone()[0]
            if recent >= 5:
                session.clear()
                flash("Demasiados intentos MFA. Vuelve a intentarlo en cinco minutos.")
                return redirect(url_for("login"))
            otp = aes.decrypt(user["otp_nonce"], user["otp_secret"], f'totp:{user["username"]}'.encode())
            if re.fullmatch(r"[0-9]{6}", code) and pyotp.TOTP(otp.decode()).verify(code, for_time=step * 30):
                updated = db().execute(
                    "UPDATE users SET last_step=? WHERE id=? AND last_step<?", (step, user["id"], step),
                ).rowcount
                if updated:
                    session.clear()
                    session.permanent = True
                    token = secrets.token_urlsafe(32)
                    db().execute("DELETE FROM logins WHERE expires<=?", (now().isoformat(),))
                    db().execute(
                        "INSERT INTO logins VALUES (?,?,?)",
                        (token, user["id"], (now() + timedelta(minutes=30)).isoformat()),
                    )
                    session["login"] = token
                    audit("inicio_sesion", "sesión", "permitido", user["username"])
                    return redirect(url_for("index"))
            audit("inicio_sesion", "sesión", "denegado", user["username"])
            flash("Código TOTP inválido o ya utilizado.")
            return render_template("app.html", page="mfa"), 401
        return render_template("app.html", page="mfa")

    @app.post("/logout")
    def logout():
        if g.user:
            db().execute("DELETE FROM logins WHERE token=?", (session["login"],))
            audit("cerrar_sesion", "sesión", "permitido")
        session.clear()
        return redirect(url_for("login"))

    def explicit(doc):
        return db().execute(
            "SELECT 1 FROM grants WHERE document=? AND user=?", (doc["id"], g.user["id"]),
        ).fetchone() is not None

    def can_read(doc):
        if not g.user:
            return False
        if explicit(doc):
            return True
        return (
            g.user["role"] == "empleado"
            and doc["department"] == g.user["department"]
            and (doc["owner"] == g.user["id"] or doc["classification"] == "interno")
        )

    def lookup(doc_id, action):
        doc = db().execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        if not doc or not can_read(doc):
            deny(action, doc_id)
        return doc

    def aad(doc_id):
        return f"document:{doc_id}".encode()

    def decrypt(doc, action):
        try:
            return aes.decrypt(doc["nonce"], doc["ciphertext"], aad(doc["id"]))
        except InvalidTag:
            audit(action, doc["id"], "etiqueta AES-GCM inválida")
            abort(409)

    def check_hash(doc, content):
        return hmac.compare_digest(hashlib.sha256(content).hexdigest(), doc["digest"])

    def checked_content(doc, action):
        content = decrypt(doc, action)
        if not check_hash(doc, content):
            audit(action, doc["id"], "SHA-256 no coincide")
            abort(409)
        return content

    @app.get("/")
    def index():
        if not g.user:
            return redirect(url_for("login"))
        documents = db().execute(
            "SELECT id,filename,owner,department,classification,created FROM documents ORDER BY created DESC",
        ).fetchall()
        return render_template("app.html", page="documents", documents=[doc for doc in documents if can_read(doc)])

    @app.post("/documents")
    def upload():
        require_role("cargar", "documentos", "empleado")
        file = request.files.get("file")
        filename = secure_filename(file.filename or "") if file else ""
        classification = request.form.get("classification")
        if Path(filename).suffix.lower() != ".txt" or len(filename) > 160 or classification not in CLASSES:
            flash("Selecciona un archivo .txt y una clasificación válida.")
            return redirect(url_for("index"))
        content = file.read(MAX_FILE + 1)
        if not content or len(content) > MAX_FILE:
            abort(413)
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            flash("El archivo TXT debe estar codificado en UTF-8.")
            return redirect(url_for("index"))
        doc_id = secrets.token_hex(16)
        nonce = secrets.token_bytes(12)
        db().execute(
            "INSERT INTO documents(id,filename,owner,department,classification,nonce,ciphertext,digest,created) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (doc_id, filename, g.user["id"], g.user["department"], classification, nonce,
             aes.encrypt(nonce, content, aad(doc_id)), hashlib.sha256(content).hexdigest(), now().isoformat()),
        )
        audit("cargar", doc_id, "permitido")
        return redirect(url_for("detail", doc_id=doc_id))

    @app.get("/documents/<doc_id>")
    def detail(doc_id):
        doc = lookup(doc_id, "consultar")
        owner = db().execute("SELECT username FROM users WHERE id=?", (doc["owner"],)).fetchone()
        signer = db().execute("SELECT username FROM users WHERE id=?", (doc["signer"],)).fetchone()
        grants = []
        if g.user["id"] == doc["owner"]:
            grants = db().execute(
                "SELECT id,username FROM grants JOIN users ON grants.user=users.id WHERE document=? ORDER BY username",
                (doc_id,),
            ).fetchall()
        audit("consultar", doc_id, "permitido")
        return render_template("app.html", page="detail", doc=doc, owner=owner, signer=signer, grants=grants)

    @app.get("/documents/<doc_id>/download")
    def download(doc_id):
        doc = lookup(doc_id, "descargar")
        content = checked_content(doc, "descargar")
        audit("descargar", doc_id, "permitido")
        return send_file(io.BytesIO(content), mimetype="text/plain", as_attachment=True, download_name=doc["filename"])

    @app.post("/documents/<doc_id>/grant")
    def grant(doc_id):
        doc = lookup(doc_id, "compartir")
        if g.user["role"] != "empleado" or g.user["id"] != doc["owner"]:
            deny("compartir", doc_id)
        target = db().execute(
            "SELECT id FROM users WHERE username=? AND id<>?",
            (request.form.get("username", "").strip().lower(), doc["owner"]),
        ).fetchone()
        if target:
            db().execute("INSERT OR IGNORE INTO grants VALUES (?,?)", (doc_id, target["id"]))
            audit("compartir", doc_id, "permitido")
        else:
            flash("Selecciona otro usuario existente.")
        return redirect(url_for("detail", doc_id=doc_id))

    @app.post("/documents/<doc_id>/grants/<int:user_id>/revoke")
    def revoke(doc_id, user_id):
        doc = lookup(doc_id, "revocar")
        if g.user["role"] != "empleado" or g.user["id"] != doc["owner"]:
            deny("revocar", doc_id)
        db().execute("DELETE FROM grants WHERE document=? AND user=?", (doc_id, user_id))
        audit("revocar", doc_id, "permitido")
        return redirect(url_for("detail", doc_id=doc_id))

    @app.post("/documents/<doc_id>/sign")
    def sign(doc_id):
        require_role("firmar", doc_id, "gerente")
        doc = lookup(doc_id, "firmar")
        content = checked_content(doc, "firmar")
        signature = private_key.sign(content, PSS, hashes.SHA256())
        updated = db().execute(
            "UPDATE documents SET signature=?,signer=? WHERE id=? AND signature IS NULL",
            (signature, g.user["id"], doc_id),
        ).rowcount
        audit("firmar", doc_id, "permitido" if updated else "ya firmado")
        flash("Firma RSA registrada." if updated else "El documento ya tiene una firma.")
        return redirect(url_for("detail", doc_id=doc_id))

    @app.post("/documents/<doc_id>/verify")
    def verify(doc_id):
        doc = lookup(doc_id, "verificar")
        content = decrypt(doc, "verificar")
        hash_ok = check_hash(doc, content)
        signature_ok = None
        if doc["signature"]:
            try:
                private_key.public_key().verify(doc["signature"], content, PSS, hashes.SHA256())
                signature_ok = True
            except InvalidSignature:
                signature_ok = False
        valid = hash_ok and signature_ok is not False
        integrity = "SHA-256 coincide" if hash_ok else "SHA-256 no coincide"
        signature = {None: "sin firma RSA", True: "firma RSA válida", False: "firma RSA inválida"}[signature_ok]
        result = f"{integrity} · {signature}"
        audit("verificar", doc_id, ("permitido" if valid else "fallido") + f" | {result}")
        return render_template("app.html", page="message", message=result), 200 if valid else 409

    @app.route("/users", methods=["GET", "POST"])
    def users():
        require_role("administrar_usuarios", "usuarios", "administrador")
        otp = uri = None
        username = request.form.get("username", "").strip().lower()
        if request.method == "POST":
            try:
                otp = add_user(username, request.form.get("password", ""), request.form.get("role", ""),
                               request.form.get("department", "").strip().lower())
            except ValueError as exc:
                flash(str(exc))
            else:
                audit("crear_usuario", username, "permitido")
                image = qrcode.make(
                    pyotp.TOTP(otp).provisioning_uri(username, issuer_name="SecureDocs Lite"),
                    image_factory=SvgPathImage,
                )
                buffer = io.BytesIO()
                image.save(buffer)
                uri = b64encode(buffer.getvalue()).decode()
        rows = db().execute("SELECT id,username,role,department FROM users ORDER BY username").fetchall()
        return render_template("app.html", page="users", users=rows, otp=otp, qr=uri, username=username)

    @app.post("/users/<int:user_id>")
    def update_user(user_id):
        require_role("administrar_usuarios", user_id, "administrador")
        if user_id == g.user["id"]:
            deny("actualizar_usuario", user_id)
        role = request.form.get("role", "")
        department = request.form.get("department", "").strip().lower()
        if role not in ROLES or not 1 <= len(department) <= 60:
            abort(400)
        updated = db().execute(
            "UPDATE users SET role=?,department=? WHERE id=?", (role, department, user_id),
        ).rowcount
        if not updated:
            abort(404)
        db().execute("DELETE FROM logins WHERE user=?", (user_id,))
        audit("actualizar_usuario", user_id, "permitido")
        flash("Cuenta actualizada.")
        return redirect(url_for("users"))

    @app.get("/audit")
    def audit_page():
        require_role("consultar_auditoria", "auditoría", "administrador")
        before = request.args.get("before", type=int)
        if before is None:
            entries = db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 101").fetchall()
        else:
            entries = db().execute("SELECT * FROM audit WHERE id<? ORDER BY id DESC LIMIT 101", (before,)).fetchall()
        return render_template("app.html", page="audit", entries=entries[:100], more=len(entries) > 100)

    return app
