"""End-to-end tests against isolated Docker Compose services."""
import argparse
import hashlib
import http.cookiejar
import io
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tarfile
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, HTTPCookieProcessor, HTTPSHandler, Request, build_opener

import pyotp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import create_app
from pruebas import ALTERED, CONTENT, capture_stream, csrf
from serve import tls_context


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Browser:
    def __init__(self, port, certificate):
        self.base = f"https://127.0.0.1:{port}"
        self.client = build_opener(
            HTTPSHandler(context=ssl.create_default_context(cafile=str(certificate))),
            HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect(),
        )

    def request(self, path, body=None, content_type=None, accept=None):
        headers = {"Content-Type": content_type} if content_type else {}
        if accept:
            headers["Accept"] = accept
        request = Request(self.base + path, data=body, headers=headers)
        try:
            response = self.client.open(request, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            return response.code, response.headers.get("Location"), response.read()

    def post(self, path, values, form=None, accept=None):
        token = csrf(self.request(form or path)[2])
        return self.request(path, urlencode({"csrf": token, **values}).encode(), accept=accept)

    def login(self, user, password, seed):
        assert self.post("/login", {"username": user, "password": password})[:2] == (302, "/mfa")
        assert self.post("/mfa", {"code": pyotp.TOTP(seed).now()})[:2] == (302, "/")

    def upload(self):
        return self.submit_file("/documents", "/", CONTENT, {"classification": "interno"})

    def submit_file(self, path, form, content, fields=None, accept=None):
        token = csrf(self.request(form)[2])
        boundary = secrets.token_hex(16)
        parts = [
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n{value}'.encode()
            for name, value in {"csrf": token, **(fields or {})}.items()
        ]
        parts.append(b'Content-Disposition: form-data; name="file"; filename="informe.txt"\r\n'
                     b'Content-Type: text/plain\r\n\r\n' + content)
        body = b"".join(f"--{boundary}\r\n".encode() + part + b"\r\n" for part in parts)
        return self.request(path, body + f"--{boundary}--\r\n".encode(),
                            f"multipart/form-data; boundary={boundary}", accept=accept)


def make_legacy(data, password):
    app = create_app({"DATA_DIR": data, "TESTING": True})
    result = app.test_cli_runner().invoke(args=["crear-admin", "admin-demo", "--password", password])
    assert result.exit_code == 0, result.output
    seed = re.search(r"[A-Z2-7]{32}", result.output).group()
    tls_context(data)
    document = secrets.token_hex(16)
    cipher = AESGCM((data / "storage.key").read_bytes())
    nonce = secrets.token_bytes(12)
    encrypted = cipher.encrypt(nonce, CONTENT, f"document:{document}".encode())
    key = serialization.load_pem_private_key((data / "rsa.pem").read_bytes(), None)
    signature = key.sign(CONTENT, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    with closing(sqlite3.connect(data / "securedocs.sqlite3")) as sql:
        sql.execute(
            "INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (document, "legado.txt", 1, "administracion", "confidencial", nonce, encrypted,
             hashlib.sha256(CONTENT).hexdigest(), signature, 1, datetime.now(timezone.utc).isoformat()),
        )
        sql.execute("INSERT INTO grants VALUES (?,1)", (document,))
        sql.commit()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for file in data.iterdir():
            archive.add(file, arcname=file.name)
    return seed, document, buffer.getvalue()


def run_suite(compose, data, port, password, seed, legacy_document, tshark, output, record):
    def sql(statement):
        return compose("exec", "-T", "postgres", "psql", "-U", "securedocs", "-d", "securedocs",
                       "-v", "ON_ERROR_STOP=1", "-Atq", "-c", statement, capture_output=True).stdout.decode().strip()

    def browser():
        return Browser(port, data / "localhost.crt")

    unauthenticated = browser()
    credentials = {"username": "admin-demo", "password": password}
    assert unauthenticated.post("/login", credentials)[:2] == (302, "/mfa")
    assert unauthenticated.request("/users")[0] == 403
    record("P01", "Contraseña válida: HTTP 302 a MFA; Usuarios protegido antes del TOTP.")
    assert unauthenticated.post("/login", {**credentials, "password": "incorrecta"})[0] == 401
    assert unauthenticated.request("/mfa")[:2] == (302, "/login")
    record("P02", "Contraseña incorrecta: HTTP 401 y sin desafío activo.")
    assert unauthenticated.post("/login", credentials)[1] == "/mfa"
    wrong = "999999" if pyotp.TOTP(seed).now() != "999999" else "888888"
    assert unauthenticated.post("/mfa", {"code": wrong})[0] == 401
    assert unauthenticated.request("/users")[0] == 403
    record("P03", "TOTP incorrecto: HTTP 401 y sesión sin autenticar.")
    admin = browser()
    admin.login("admin-demo", password, seed)
    legacy_url = "/documents/" + legacy_document
    assert admin.request(legacy_url + "/download")[2] == CONTENT
    assert "firma RSA válida".encode() in admin.post(legacy_url + "/verify", {}, legacy_url)[2]
    assert sql("SELECT count(*) FROM data_imports") == "1"
    record("M01", "SQLite → PostgreSQL: contraseña, TOTP, permiso, BLOB, firma RSA y auditoría conservados.")

    seeds = {}
    for name, role, department in (
        ("empleado-demo", "empleado", "operaciones"), ("gerente-demo", "gerente", "operaciones"),
        ("externo-demo", "empleado", "ventas"), ("colega-demo", "empleado", "operaciones"),
        ("tls-demo", "empleado", "operaciones"),
    ):
        response = admin.post("/users", {"username": name, "role": role, "department": department, "password": password})
        assert response[0] == 200 and b"data:image/svg+xml;base64," in response[2], response[0]
        seeds[name] = re.search(rb"<code>([A-Z2-7]{32})</code>", response[2]).group(1).decode()

    worker, manager, outsider, colleague = (browser() for _ in range(4))
    for client, name in zip((worker, manager, outsider, colleague), ("empleado-demo", "gerente-demo", "externo-demo", "colega-demo")):
        client.login(name, password, seeds[name])
    status, path, upload_body = worker.upload()
    assert status == 302 and path.startswith("/documents/"), (status, path, upload_body[:200])
    doc = path.split("/")[-1]
    assert re.fullmatch(r"[0-9a-f]{32}", doc)
    assert worker.request(path + "/download")[2] == CONTENT
    stored = sql(f"SELECT encode(ciphertext,'hex') FROM documents WHERE id='{doc}'")
    assert len(bytes.fromhex(stored)) == len(CONTENT) + 16 and CONTENT not in bytes.fromhex(stored)
    record("P04", "PostgreSQL guarda AES-GCM en bytea; la descarga autorizada recupera los bytes originales.")
    sql(f"UPDATE documents SET ciphertext=set_byte(ciphertext,0,get_byte(ciphertext,0)#1) WHERE id='{doc}'")
    assert worker.request(path + "/download")[0] == 409
    cipher = AESGCM((data / "storage.key").read_bytes())

    def replace(content):
        nonce = secrets.token_bytes(12)
        binary = cipher.encrypt(nonce, content, f"document:{doc}".encode())
        sql(f"UPDATE documents SET ciphertext=decode('{binary.hex()}','hex'),nonce=decode('{nonce.hex()}','hex') WHERE id='{doc}'")

    replace(ALTERED)
    response = worker.post(path + "/verify", {}, path)
    assert response[0] == 409 and b"SHA-256 no coincide" in response[2]
    replace(CONTENT)
    assert manager.request(path)[0] == 403
    sharing_page = worker.request(path)[2]
    assert b'<select name="username" required>' in sharing_page
    assert b'data-verification-modal' in sharing_page
    assert b'data-verification-copy' in sharing_page
    verify_path = path + "/verify"
    code, _, body = worker.submit_file(verify_path, path, ALTERED, accept="application/json")
    assert code == 409 and json.loads(body)["hashOk"] is False and json.loads(body)["signatureOk"] is None
    assert outsider.submit_file(verify_path, "/", CONTENT, accept="application/json")[0] == 403
    record("P05", f"Alteración directa rechazada por GCM; recifrado y copia alterada detectados por SHA-256. "
           f"Original {hashlib.sha256(CONTENT).hexdigest()}; alterado {hashlib.sha256(ALTERED).hexdigest()}.")
    unsigned = worker.post(path + "/verify", {}, path, accept="application/json")
    assert unsigned[0] == 200 and json.loads(unsigned[2])["signatureOk"] is None
    assert b'<option value="gerente-demo">' in sharing_page
    assert b'<option value="empleado-demo">' not in sharing_page
    assert b'<select name="username" required>' not in colleague.request(path)[2]
    assert worker.post(path + "/grant", {"username": "gerente-demo"}, path)[0] == 302
    assert b'<option value="gerente-demo">' not in worker.request(path)[2]
    assert manager.post(path + "/sign", {}, path)[0] == 302
    response = manager.post(path + "/verify", {}, path)
    assert response[0] == 200 and "firma RSA válida".encode() in response[2]
    result = manager.post(path + "/verify", {}, path, accept="application/json")
    assert result[0] == 200 and json.loads(result[2])["signatureOk"] is True
    code, _, body = manager.submit_file(verify_path, path, CONTENT, accept="application/json")
    assert code == 200 and json.loads(body)["hashOk"] is True and json.loads(body)["signatureOk"] is True
    assert sql(f"SELECT octet_length(signature) FROM documents WHERE id='{doc}'") == "384"
    record("P06", "Gerente asignado firma; original y copia validan la firma RSA-PSS de 384 B con HTTP 200.")
    code, _, body = manager.submit_file(verify_path, path, ALTERED, accept="application/json")
    assert code == 409 and json.loads(body)["hashOk"] is False and json.loads(body)["signatureOk"] is False
    assert worker.request(path + "/download")[2] == CONTENT
    replace(ALTERED)
    response = manager.post(path + "/verify", {}, path)
    assert response[0] == 409 and "firma RSA inválida".encode() in response[2]
    result = manager.post(path + "/verify", {}, path, accept="application/json")
    assert result[0] == 409 and json.loads(result[2])["signatureOk"] is False
    record("P07", "La copia editada y el texto alterado y recifrado invalidan la firma original: HTTP 409.")
    replace(CONTENT)
    assert worker.post(path + "/sign", {}, path)[0] == 403
    assert admin.request(path + "/download")[0] == 403
    assert manager.request("/audit")[0] == 403
    record("P08", "Empleado firma, administrador descarga sin acceso y gerente abre auditoría: HTTP 403.")
    assert colleague.request(path)[0] == 200 and outsider.request(path)[0] == 403
    assert b"informe.txt" not in outsider.request("/")[2]
    assert worker.post(path + "/grant", {"username": "externo-demo"}, path)[0] == 302
    assert outsider.request(path)[0] == 200
    outsider_id = sql("SELECT id FROM users WHERE username='externo-demo'")
    assert worker.post(f"{path}/grants/{outsider_id}/revoke", {}, path)[0] == 302
    assert outsider.request(path)[0] == 403
    accounts = admin.request("/users")[2]
    edit_form = f'edit-user-{outsider_id}'.encode()
    assert b'class="accounts-table"' in accounts
    assert b'<option value="administracion">Administraci' in accounts
    assert b'id="' + edit_form + b'"' not in accounts
    accounts = admin.request(f"/users?edit={outsider_id}")[2]
    assert accounts.count(b'form="' + edit_form + b'"') == 3
    assert b'<option value="ventas" selected>Ventas</option>' in accounts
    assert b'id="' + edit_form + b'" method="post"' in accounts
    access_url = f"/users/{outsider_id}/access"
    upload_status, owned_path, _ = outsider.upload()
    assert upload_status == 302 and owned_path.startswith("/documents/")
    assert outsider.post(owned_path + "/grant", {"username": "admin-demo"}, owned_path)[0] == 302
    assert worker.post(access_url + "/revoke", {}, "/")[0] == 403
    assert sql(f'SELECT count(*) FROM logins WHERE "user"={outsider_id}') != "0"
    assert admin.post(access_url + "/revoke", {}, "/users")[0] == 302
    assert sql(f"SELECT state FROM users WHERE id={outsider_id}") == "revoked"
    assert b'<option value="externo-demo">' not in worker.request(path)[2]
    assert worker.post(path + "/grant", {"username": "externo-demo"}, path)[0] == 400
    assert sql(f'SELECT count(*) FROM logins WHERE "user"={outsider_id}') == "0"
    assert outsider.post("/login", {"username": "externo-demo", "password": password})[0] == 401
    assert admin.post(access_url + "/reactivate", {}, "/users")[0] == 302
    assert outsider.post("/login", {"username": "externo-demo", "password": password})[:2] == (302, "/mfa")
    assert admin.post(f"/users/{outsider_id}", {"department": "__custom__", "customDepartment": "auditoria", "role": "gerente"}, "/users")[:2] == (302, "/users?result=updated")
    assert sql(f"SELECT department || ':' || role FROM users WHERE id={outsider_id}") == "auditoria:gerente"
    assert b"Sus documentos se conservan." in admin.request(f"/users?delete={outsider_id}")[2]
    assert admin.post(access_url + "/delete", {}, "/users")[0] == 302
    assert sql(f"SELECT state || ':' || password FROM users WHERE id={outsider_id}") == "deleted:"
    assert b"externo-demo" not in admin.request("/users")[2]
    assert admin.request(owned_path + "/download")[2] == CONTENT
    record("U01", "Edición bajo demanda, departamentos sugeridos, revocación, reactivación y eliminación verificadas.")
    upload_status, delete_path, _ = worker.upload()
    assert upload_status == 302 and delete_path.startswith("/documents/")
    delete_id = delete_path.rsplit("/", 1)[1]
    assert re.fullmatch(r"[0-9a-f]{32}", delete_id)
    assert worker.post(delete_path + "/grant", {"username": "gerente-demo"}, delete_path)[0] == 302
    assert (delete_path + "?delete=1").encode() in worker.request("/")[2]
    assert b'id="confirmar-eliminacion"' in worker.request(delete_path + "?delete=1")[2]
    assert worker.request(delete_path + "/download")[2] == CONTENT
    assert manager.post(delete_path + "/delete", {}, delete_path)[0] == 403
    assert worker.post(delete_path + "/delete", {}, delete_path + "?delete=1")[:2] == (302, "/?notice=deleted")
    assert delete_path.encode() not in worker.request("/")[2]
    assert manager.request(delete_path + "/download")[0] == 403
    assert sql(f"SELECT count(*) FROM documents WHERE id='{delete_id}'") == "0"
    assert sql(f"SELECT count(*) FROM grants WHERE document='{delete_id}'") == "0"
    assert sql(f"SELECT count(*) FROM audit WHERE action='eliminar_documento' AND resource='{delete_id}' AND result='permitido'") == "1"
    record("D01", "El propietario confirma y elimina el documento y sus permisos; el gerente no puede borrarlo.")
    record("P09", "Mismo departamento: 200. Otro departamento: 403 → 200 con permiso → 403 tras revocar.")
    assert admin.request("/audit")[0] == 200
    entries = sql(f"SELECT time,username,action,resource,result FROM audit WHERE resource='{doc}' AND action='descargar' ORDER BY id")
    assert "|empleado-demo|descargar|" + doc + "|permitido" in entries
    assert "|admin-demo|descargar|" + doc + "|denegado" in entries
    record("P11", "Auditoría PostgreSQL: " + " / ".join(entries.splitlines()))
    capture = data / "https.pcapng"
    relay_port, version, suite = capture_stream(data, capture, tshark, port, password, seeds["tls-demo"])

    def inspect(display_filter):
        return subprocess.check_output(
            [tshark, "-r", str(capture), "-d", f"tcp.port=={relay_port},tls",
             "-Y", display_filter, "-T", "fields", "-e", "frame.number", "-e", "_ws.col.Info"], encoding="utf-8",
        ).strip()

    handshake, encrypted, http = (inspect(filter_) for filter_ in ("tls.handshake", "tls.app_data", "http"))
    assert "Client Hello" in handshake and "Server Hello" in handshake and encrypted and not http
    assert password.encode() not in capture.read_bytes()
    shutil.copyfile(capture, output / "https-nest.pcapng")
    (output / "wireshark-nest.txt").write_text(
        f"Flujo TLS real con cabeceras reconstruidas por Text2pcap. Puerto {relay_port}.\n{version} / {suite}\n"
        f"Negociación\n{handshake}\n\nDatos cifrados\n{encrypted}\n\nHTTP\n0 tramas\n", encoding="utf-8",
    )
    record("P10", f"{version} / {suite}. Negociación y datos cifrados. Filtro HTTP: 0 tramas.")
    compose("up", "--force-recreate", "--no-deps", "--wait", "securedocs")
    assert worker.request(path + "/download")[2] == CONTENT
    assert sql("SELECT count(*) FROM data_imports") == "1"
    record("M02", "Tras recrear NestJS, se conservan certificado, sesión, documentos y marca de importación.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tshark", required=True)
    parser.add_argument("--salida", type=Path, default=Path("evidencias"))
    args = parser.parse_args()
    args.salida.mkdir(parents=True, exist_ok=True)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    project = "securedocs-pruebas-" + secrets.token_hex(4)
    env = {**os.environ, "SECUREDOCS_PORT": str(port), "SECUREDOCS_DB_PASSWORD": secrets.token_hex(32)}

    def compose(*command, **options):
        return subprocess.run(["docker", "compose", "-f", "compose.yaml", "-p", project, *command],
                              check=True, env=env, **options)

    results = []

    def record(test, result):
        line = f"{test} OK | {result}"
        print(line, flush=True)
        results.append(line)

    try:
        with tempfile.TemporaryDirectory(prefix="securedocs-nest-") as directory:
            data = Path(directory)
            password = secrets.token_urlsafe(24)
            seed, document, archive = make_legacy(data, password)
            compose("build", "securedocs")
            compose("run", "--rm", "--no-deps", "-T", "securedocs", "tar", "xf", "-", "-C", "/app/instance", input=archive)
            compose("up", "--wait")
            run_suite(compose, data, port, password, seed, document, args.tshark, args.salida, record)
            (args.salida / "resultados-nest.txt").write_text("\n".join(sorted(results)) + "\n", encoding="utf-8")
    finally:
        compose("down", "--volumes", "--remove-orphans")


if __name__ == "__main__":
    main()
