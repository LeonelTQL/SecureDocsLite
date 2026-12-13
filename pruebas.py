import argparse
import hashlib
import http.cookiejar
import io
import re
import secrets
import select
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, HTTPSHandler, build_opener

import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from werkzeug.serving import make_server

from app import create_app
from serve import tls_context


BASE = "https://localhost"
CONTENT = b"Informe ficticio: actividad del departamento de operaciones."
ALTERED = CONTENT + b" Texto alterado para la prueba."


def csrf(response):
    return re.search(rb'name="csrf" value="([^"]+)"', response).group(1).decode()


def get(client, path):
    return client.get(path, base_url=BASE)


def post(client, path, data, form=None):
    token = csrf(get(client, form or path).data)
    return client.post(path, base_url=BASE, data={"csrf": token, **data})


def login(client, username, password, secret):
    result = post(client, "/login", {"username": username, "password": password})
    assert result.status_code == 302 and result.location == "/mfa"
    result = post(client, "/mfa", {"code": pyotp.TOTP(secret).now()})
    assert result.status_code == 302 and result.location == "/"


def verify_application(app, data, record):
    password = secrets.token_urlsafe(24)
    admin = app.test_client()
    worker = app.test_client()
    manager = app.test_client()
    outsider = app.test_client()
    seed = app.test_cli_runner().invoke(args=["crear-admin", "admin-demo", "--password", password])
    assert seed.exit_code == 0, seed.output
    admin_secret = re.search(r"[A-Z2-7]{32}", seed.output).group()

    response = post(worker, "/login", {"username": "admin-demo", "password": password})
    assert response.status_code == 302 and response.location == "/mfa"
    assert get(worker, "/users").status_code == 403
    record("P01", "Credencial válida: HTTP 302 a /mfa; /users sin MFA: HTTP 403.")
    response = post(worker, "/login", {"username": "admin-demo", "password": "incorrecta"})
    assert response.status_code == 401 and get(worker, "/mfa").location == "/login"
    record("P02", "Contraseña incorrecta: HTTP 401; no se crea desafío TOTP.")
    response = post(worker, "/login", {"username": "admin-demo", "password": password})
    assert response.location == "/mfa"
    correct = pyotp.TOTP(admin_secret).now()
    wrong = "999999" if correct != "999999" else "888888"
    response = post(worker, "/mfa", {"code": wrong})
    assert response.status_code == 401 and get(worker, "/users").status_code == 403
    record("P03", "TOTP incorrecto: HTTP 401; /users: HTTP 403.")
    login(admin, "admin-demo", password, admin_secret)

    accounts = {}
    for name, role, department in (
        ("empleado-demo", "empleado", "operaciones"),
        ("gerente-demo", "gerente", "operaciones"),
        ("externo-demo", "empleado", "ventas"),
        ("tls-demo", "empleado", "operaciones"),
        ("colega-demo", "empleado", "operaciones"),
    ):
        response = post(admin, "/users", {
            "username": name, "password": password, "role": role, "department": department,
        })
        assert response.status_code == 200 and b"data:image/svg+xml;base64," in response.data
        accounts[name] = re.search(rb"<code>([A-Z2-7]{32})</code>", response.data).group(1).decode()

    login(worker, "empleado-demo", password, accounts["empleado-demo"])
    login(manager, "gerente-demo", password, accounts["gerente-demo"])
    login(outsider, "externo-demo", password, accounts["externo-demo"])
    colleague = app.test_client()
    login(colleague, "colega-demo", password, accounts["colega-demo"])
    uploaded = post(worker, "/documents", {
        "file": (io.BytesIO(CONTENT), "informe.txt"), "classification": "interno",
    }, "/")
    assert uploaded.status_code == 302 and uploaded.location.startswith("/documents/")
    doc = uploaded.location
    doc_id = doc.rsplit("/", 1)[1]
    assert get(worker, doc).status_code == 200
    assert get(colleague, doc).status_code == 200
    with closing(sqlite3.connect(data / "securedocs.sqlite3")) as db:
        db.row_factory = sqlite3.Row
        row = db.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        assert len(row["nonce"]) == 12 and len(row["ciphertext"]) == len(CONTENT) + 16
        assert CONTENT not in row["ciphertext"]
        assert CONTENT not in (data / "securedocs.sqlite3").read_bytes()
        persisted = create_app({"DATA_DIR": data, "TESTING": True})
        restarted_client = persisted.test_client()
        cookie = worker.get_cookie("session")
        restarted_client.set_cookie("session", cookie.value)
        assert get(restarted_client, doc + "/download").data == CONTENT
        download = get(worker, doc + "/download")
        assert download.status_code == 200 and download.data == CONTENT
        record("P04", f"AES-GCM: nonce={len(row['nonce'])} B, texto claro={len(CONTENT)} B, "
               f"BLOB={len(row['ciphertext'])} B; descarga HTTP 200, mismos bytes; SQLite sin el texto claro.")
        assert row["digest"] == hashlib.sha256(CONTENT).hexdigest()
        cipher = AESGCM((data / "storage.key").read_bytes())

        def replace_content(content):
            nonce = secrets.token_bytes(12)
            encrypted = cipher.encrypt(nonce, content, f"document:{doc_id}".encode())
            db.execute("UPDATE documents SET nonce=?,ciphertext=? WHERE id=?", (nonce, encrypted, doc_id))
            db.commit()

        corrupted = bytes([row["ciphertext"][0] ^ 1]) + row["ciphertext"][1:]
        db.execute("UPDATE documents SET ciphertext=? WHERE id=?", (corrupted, doc_id))
        db.commit()
        assert get(worker, doc + "/download").status_code == 409
        replace_content(ALTERED)
        response = post(worker, doc + "/verify", {}, doc)
        assert response.status_code == 409 and b"SHA-256 no coincide" in response.data
        record("P05", f"Byte de BLOB cambiado: AES-GCM rechaza. Alteración recifrada: HTTP 409. "
               f"SHA-256 original={row['digest']}, alterado={hashlib.sha256(ALTERED).hexdigest()}.")
        replace_content(CONTENT)
        assert get(manager, doc).status_code == 403
        assert post(worker, doc + "/grant", {"username": "gerente-demo"}, doc).status_code == 302
        assert post(manager, doc + "/sign", {}, doc).status_code == 302
        signed = db.execute("SELECT signature FROM documents WHERE id=?", (doc_id,)).fetchone()
        assert signed["signature"] and len(signed["signature"]) == 384
        response = post(manager, doc + "/verify", {}, doc)
        assert response.status_code == 200 and "firma RSA válida".encode() in response.data
        record("P06", "Gerente asignado firma; verificación HTTP 200, firma RSA-PSS de 384 B.")
        replace_content(ALTERED)
        response = post(manager, doc + "/verify", {}, doc)
        assert response.status_code == 409 and "firma RSA inválida".encode() in response.data
        record("P07", "Contenido alterado con la firma original: HTTP 409, firma RSA inválida.")
        replace_content(CONTENT)
        assert post(worker, doc + "/sign", {}, doc).status_code == 403
        assert get(admin, doc + "/download").status_code == 403
        assert get(manager, "/audit").status_code == 403
        record("P08", "Empleado intenta firmar, administrador sin permiso intenta descargar y gerente "
               "intenta consultar auditoría: HTTP 403 en los tres casos.")
        assert get(outsider, doc).status_code == 403
        assert b"informe.txt" not in get(outsider, "/").data
        assert post(worker, doc + "/grant", {"username": "externo-demo"}, doc).status_code == 302
        assert get(outsider, doc).status_code == 200
        outside_id = db.execute("SELECT id FROM users WHERE username='externo-demo'").fetchone()["id"]
        assert post(worker, f"{doc}/grants/{outside_id}/revoke", {}, doc).status_code == 302
        assert get(outsider, doc).status_code == 403
        record("P09", "Mismo departamento: HTTP 200. Otro departamento: 403, 200 con permiso "
               "explícito, 403 tras revocarlo. El listado filtra el documento denegado.")
        audit_page = get(admin, "/audit")
        assert audit_page.status_code == 200 and doc_id.encode() in audit_page.data
        for actor, result in (("empleado-demo", "permitido"), ("admin-demo", "denegado")):
            entry = db.execute(
                "SELECT time, username, action, resource, result FROM audit "
                "WHERE username=? AND action='descargar' AND resource=? AND result=?",
                (actor, doc_id, result),
            ).fetchone()
            assert entry and entry["time"]
            record("P11", " | ".join(entry))

    return password, accounts["tls-demo"]


def exercise_https(data, port, password, otp):
    context = ssl.create_default_context(cafile=str(data / "localhost.crt"))
    with context.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5),
                             server_hostname="localhost") as connection:
        negotiated = connection.version()
        cipher = connection.cipher()[0]
    client = build_opener(HTTPSHandler(context=context), HTTPCookieProcessor(http.cookiejar.CookieJar()))
    base_url = f"https://127.0.0.1:{port}"
    with client.open(base_url + "/login", timeout=5) as response:
        csrf_token = csrf(response.read())
    payload = urlencode({"csrf": csrf_token, "username": "tls-demo", "password": password}).encode()
    with client.open(base_url + "/login", payload, timeout=5) as response:
        assert response.geturl().endswith("/mfa")
        csrf_token = csrf(response.read())
    payload = urlencode({"csrf": csrf_token, "code": pyotp.TOTP(otp).now()}).encode()
    with client.open(base_url + "/mfa", payload, timeout=5) as response:
        assert b"Documentos disponibles" in response.read()
    return negotiated, cipher


def capture_stream(data, capture, tshark, server_port, password, otp):
    """Record real TLS bytes at the socket boundary and import them into Wireshark."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    finished = threading.Event()
    traces = []

    def relay():
        with listener:
            while not finished.is_set():
                try:
                    downstream, endpoint = listener.accept()
                except TimeoutError:
                    continue
                with downstream, socket.create_connection(("127.0.0.1", server_port), timeout=5) as upstream:
                    chunks = []
                    traces.append((endpoint[1], chunks))
                    while True:
                        ready, _, _ = select.select([downstream, upstream], [], [], 5)
                        if not ready:
                            raise TimeoutError("El retransmisor TLS no recibió datos.")
                        for source in ready:
                            try:
                                payload = source.recv(32768)
                                if not payload:
                                    break
                                from_client = source is downstream
                                (upstream if from_client else downstream).sendall(payload)
                            except ConnectionError:
                                break
                            chunks.append(("O" if from_client else "I", payload))
                        else:
                            continue
                        break

    worker = threading.Thread(target=relay)
    worker.start()
    try:
        negotiated, cipher = exercise_https(data, port, password, otp)
    finally:
        finished.set()
        worker.join()
    assert len(traces) >= 5 and all(chunks for _, chunks in traces)
    text2pcap = Path(tshark).with_name("text2pcap.exe")
    mergecap = Path(tshark).with_name("mergecap.exe")
    parts = []
    for source_port, chunks in traces:
        dump = data / f"{source_port}.hex"
        with dump.open("w", encoding="ascii") as stream:
            for direction, payload in chunks:
                stream.write(f"{direction}\n")
                for offset in range(0, len(payload), 16):
                    stream.write(f"{offset:06x} {payload[offset:offset + 16].hex(' ')}\n")
                stream.write("\n")
        part = data / f"{source_port}.pcapng"
        subprocess.run(
            [text2pcap, "-q", "-D", "-T", f"{source_port},{port}",
             "-N", "Flujo TLS real; cabeceras TCP reconstruidas", str(dump), str(part)],
            check=True, capture_output=True,
        )
        parts.append(str(part))
    subprocess.run([mergecap, "-a", "-w", str(capture), *parts], check=True, capture_output=True)
    return port, negotiated, cipher


def verify_tls(app, data, output, tshark, interface, password, otp, record):
    capture = data / "https.pcapng"
    server = make_server("127.0.0.1", 0, app, ssl_context=tls_context(data))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    errors = b""
    method = "Captura de paquetes de bucle local con Npcap."
    try:
        if interface is None:
            port, negotiated, cipher = capture_stream(data, capture, tshark, port, password, otp)
            method = ("Bytes TLS reales registrados por un retransmisor local. "
                      "Text2pcap reconstruyó las cabeceras Ethernet/IP/TCP para el análisis.")
        else:
            negotiated, cipher, errors = capture_interface(data, capture, tshark, interface, port, password, otp)
    finally:
        server.shutdown()
        thread.join()
        server.server_close()

    def inspect(display_filter):
        command = [
            tshark, "-r", str(capture), "-d", f"tcp.port=={port},tls",
            "-Y", display_filter, "-T", "fields", "-e", "frame.number", "-e", "_ws.col.Info",
        ]
        return subprocess.check_output(command, text=True, encoding="utf-8").strip()

    handshake = inspect("tls.handshake")
    encrypted = inspect("tls.app_data")
    clear_http = inspect("http")
    assert "Client Hello" in handshake and "Server Hello" in handshake and encrypted and not clear_http, (
        f"Captura: {capture.stat().st_size} B; TShark: {errors.decode(errors='replace')}; "
        f"handshake={handshake!r}, datos={encrypted!r}, HTTP={clear_http!r}"
    )
    raw = capture.read_bytes()
    assert password.encode() not in raw and b"POST /login" not in raw and b"Documentos disponibles" not in raw
    shutil.copyfile(capture, output / capture.name)
    (output / "wireshark.txt").write_text(
        f"{method}\nPuerto: {port}\nDecode As: tcp.port=={port},tls\n"
        f"Negociación: {negotiated} / {cipher}\n\n"
        f"tls.handshake (trama, descripción)\n{handshake}\n\n"
        f"tls.app_data (trama, descripción)\n{encrypted}\n\nhttp\n0 tramas\n",
        encoding="utf-8",
    )
    record("P10", f"Inicio de sesión y MFA reales sobre {negotiated}, {cipher}. "
           f"Wireshark/TShark: {len(handshake.splitlines())} tramas de negociación, "
           f"{len(encrypted.splitlines())} con datos cifrados, 0 HTTP en claro. Ver https.pcapng y wireshark.txt.")


def capture_interface(data, capture, tshark, interface, port, password, otp):
    with subprocess.Popen(
        [tshark, "-i", interface, "-B", "1", "-f", f"tcp port {port}",
         "-a", "duration:10", "-w", str(capture)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as trace:
        deadline = time.monotonic() + 8
        while not capture.exists() and time.monotonic() < deadline and trace.poll() is None:
            time.sleep(0.1)
        if not capture.exists() or trace.poll() is not None:
            _, errors = trace.communicate(timeout=12)
            raise RuntimeError(errors.decode(errors="replace"))
        time.sleep(0.5)
        negotiated, cipher = exercise_https(data, port, password, otp)
        _, errors = trace.communicate(timeout=12)
        assert trace.returncode == 0, errors.decode(errors="replace")
        return negotiated, cipher, errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tshark", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--interfaz")
    mode.add_argument("--flujo", action="store_true")
    parser.add_argument("--salida", type=Path, default=Path("evidencias"))
    args = parser.parse_args()
    args.salida.mkdir(parents=True, exist_ok=True)
    results = []

    def record(test, outcome):
        line = f"{test} OK | {outcome}"
        print(line, flush=True)
        results.append(line)

    with tempfile.TemporaryDirectory(prefix="securedocs-pruebas-") as directory:
        data = Path(directory)
        app = create_app({"DATA_DIR": data, "TESTING": True})
        password, otp = verify_application(app, data, record)
        verify_tls(app, data, args.salida, args.tshark, args.interfaz, password, otp, record)
    (args.salida / "resultados.txt").write_text(
        "\n".join(sorted(results)) + "\n", encoding="utf-8",
    )


if __name__ == "__main__":
    main()
