"""Verifica QR y OIDC en HTTPS sin mostrar credenciales ni guardar el código QR."""
import argparse
import base64
import http.cookiejar
import os
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urljoin
from urllib.request import HTTPCookieProcessor, HTTPSHandler, build_opener

import pyotp


class Page(HTMLParser):
    def __init__(self, url, content):
        super().__init__()
        self.url = url
        self.content = content
        self.nodes = {}
        self.feed(content)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.nodes[attrs["id"]] = attrs

    def action(self, identity, attribute):
        assert identity in self.nodes, f"Falta el elemento esperado: {identity}"
        return urljoin(self.url, self.nodes[identity][attribute])


def browser(base, cert):
    jar = http.cookiejar.CookieJar()
    client = build_opener(
        HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))), HTTPCookieProcessor(jar),
    )

    def visit(path, values=None):
        target = urljoin(base, path)
        assert target.startswith(base + "/")
        data = None if values is None else urlencode(values).encode()
        with client.open(target, data, timeout=15) as response:
            return Page(response.geturl(), response.read().decode())

    return visit


def enter(visit, username, password):
    login = visit("/login")
    assert "/idp/realms/securedocs/" in login.url
    return visit(login.action("kc-form-login", "action"), {"username": username, "password": password})


def check_qr(page):
    qr = page.nodes.get("kc-totp-secret-qr-code", {}).get("src", "")
    assert qr.startswith("data:image/png;base64,") and base64.b64decode(qr.split(",", 1)[1]).startswith(b"\x89PNG")


def check_enrollment(visit, username, password):
    qr = enter(visit, username, password)
    check_qr(qr)
    manual = visit(qr.action("mode-manual", "href"))
    hidden = manual.nodes["totpSecret"]["value"]
    encoded = re.search(r'<span id="kc-totp-secret-key">([^<]+)</span>', manual.content)
    assert encoded, "Keycloak no muestra la clave manual de prueba."
    secret = "".join(encoded.group(1).split())
    result = visit(manual.action("kc-totp-settings-form", "action"), {
        "totp": pyotp.TOTP(secret).now(), "totpSecret": hidden, "mode": "manual", "userLabel": "Prueba aislada",
    })
    assert result.url.endswith("/") and "Documentos disponibles" in result.content
    users = visit("/users")
    assert "Crear usuario" in users.content
    assert "Configurar TOTP para" not in users.content
    return secret


def isolated(compose, env, base, data):
    def run(*args, **options):
        return subprocess.run([*compose, *args], check=True, env=env, **options)

    run("up", "--build", "--wait", "--wait-timeout", "180")
    password = secrets.token_hex(20)
    run("exec", "-T", "securedocs", "node", "dist/admin.js", "mfa-demo", input=(password + "\n").encode())
    cert = data / "localhost.crt"
    run("cp", "securedocs:/app/instance/localhost.crt", str(cert))
    visit = browser(base, cert)
    secret = check_enrollment(visit, "mfa-demo", password)
    print("QR PNG generado; confirmación TOTP, retorno OIDC y rol administrador verificados.")
    second = browser(base, cert)
    otp = enter(second, "mfa-demo", password)
    assert "kc-totp-secret-qr-code" not in otp.nodes and "otp" in otp.nodes
    wait = 31 - int(time.time()) % 30
    time.sleep(wait)
    result = second(otp.action("kc-otp-login-form", "action"), {"otp": pyotp.TOTP(secret).now()})
    assert "Documentos disponibles" in result.content
    print("El siguiente acceso solicita el código del mismo autenticador.")


def live(compose, data, credentials):
    cert = data / "localhost.crt"
    subprocess.run([*compose, "cp", "securedocs:/app/instance/localhost.crt", str(cert)], check=True)
    values = dict(line.split(": ", 1) for line in credentials.read_text(encoding="utf-8-sig").splitlines() if ": " in line)
    visit = browser(values["URL"], cert)
    qr = enter(visit, values["Usuario"], values["Contraseña"])
    check_qr(qr)
    print("QR del administrador disponible en el navegador. Su vínculo con el autenticador sigue pendiente.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--solo-qr", type=Path)
    args = parser.parse_args()
    compose = ["docker", "compose", "-f", "compose.yaml", "-f", "compose.keycloak.yaml"]
    with tempfile.TemporaryDirectory(prefix="securedocs-keycloak-") as directory:
        data = Path(directory)
        try:
            if args.solo_qr:
                return live(compose, data, args.solo_qr)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            env = {**os.environ, "SECUREDOCS_PORT": str(port)}
            for name in ("SECUREDOCS_DB_PASSWORD", "SECUREDOCS_OIDC_SECRET", "SECUREDOCS_PROVISION_SECRET", "KEYCLOAK_DB_PASSWORD"):
                env[name] = secrets.token_hex(32)
            compose.extend(["-p", "securedocs-oidc-pruebas-" + secrets.token_hex(4)])
            try:
                isolated(compose, env, f"https://127.0.0.1:{port}", data)
            finally:
                subprocess.run([*compose, "down", "--volumes"], env=env, check=True)
        except HTTPError as error:
            raise SystemExit(f"El servidor respondió HTTP {error.code}.") from None


if __name__ == "__main__":
    main()
