# SecureDocs Lite

Aplicación académica de gestión documental. Usa NestJS y TypeScript en el backend, HTML renderizado con Nunjucks y PostgreSQL para datos persistentes. Usa únicamente cuentas y documentos ficticios.

## Identidad visual

El [logotipo](static/brand.png) es un sello de custodia con un escudo grabado y hojas en relieve. El sello y el [paisaje del acceso](static/andes.webp) se crearon con ImageGen integrado.

> Logo-brand asset for SecureDocs Lite: create one exceptional original heraldic seal icon, genuinely transparent background outside the mark. A sculpted midnight graphite shield with beveled double rim in satin rose copper, a central stack of three elegant ivory folded-corner document leaves embossed into the face, pressed copper linework depicting a precise guilloché security engraving contained within the shield. Institutional archival seal meets high-end cybersecurity, carefully crafted clear hierarchy and strong iconic silhouette, front-on orthographic, crisp symmetrical shape, restrained bevel highlights, dark plum enamel and brushed copper. The three sheets and shield remain clearly legible at 44 px. Center the shield with small even clear margins. No text, letters, numbers, isolated sparkles, background, drop shadow outside the seal, branding mockup, outer rounded square or decorative ribbons.

> Photorealistic-natural wide 16:9 web authentication background, inspired by the attached references only for their atmospheric mountain backdrop. Volcanic peaks and a dark glacial lake in the Ecuadorian Andes at blue hour, a muted lavender and copper horizon, layered mist, deep midnight ink foreground, subtly cinematic editorial photography. Open low-detail center for overlaid glass login card. No buildings, people, lettering, logos or UI.

## Acceso con Keycloak y QR

Abre **https://127.0.0.1:8443** para ir directamente al formulario de Keycloak. Introduce tu usuario y contraseña. En el primer acceso, Keycloak muestra un QR. Escanéalo con tu app autenticadora y confirma con su código de seis dígitos. En los accesos siguientes usa el código de la misma app.

Keycloak verifica contraseña y TOTP. SecureDocs conserva los roles, departamentos, accesos a documentos y auditoría. Cada alta desde **Usuarios** aprovisiona la identidad con el enrolamiento TOTP pendiente.

En **Usuarios**, pulsa **Editar** para cambiar el rol o departamento. El formulario ofrece departamentos sugeridos y permite escribir otros. **Revocar acceso** cierra todas las sesiones de la cuenta en SecureDocs y bloquea nuevos accesos hasta que pulses **Reactivar**. **Eliminar** retira la cuenta de la lista, limpia sus credenciales locales y quita los permisos que tenía concedidos. Se conserva la referencia histórica de sus documentos y firmas. Estas acciones administran el acceso a SecureDocs. La identidad federada se conserva en Keycloak.

### Arrancar Compose con Keycloak

Necesitas Docker Desktop con contenedores Linux, Docker Compose v2 y PowerShell. Para aprovisionar la consola de Keycloak desde el equipo, instala también Node.js 24. En un clon nuevo, genera tus propios secretos y crea el primer usuario con los comandos de esta sección.

Mantén las contraseñas y secretos del proyecto en `.env`. Para generar los que falten, ejecuta este bloque en PowerShell:

```powershell
$required = 'SECUREDOCS_DB_PASSWORD','KEYCLOAK_DB_PASSWORD','SECUREDOCS_OIDC_SECRET','SECUREDOCS_PROVISION_SECRET'
$config = if (Test-Path .env) { [IO.File]::ReadAllText((Resolve-Path .env)) } else { '' }
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
foreach ($name in $required) {
    if ($config -notmatch "(?m)^${name}=") {
        $bytes = New-Object byte[] 32
        $rng.GetBytes($bytes)
        $value = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
        $config += "`n$name=$value`n"
    }
}
$rng.Dispose()
if ($config -notmatch '(?m)^COMPOSE_FILE=') {
    $config += "`nCOMPOSE_PATH_SEPARATOR=,`nCOMPOSE_FILE=compose.yaml,compose.keycloak.yaml`n"
}
[IO.File]::WriteAllText((Join-Path (Get-Location) '.env'), $config)
Remove-Variable value,bytes,config -ErrorAction SilentlyContinue
docker compose -f compose.yaml -f compose.keycloak.yaml up --build --wait
```

Si la base ya tiene una cuenta local, vincúlala una vez con su contraseña actual. El comando conserva el ID local y pide configurar el autenticador en Keycloak. Para un proyecto nuevo omite `--link` para crear el primer administrador.

```powershell
$password = Read-Host "Contraseña de admin-demo" -AsSecureString
& {
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    [System.Net.NetworkCredential]::new('', $password).Password |
        docker compose -f compose.yaml -f compose.keycloak.yaml exec -T securedocs node dist/admin.js admin-demo --link
}
Remove-Variable password
```

El bloque deja Keycloak seleccionado en `.env` para que `docker compose up --wait` también arranque el proveedor de identidad. Usa `127.0.0.1` y define el puerto antes de importar un realm nuevo. Keycloak persiste en una base separada dentro del servicio PostgreSQL y queda accesible para el navegador mediante el prefijo HTTPS `/idp/`.

## Consola de administración de Keycloak

Con Keycloak configurado en `.env`, ejecuta una vez `node keycloak/provision-console.cjs` desde la raíz del proyecto. El comando reconstruye SecureDocs, reinicia Keycloak durante el aprovisionamiento y crea `keycloak-admin` con el rol `realm-admin` de `securedocs`. La contraseña generada queda en el archivo local `instance/acceso-keycloak.txt`.

Abre **https://127.0.0.1:8443/idp/admin/securedocs/console/** o entra a **Usuarios → Consola de Keycloak** desde SecureDocs. Si cambiaste `SECUREDOCS_PORT`, usa el enlace del archivo de acceso. En el primer inicio, escanea el QR con tu aplicación autenticadora e introduce el código de seis dígitos.

## Arrancar el modo local sin Keycloak

Necesitas Docker Desktop con el motor de contenedores Linux. En PowerShell, genera una contraseña para PostgreSQL la primera vez. Conserva el archivo `.env` mientras uses ese volumen.

```powershell
if (!(Test-Path .env)) {
    $keyBytes = New-Object byte[] 32
    $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
    $generator.GetBytes($keyBytes)
    $generator.Dispose()
    $dbPassword = [BitConverter]::ToString($keyBytes).Replace('-', '').ToLowerInvariant()
    Set-Content .env "SECUREDOCS_DB_PASSWORD=$dbPassword" -Encoding ASCII
    Remove-Variable dbPassword,keyBytes
}
docker compose -f compose.yaml up --build --wait
```

En una base vacía, crea la primera cuenta administradora. El comando lee la contraseña por la entrada estándar y muestra la clave TOTP para registrarla en tu autenticador.

```powershell
$adminPassword = Read-Host "Contraseña del administrador (12 caracteres o más)" -AsSecureString
& {
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    [System.Net.NetworkCredential]::new('', $adminPassword).Password |
        docker compose -f compose.yaml exec -T securedocs node dist/admin.js admin-demo
}
Remove-Variable adminPassword
```

Abre **https://127.0.0.1:8443**. Para comprobar el certificado local desde Windows:

```powershell
docker compose cp securedocs:/app/instance/localhost.crt ./securedocs-localhost.crt
curl.exe --cacert securedocs-localhost.crt https://127.0.0.1:8443/healthz
```

La aplicación publica el puerto solo en el bucle local. PostgreSQL se comunica por la red interna de Compose. Si el puerto está ocupado, cambia `SECUREDOCS_PORT` en `.env`. `docker compose down` detiene ambos servicios y conserva sus volúmenes.

## Actualizar desde la versión Flask/SQLite

Arranca Compose desde el mismo directorio y con el mismo proyecto de Compose que usó la versión anterior. El servicio reutiliza el volumen `securedocs_data`, que contiene SQLite, las claves AES/RSA y el certificado. El primer arranque importa usuarios, documentos, permisos y auditoría a PostgreSQL en una transacción. El archivo SQLite se abre en modo lectura. Las sesiones antiguas deben autenticarse nuevamente. Si la base anterior tiene un administrador, usa la misma cuenta y su TOTP.

La importación se registra una sola vez en `data_imports`. Si existen datos tanto en el archivo anterior como en la base PostgreSQL, el sistema detiene la importación para evitar sobrescrituras. Una instalación Flask ejecutada directamente en Windows tiene un directorio `instance/` independiente. Para migrarlo, copia el directorio completo al volumen de claves de una instalación vacía antes de iniciar el servicio. El archivo SQLite y las claves originales deben viajar juntos.

## Arquitectura y pruebas

- `src/http/` contiene controladores HTTPS, sesiones, CSRF y renderizado.
- `src/application/` contiene los casos de uso de cuentas y documentos.
- `src/domain/` contiene roles, clasificación y la política de acceso documental.
- `src/infrastructure/` conecta PostgreSQL, las migraciones y los servicios criptográficos.
- `migrations/` contiene los cambios SQL versionados.
- `views/` y `static/` contienen las páginas y estilos.
- Los archivos Python se conservan para reproducir la migración con datos de la versión anterior y ejecutar la suite de pruebas. El servicio Docker se ejecuta con Node.js.

Para verificar compilación localmente, usa Node.js 24 con `npm ci` y `npm run build`. Para P01–P11 y la migración, usa Python 3.10 o posterior y la instalación de Wireshark para Windows con TShark, Text2pcap y Mergecap.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$tshark = 'C:\Program Files\Wireshark\tshark.exe'
.\.venv\Scripts\python.exe -X utf8 pruebas_nest.py --tshark $tshark
```

La suite crea un proyecto Compose con nombre aleatorio y volúmenes de prueba, carga una base SQLite ficticia y valida los flujos por HTTPS contra NestJS. Usa un puerto TCP disponible y elimina sus contenedores y volúmenes al terminar. P10 registra los bytes TLS mediante un retransmisor local y Text2pcap genera cabeceras para su inspección en Wireshark.

Para verificar el QR y completar el flujo OIDC en un proyecto separado, ejecuta `.\.venv\Scripts\python.exe pruebas_keycloak.py`. La prueba crea una identidad ficticia, valida el QR, confirma TOTP, vuelve al área de administración y verifica el siguiente acceso.

- [Informe técnico y arquitectura](INFORME.md)
- [Matriz de pruebas](PRUEBAS.md)
- [Demostración y defensa](DEMOSTRACION.md)
- [Evidencias](evidencias/)
