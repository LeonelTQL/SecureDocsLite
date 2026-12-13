# Informe técnico de SecureDocs Lite

SecureDocs Lite usa NestJS y TypeScript en el servicio de aplicación y PostgreSQL en un servicio independiente. Se eligió NestJS para mantener rutas, casos de uso y dependencias explícitos, y PostgreSQL para aplicar restricciones, transacciones y migraciones SQL versionadas. El navegador recibe HTML renderizado con Nunjucks. El módulo criptográfico de Node.js implementa scrypt, AES-GCM, SHA-256 y RSA-PSS. OTPAuth valida el segundo factor y OpenSSL emite el certificado local.

Docker Compose publica HTTPS en el bucle local del anfitrión. Node se ejecuta como usuario sin privilegios del sistema. La red interna conecta NestJS con PostgreSQL y los volúmenes separan los datos relacionales del material criptográfico. El usuario de base de datos del laboratorio puede inicializar y migrar el esquema, una simplificación del entorno académico.

El despliegue con Keycloak añade un proveedor de identidad en la red interna. El navegador lo alcanza por el prefijo HTTPS `/idp/` para autenticar y configurar TOTP mediante QR. NestJS canjea el código de autorización con PKCE, valida la firma, el emisor, la audiencia y el nonce del ID token, y asocia su identificador `sub` a la cuenta local. Los fallos de contraseña y TOTP pertenecen a los eventos de Keycloak. SecureDocs registra el acceso federado, las decisiones documentales y las operaciones de auditoría. [Guía de proxy de Keycloak](https://www.keycloak.org/server/reverseproxy)

## Arquitectura

```mermaid
flowchart LR
    B[Navegador] <-->|HTTPS sobre TLS| F[Controladores NestJS]
    T[Autenticador TOTP] -->|Código de seis dígitos| B
    F <-->|OIDC con PKCE y proxy /idp/| I["Keycloak<br/>Identidad TOTP y consola del realm"]
    I -->|Base de identidad separada| D
    F --> A["Casos de uso de cuentas y documentos<br/>Gestión de acceso y verificación de copias"]
    A --> P[Política de dominio RBAC y ABAC]
    A --> C["AES-256-GCM, SHA-256 y RSA-PSS"]
    A -->|SQL parametrizado y auditoría| D[(PostgreSQL)]
    C --> K["Claves locales<br/>Volumen /app/instance"]
```

Docker Compose ejecuta NestJS, Keycloak y PostgreSQL en contenedores. El portal publica HTTPS en el bucle local y habilita la consola del realm `securedocs` por el mismo proxy. Los roles y permisos documentales se comprueban en NestJS. La verificación de una copia pasa por esa misma política y contrasta los bytes recibidos con el hash y la firma registrados. La copia se descarta tras la comprobación.

## Modelo de datos

```mermaid
erDiagram
    USUARIOS ||--o{ DOCUMENTOS : posee
    USUARIOS o|--o{ DOCUMENTOS : firma
    USUARIOS ||--o{ PERMISOS : recibe
    DOCUMENTOS ||--o{ PERMISOS : autoriza
    USUARIOS ||--o{ SESIONES : inicia
    USUARIOS {
      int id PK
        text username UK
        text password "hash scrypt en modo local"
        text role
        text department
        bytea otp_nonce
        bytea otp_secret "secreto cifrado del modo local"
        bigint last_step
        text oidc_subject UK "sub de Keycloak, opcional"
        text state "active, revoked o deleted"
    }
    DOCUMENTOS {
        text id PK
        text filename
      int owner FK
        text department
        text classification
        bytea nonce
        bytea ciphertext
        text digest "SHA-256"
        bytea signature "RSA-PSS, opcional"
        int signer FK "opcional"
        timestamptz created
    }
    PERMISOS {
        text document PK,FK
      int user PK,FK
    }
    SESIONES {
        text token PK "hash del token"
      int user FK
        timestamptz expires
    }
    AUDITORIA {
      int id PK
        timestamptz time
        text username
        text action
        text resource
        text result
    }
```

Las entidades corresponden a las tablas `users`, `documents`, `grants`, `logins` y `audit`. La revocación o eliminación de una cuenta cierra sus sesiones. La eliminación conserva la fila histórica y sus referencias en documentos y firmas. Al borrar un documento, PostgreSQL elimina en cascada sus permisos. El portal registra la comparación de copias como `verificar_copia` en auditoría.

Auditoría guarda el nombre del actor como texto para conservar el contexto histórico y representar intentos con nombres que todavía no existen. Las fechas se guardan en UTC y se muestran en el portal en columnas de fecha y hora de Ecuador continental (UTC−5).

`schema_migrations` registra los cambios de esquema aplicados en PostgreSQL. Es una tabla operativa y queda fuera del diagrama funcional.

## Roles y regla de acceso

| Operación | Administrador | Gerente | Empleado |
|---|---|---|---|
| Crear cuentas y cambiar roles/departamentos de otras cuentas | Sí | — | — |
| Consultar auditoría | Sí | — | — |
| Cargar TXT UTF-8 | — | — | Sí |
| Consultar, descargar o verificar | Con permiso explícito | Con permiso explícito | Documento propio o interno del mismo departamento, o con permiso explícito |
| Firmar | — | Con permiso explícito | — |
| Conceder y revocar permisos | — | — | Sobre sus propios documentos accesibles |

El backend compara el departamento actual de la cuenta con el departamento almacenado al crear el documento. Para un empleado, una coincidencia habilita documentos internos del departamento y sus propios documentos confidenciales. Un permiso explícito habilita el acceso entre departamentos y se usa para asignar documentos al gerente. El listado, el detalle, la descarga y la verificación consultan la misma política. La firma exige además el rol de gerente.

## Decisiones, dificultades y límites

- **Autenticación.** La contraseña abre un desafío de tres minutos. Una actualización condicional de PostgreSQL consume el intervalo TOTP una sola vez. Los fallos tienen límite por cuenta. La sesión dura 30 minutos, usa una cookie segura y puede revocarse en el servidor. PostgreSQL guarda un hash del token de sesión. Los formularios POST requieren un token CSRF.
- **Archivos.** Se aceptan TXT UTF-8 de hasta 5 MiB. Cada carga guarda un BLOB AES-256-GCM, un nonce aleatorio de 12 bytes y el SHA-256 del original. El identificador del documento se autentica como dato asociado. La descarga exige etiqueta GCM válida y coincidencia del hash. Para demostrar SHA-256 por separado, la prueba vuelve a cifrar un contenido alterado en una base temporal y conserva el hash anterior. También comprueba el rechazo de un BLOB modificado directamente.
- **Firma.** RSA de 3072 bits con PSS y SHA-256 firma los bytes del documento. La comprobación usa la clave pública y reporta hash y firma por separado. La clave pertenece al servicio y la auditoría registra qué gerente solicitó la firma. El diseño usa una clave institucional de demostración sin certificación de identidad ni sellado de tiempo.
- **HTTPS.** Compose publica el servicio en el bucle local. El certificado autofirmado incluye `localhost` y `127.0.0.1` y permite TLS 1.2 o posterior. El cliente de prueba confía en ese certificado. Tras el error de búfer de Npcap, un retransmisor local registró los bytes TLS del inicio de sesión y TOTP reales. Text2pcap añadió cabeceras Ethernet/IP/TCP reconstruidas. TShark identificó la negociación y los datos cifrados.
- **Persistencia.** PostgreSQL mantiene las relaciones entre usuarios, documentos y permisos. Los datos y las claves criptográficas se conservan en volúmenes de Docker al recrear el contenedor web.
- **Custodia y alcance.** Las claves viven en un volumen local separado. Su custodia depende de los permisos del anfitrión y del acceso a Docker. El operador de PostgreSQL puede leer metadatos y auditoría. El sistema utiliza auditoría operativa y aprovisionamiento TOTP asistido por el administrador. El sellado externo de eventos y la recuperación o rotación de factores quedan fuera del alcance.
