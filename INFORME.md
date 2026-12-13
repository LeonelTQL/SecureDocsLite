# Informe técnico de SecureDocs Lite

SecureDocs Lite usa NestJS y TypeScript en el servicio de aplicación y PostgreSQL en un servicio independiente. Se eligió NestJS para mantener rutas, casos de uso y dependencias explícitos, y PostgreSQL para aplicar restricciones, transacciones y migraciones SQL versionadas. El navegador recibe HTML renderizado con Nunjucks. El módulo criptográfico de Node.js implementa scrypt, AES-GCM, SHA-256 y RSA-PSS. OTPAuth valida el segundo factor y OpenSSL emite el certificado local.

Docker Compose publica HTTPS en el bucle local del anfitrión. Node se ejecuta como usuario sin privilegios del sistema. La red interna conecta NestJS con PostgreSQL y los volúmenes separan los datos relacionales del material criptográfico. El usuario de base de datos del laboratorio puede inicializar y migrar el esquema, una simplificación del entorno académico.

El despliegue con Keycloak añade un proveedor de identidad en la red interna. El navegador lo alcanza por el prefijo HTTPS `/idp/` para autenticar y configurar TOTP mediante QR. NestJS canjea el código de autorización con PKCE, valida la firma, el emisor, la audiencia y el nonce del ID token, y asocia su identificador `sub` a la cuenta local. Los fallos de contraseña y TOTP pertenecen a los eventos de Keycloak. SecureDocs registra el acceso federado, las decisiones documentales y las operaciones de auditoría. [Guía de proxy de Keycloak](https://www.keycloak.org/server/reverseproxy)

## Arquitectura

```mermaid
flowchart LR
    B[Navegador] <-->|HTTPS sobre TLS| F[Controladores NestJS]
    T[Autenticador TOTP] -->|Código de seis dígitos| B
    F <-->|OIDC y proxy HTTPS| I[Keycloak]
    I -->|Base de identidad| D
    F --> A[Casos de uso de cuentas y documentos]
    A --> P[Política de dominio RBAC y ABAC]
    A --> C[AES-GCM, SHA-256 y RSA-PSS]
    A -->|SQL parametrizado| D[(PostgreSQL)]
    C --> K[Claves locales en instance]
```

## Modelo de datos

```mermaid
erDiagram
    USUARIOS ||--o{ DOCUMENTOS : posee
    USUARIOS o|--o{ DOCUMENTOS : firma
    USUARIOS ||--o{ PERMISOS : recibe
    DOCUMENTOS ||--o{ PERMISOS : tiene
    USUARIOS ||--o{ SESIONES : inicia
    USUARIOS {
      int id PK
      string username UK
      string password
      string role
      string department
      blob otp_nonce
      blob otp_secret
      int last_step
    }
    DOCUMENTOS {
      string id PK
      string filename
      int owner FK
      string department
      string classification
      blob nonce
      blob ciphertext
      string digest
      blob signature
      int signer FK
      string created
    }
    PERMISOS {
      string document PK,FK
      int user PK,FK
    }
    SESIONES {
      string token PK
      int user FK
      string expires
    }
    AUDITORIA {
      int id PK
      string time
      string username
      string action
      string resource
      string result
    }
```

Auditoría guarda el nombre del actor como texto para conservar el contexto histórico y representar intentos con nombres que todavía no existen. Las fechas se guardan en UTC.

`schema_migrations` registra las versiones de SQL aplicadas. `data_imports` guarda la fecha y el origen de la importación histórica. Son tablas de operación y quedan fuera del diagrama funcional.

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
- **Migración histórica.** La aplicación abre SQLite en modo lectura y transfiere usuarios, documentos, permisos y auditoría en una transacción. Los formatos de scrypt, AES-GCM y RSA-PSS conservan compatibilidad con Flask y se reutiliza el material del volumen anterior. Las sesiones antiguas requieren autenticación nuevamente. Las identidades de PostgreSQL se ajustan después de importar.
- **Custodia y alcance.** Las claves viven en un volumen local separado. Su custodia depende de los permisos del anfitrión y del acceso a Docker. El operador de PostgreSQL puede leer metadatos y auditoría. El sistema utiliza auditoría operativa y aprovisionamiento TOTP asistido por el administrador. El sellado externo de eventos y la recuperación o rotación de factores quedan fuera del alcance.
