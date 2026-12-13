# Demostración y defensa individual

1. Ejecuta `docker compose -f compose.yaml -f compose.keycloak.yaml up --build --wait` y muestra NestJS, PostgreSQL y Keycloak saludables. Abre SecureDocs por HTTPS para entrar directamente al formulario y usa el código de tu autenticador. Crea las cuentas ficticias desde **Usuarios** y muestra el QR que Keycloak presenta en el primer acceso de una de ellas.
2. Entra como la empleada de Operaciones. Carga un TXT ficticio como interno, abre el detalle y descárgalo. Muestra propietario, departamento, clasificación y SHA-256.
3. Copia la URL del detalle. Intenta abrirla como empleada de Ventas y como administrador sin permiso. Desde la cuenta propietaria, concede permiso a la empleada de Ventas y al gerente. Comprueba que ambas cuentas pueden consultar. Revoca el permiso de Ventas y confirma que vuelve a recibir HTTP 403.
4. Entra como gerente, firma y ejecuta **Verificar integridad y firma**. Abre el resultado P07 para mostrar qué ocurre si se modifican los bytes después de firmar.
5. Vuelve a Auditoría con el administrador. Localiza una descarga permitida y una denegada. Identifica actor, hora UTC, recurso y resultado.
6. Abre `evidencias/https-nest.pcapng` en Wireshark. Localiza Client Hello, Server Hello y Application Data. Aplica el filtro `http` y contrasta el resultado con el análisis técnico adjunto.

Cada integrante debe poder explicar por qué una contraseña válida deja la sesión pendiente, cómo se evita reutilizar un intervalo TOTP, qué condición ABAC usa el backend, qué comprueban la etiqueta GCM, el hash y la firma, dónde residen las claves y qué puede observarse en un flujo TLS. La presentación y la defensa se realizan en vivo por el equipo.
