# Práctica 4
Angel Yader Paniagua Mora

---

## Parte C: Investigación

### 1. ¿Qué es una sal (*salt*) en el hash de contraseñas y qué ataque evita?

Una sal (*salt*) es un valor aleatorio único que se genera para cada contraseña y se combina con ella antes de calcular el hash, almacenándose luego junto al resultado para poder verificarla en futuros inicios de sesión. Su objetivo principal es evitar ataques con tablas precalculadas (*rainbow tables*) y ataques masivos por fuerza bruta sobre múltiples cuentas a la vez, ya que dos usuarios que elijan la misma contraseña terminan con hashes completamente distintos en la base de datos. En el caso de PBKDF2-HMAC-SHA256, la guía actual de OWASP recomienda usar al menos **600 000 iteraciones** (y preferir algoritmos *memory-hard* como Argon2id cuando no existan restricciones normativas como FIPS-140). Nuestro valor actual de 100 000 iteraciones resulta adecuado para pruebas rápidas en un entorno académico, pero en producción quedaría corto frente al mínimo recomendado hoy (seis veces por debajo), por lo que convendría subirlo al menos a 600 000 o migrar a Argon2id midiendo la latencia de login.

- **Fuente:** OWASP Cheat Sheet Series — [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

---

### 2. Comparación entre JWT y sesión con cookie

El **JWT** tiene como ventaja principal ser *stateless* (sin estado en el servidor): la identidad y los roles viajan firmados en el propio token, lo que evita consultar un almacén de sesiones en cada petición y facilita escalar el API o compartirlo entre múltiples clientes y servicios. Su principal riesgo es la revocación tardía —si un token se filtra o se roba (por ejemplo mediante XSS cuando se guarda en `localStorage`), sigue siendo válido hasta que expira a menos que se implemente una lista de revocación o tokens de vida muy corta con *refresh tokens*. Por su parte, una **sesión con cookie** permite invalidar el acceso de forma inmediata desde el servidor con solo eliminar la sesión y, si se configura con `HttpOnly` y `Secure`, queda protegida frente a lectura directa desde JavaScript. Sin embargo, su riesgo principal es la exposición a ataques CSRF si no se refuerza con `SameSite` y tokens anti-CSRF, además de exigir un almacén compartido (como Redis o base de datos) cuando existen varias instancias del servidor.

- **Fuentes:** IETF — [RFC 7519: JSON Web Token (JWT)](https://datatracker.ietf.org/doc/html/rfc7519) y MDN Web Docs — [Using HTTP cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies)

---

### 3. ¿Qué es un *claim*, cuáles lleva nuestro token y por qué nunca debe incluir contraseñas ni hashes?

Un *claim* es una afirmación en formato clave-valor dentro del *payload* de un JWT que describe atributos del usuario autenticado o metadatos del propio token. En `API/Seguridad/GeneradorTokenJwt.cs`, nuestro token incluye cuatro claims de identidad —`ClaimTypes.NameIdentifier` (Id del usuario), `ClaimTypes.Name` (Nombre), `ClaimTypes.Email` (Correo) y `ClaimTypes.Role` (Rol que luego evalúa `[Authorize(Roles = ...)]`)— junto con los claims estándar `iss` (emisor), `aud` (audiencia) y `exp` (fecha de expiración). Nunca debe colocarse una contraseña ni su hash dentro del token porque un JWT firmado (JWS) solo codifica el *payload* en Base64Url para garantizar integridad, no confidencialidad: cualquier persona que intercepte el token o lo lea en el cliente puede decodificarlo trivialmente sin conocer la clave secreta y, en el caso de un hash, lanzar ataques de fuerza bruta *offline*.

- **Fuentes:** IETF — [RFC 7519, Section 4: JWT Claims](https://datatracker.ietf.org/doc/html/rfc7519#section-4) y Microsoft Learn — [Claims-based authorization in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/authorization/claims)

---

### 4. Diferencia entre `401` y `403` con ejemplo concreto del API

El código **401 Unauthorized** indica un problema de autenticación: el cliente no envió credenciales o estas son inválidas, por lo que el API no logra identificar quién hace la solicitud. En contraste, **403 Forbidden** indica un problema de autorización: el servidor ya validó la identidad del usuario, pero sus permisos o roles no le permiten ejecutar la acción solicitada. Esto se observa directamente en las evidencias de la Parte B sobre `PUT /api/clientes/1`, restringido a los roles `Admin` y `Supervisor`: al enviar la petición sin encabezado `Authorization`, el API devolvió **401 Unauthorized** (`docs/evidencia/put-clientes-sin-token-401.png`); al enviarla con un token válido de `agente@soporte.local`, el API reconoció al usuario pero rechazó el acceso con **403 Forbidden** (`docs/evidencia/put-clientes-agente-403.png`), mientras que los tokens de `supervisor@soporte.local` y `admin@soporte.local` recibieron **204 No Content**.

- **Fuente:** IETF — [RFC 9110: HTTP Semantics, Sections 15.5.2 (401) & 15.5.4 (403)](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2)

---

### 5. ¿Por qué la clave de firma del JWT no va en `appsettings.json` y dónde debe guardarse?

La clave de firma (`Jwt:Clave`) es el secreto simétrico con el que el servidor firma y valida cada token mediante HMAC-SHA256; si alguien obtiene esa clave puede emitir tokens legítimos para cualquier usuario y asignarse el rol `Admin`. Escribirla en `appsettings.json` haría que quedara registrada en el historial de Git, exponiéndola a cualquier persona o herramienta con acceso al repositorio incluso si luego se borra en un commit posterior. En **desarrollo local** se guarda con `dotnet user-secrets` (Secret Manager), que almacena los secretos fuera del directorio del repositorio en el perfil del usuario. En un **servidor real o producción** se configura mediante variables de entorno del entorno de despliegue (por ejemplo `Jwt__Clave` en Azure App Service) o se administra centralizadamente en un almacén seguro como **Azure Key Vault** con identidades administradas y rotación periódica.

- **Fuente:** Microsoft Learn — [Safe storage of app secrets in development in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/app-secrets)

---

## Evidencias de la Parte B (`PUT /api/clientes/1`)

Las pruebas se ejecutaron desde Scalar (`http://localhost:5190/scalar/v1`) y también quedaron en `API/API.http`:

- [PUT /api/clientes/1 sin token (401 Unauthorized)](docs/evidencia/put-clientes-sin-token-401.png)
- [PUT /api/clientes/1 con token de Agente (403 Forbidden)](docs/evidencia/put-clientes-agente-403.png)
- [PUT /api/clientes/1 con token de Supervisor (204 No Content)](docs/evidencia/put-clientes-supervisor-204.png)
- [PUT /api/clientes/1 con token de Admin (204 No Content)](docs/evidencia/put-clientes-admin-204.png)

---

## Extra opcional: Pruebas de integración (`Pruebas.Integracion`)

Para hacer las pruebas de integración con `WebApplicationFactory<Program>` sin depender de la base de datos real investigué cómo levantar el API en memoria en ASP.NET Core y me encontré con tres problemas principales:

1. **Visibilidad de `Program`:** como `API/Program.cs` usa *top-level statements*, la clase `Program` se genera como `internal` y no se podía usar desde `Pruebas.Integracion`. Se resolvió agregando `public partial class Program { }` al final de `API/Program.cs`.
2. **Orden de la configuración al iniciar:** `Program.cs` lee `Base:MigrarAlIniciar`, `Seguridad:Exigir` y `Jwt:Clave` desde `builder.Configuration` antes de `builder.Build()`. Con `ConfigureAppConfiguration` esos valores llegaban tarde y el API intentaba correr migraciones en LocalDB o pedir User Secrets. Al cambiarlo a `builder.UseSetting(...)` dentro de `ApiPruebaFactory`, la configuración sí se aplicó a tiempo (`Base:MigrarAlIniciar = false`, `Seguridad:Exigir = true` y una clave de prueba).
3. **Evitar la base de datos real en `/api/auth/login`:** aunque las migraciones estaban apagadas, el endpoint de login igual llama a `IUsuarioDA`. Para aislarlo por completo, en `ConfigureServices` reemplacé `IUsuarioDA` por una implementación en memoria (`UsuarioDAEnMemoria`) y dejé una cadena de conexión inexistente para asegurar que nunca se conecte a SQL Server.

- **Fuente:** Microsoft Learn — [Integration tests in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/test/integration-tests)

---

## Declaración de uso de herramientas de apoyo (Sección 9)

Durante la práctica utilicé la herramienta de inteligencia artificial **Antigravity** como apoyo para:

- Estructurar y realizar las pruebas unitarias más complejas de la Parte A y las pruebas de integración del extra opcional.
- Implementar y verificar los cambios del rol `Supervisor`, la semilla idempotente por correo y las reglas de autorización en `ClientesController`.
- Apoyarme en la captura de las evidencias desde Scalar.

Todo el código, los commits y las pruebas los revisé y validé localmente con `dotnet build API.slnx` y `dotnet test`.