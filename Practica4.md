# Práctica programada 4: Pruebas y seguridad del API

**Curso:** SC-701 Programación Avanzada Web (.NET)  
**Rama:** `practica4`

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

Las cuatro pruebas se ejecutaron desde Scalar (`http://localhost:5190/scalar/v1`) y quedaron registradas además en `API/API.http`:

| Caso probado | Resultado obtenido | Evidencia |
| --- | --- | --- |
| `PUT /api/clientes/1` sin token | `401 Unauthorized` | `docs/evidencia/put-clientes-sin-token-401.png` |
| `PUT /api/clientes/1` con token de `Agente` | `403 Forbidden` | `docs/evidencia/put-clientes-agente-403.png` |
| `PUT /api/clientes/1` con token de `Supervisor` | `204 No Content` | `docs/evidencia/put-clientes-supervisor-204.png` |
| `PUT /api/clientes/1` con token de `Admin` | `204 No Content` | `docs/evidencia/put-clientes-admin-204.png` |

---

## Extra opcional: Pruebas de integración (`Pruebas.Integracion`)

Se creó el proyecto `Pruebas.Integracion` con `Microsoft.AspNetCore.Mvc.Testing` (`WebApplicationFactory<Program>`) y dos pruebas en `SeguridadIntegracionTests.cs` que arrancan el API en memoria y verifican:

1. `POST /api/auth/login` con credenciales incorrectas devuelve `401 Unauthorized` con `Content-Type: application/problem+json` y un objeto `ProblemDetails` con `Status = 401`.
2. `GET /api/tickets` sin token devuelve `401 Unauthorized`.

### Qué se necesitó investigar y qué problemas se encontraron

- **Visibilidad de `Program` con *top-level statements*:** `API/Program.cs` genera una clase `Program` con visibilidad `internal` por defecto, por lo que `WebApplicationFactory<Program>` no compilaba desde `Pruebas.Integracion`. Siguiendo la documentación oficial de pruebas de integración de ASP.NET Core, se agregó `public partial class Program { }` al final de `API/Program.cs`.
- **Orden de lectura de configuración en el arranque:** en `Program.cs`, `Base:MigrarAlIniciar`, `Seguridad:Exigir` y `Jwt:Clave` se leen directamente desde `builder.Configuration` antes de `builder.Build()`. Al usar `ConfigureAppConfiguration`, esos valores se aplican demasiado tarde y el host intentaba leer User Secrets o ejecutar migraciones contra LocalDB. Se resolvió aplicando `builder.UseSetting(...)` dentro de `ConfigureWebHost` en `ApiPruebaFactory` (`Base:MigrarAlIniciar = false`, `Seguridad:Exigir = true` y una clave JWT exclusiva de pruebas).
- **Aislamiento total sin base de datos real:** aunque las migraciones al inicio se desactivaron, `POST /api/auth/login` consulta `IUsuarioDA`. Para evitar cualquier dependencia de SQL Server, en `ConfigureServices` se reemplazó `IUsuarioDA` por un doble en memoria (`UsuarioDAEnMemoria`) y se fijó una cadena de conexión inexistente para asegurar que ninguna prueba abra conexión real.

- **Fuente:** Microsoft Learn — [Integration tests in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/test/integration-tests)

---

## Declaración de uso de herramientas de apoyo (Sección 9)

Durante la práctica se utilizó la herramienta de inteligencia artificial **Antigravity (modelo Gemini)** como apoyo para:

- Estructurar las pruebas unitarias con xUnit/Moq de la Parte A y la fábrica de pruebas de integración (`WebApplicationFactory<Program>`) del extra opcional.
- Implementar y verificar los cambios del rol `Supervisor`, la semilla idempotente por correo y las reglas de autorización en `ClientesController`.
- Automatizar la ejecución de las peticiones en Scalar para capturar las evidencias en `docs/evidencia/`.
- Contrastar y revisar la redacción técnica de las respuestas de investigación contra la documentación oficial de OWASP, IETF (RFC 7519 / RFC 9110), MDN y Microsoft Learn.

Todo el código generado, los commits y las pruebas fueron revisados y validados localmente con `dotnet build API.slnx` y `dotnet test`, y cada respuesta de la Parte C está redactada con mis propias palabras.
