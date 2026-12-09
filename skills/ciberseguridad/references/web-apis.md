# Revisión de aplicaciones web y APIs

Método: primero se mapea la superficie, después se revisa por categoría y al final se confirma. Se trabaja sobre el código y, si existe, sobre una instancia local o de pruebas. Nunca se ataca producción sin permiso.

## 1. Mapear la superficie

- **Rutas y endpoints**: rutas del framework (Next.js `app/**/route.ts` y server actions, Express `router.*`, Laravel `routes/*.php`, Django `urls.py`). Lista cada uno con método, si exige autenticación y qué rol.
- **Entradas**: query, body, headers, cookies, archivos subidos, webhooks, colas, correos entrantes, datos de terceros (APIs, OAuth).
- **Salidas sensibles**: respuestas con datos personales, archivos descargables, logs.
- **Límites de confianza**: navegador ↔ servidor, servidor ↔ base de datos, servidor ↔ terceros, y cualquier proceso que corra con más privilegios.
- **Dependencias**: `npm audit --omit=dev`, `pnpm audit`, `pip-audit`, `composer audit`, `osv-scanner -r .`.

## 2. Revisar por categoría (OWASP Top 10:2025)

| Código | Categoría | Qué buscar en el código |
|---|---|---|
| A01 | Control de acceso roto | Endpoints sin chequeo de sesión o rol; IDOR (`/api/x/:id` sin verificar que el recurso sea del usuario); server actions expuestas; CORS con `*` y credenciales; SSRF (en 2025 entra en esta categoría) |
| A02 | Configuración insegura | Headers faltantes (CSP, HSTS, X-Content-Type-Options, frame-ancestors); modo debug en producción; mensajes de error con stack; buckets o paneles abiertos; credenciales por defecto |
| A03 | Fallas en la cadena de suministro | Dependencias vulnerables o abandonadas, lockfile ausente, scripts `postinstall`, imágenes Docker sin fijar, acciones de CI sin fijar por hash |
| A04 | Fallas criptográficas | Hash de contraseñas que no sea bcrypt/scrypt/argon2; secretos en el código; JWT con `alg: none` o secreto débil; TLS deshabilitado al llamar a terceros; aleatoriedad con `Math.random` para tokens |
| A05 | Inyección | SQL armado con strings (incluso con ORM: `$queryRawUnsafe`, `raw()`); comandos de sistema con entrada del usuario; XSS (`dangerouslySetInnerHTML`, `v-html`, plantillas sin escapar); inyección de prompts si hay un LLM que procesa texto externo |
| A06 | Diseño inseguro | Flujos sin límite de intentos; recuperación de contraseña débil; lógica de negocio manipulable (precios, montos, estados) |
| A07 | Fallas de autenticación | Sesiones que no expiran; cookies sin `HttpOnly`/`Secure`/`SameSite`; falta de MFA en cuentas de administración; enumeración de usuarios en login o registro |
| A08 | Fallas de integridad de software y datos | Deserialización insegura; webhooks sin firma verificada; actualizaciones sin verificar |
| A09 | Fallas de registro y alertas | No se registran logins fallidos ni acciones administrativas; logs con datos sensibles (tokens, contraseñas, cuerpos de correos) |
| A10 | Manejo incorrecto de condiciones excepcionales | Errores que dejan la operación a medias, fallas que abren en vez de cerrar (fail-open), excepciones que filtran información |

Si el alcance pide un nivel formal, usa **OWASP ASVS 5.0** (nivel 1 para lo básico, nivel 2 para apps con datos sensibles o dinero). Para APIs, cruza también con **OWASP API Security Top 10 (2023)**: BOLA, autenticación rota, exposición excesiva de propiedades, consumo sin límites, BFLA, flujos de negocio sensibles, SSRF, configuración, inventario y consumo inseguro de APIs de terceros.

## 3. Patrones de búsqueda útiles

```bash
# Next.js / Node: endpoints y server actions
rg -n "export (async )?function (GET|POST|PUT|PATCH|DELETE)" app/
rg -n "^['\"]use server['\"]" -l .
# SQL crudo
rg -n "queryRawUnsafe|executeRawUnsafe|\.raw\(|sequelize\.query\(" .
# Ejecución de comandos
rg -n "child_process|exec\(|execSync|spawn\(|subprocess|os\.system|shell_exec|passthru" .
# XSS
rg -n "dangerouslySetInnerHTML|v-html|innerHTML\s*=|\|\s*safe|\{!!" .
# Webhooks sin firma
rg -n "webhook" -i . | rg -v "signature|hmac|verify" -i
```

## 4. Confirmar

- Levanta la app en local o en un contenedor y prueba el caso: una petición con `curl` o un test que demuestre el acceso indebido. Guarda la petición y la respuesta como evidencia (sin datos reales).
- Si no se puede levantar, explica el camino del dato desde la entrada hasta el punto vulnerable con archivo:línea, y marca el hallazgo como "por confirmar".

## 5. Casos especiales

- **Apps que leen correos o documentos de terceros**: todo ese contenido es entrada no confiable. Si pasa por un LLM, revisa la inyección de prompts y que el modelo no pueda ejecutar acciones con ese texto.
- **Fintech o pagos**: montos con decimales de punto flotante, condiciones de carrera en saldos (doble gasto), idempotencia de operaciones, trazabilidad.
- **Apps móviles con API**: el cliente no es confiable. Busca claves en el APK (`apktool d`, `jadx`), certificate pinning y validación en el servidor.
