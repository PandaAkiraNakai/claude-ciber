---
name: ciberseguridad
description: Análisis técnico de seguridad. Úsala para revisar la seguridad de aplicaciones web y APIs (OWASP Top 10 2025, ASVS 5.0), endurecer servidores Linux, Docker y VPS, modelar amenazas (STRIDE), buscar secretos expuestos, planificar o documentar pentesting en laboratorios o sistemas autorizados, analizar una vulnerabilidad o CVE, y redactar informes de hallazgos con CVSS 4.0. Actívala cuando el usuario pida auditar, revisar la seguridad, endurecer (hardening), hacer un pentest, resolver una máquina o CTF, o escribir un informe técnico de seguridad. Para políticas, matrices de riesgo y cumplimiento usa la skill ciso; para configuraciones de equipos de red, pcaps y escaneos, la skill redes.
---

# Ciberseguridad: análisis técnico

Sirve para pasar de "¿esto es seguro?" a una lista de hallazgos verificados, priorizados y con su corrección. Aquí se trabaja con evidencia real: código, configuración, salida de comandos. No se dan suposiciones por hallazgos.

## Reglas que no se negocian

1. **Primero el alcance y la autorización.** Antes de tocar un objetivo, deja claro qué sistemas entran, de quién son y qué se permite. Puedes actuar sin preguntar sobre sistemas propios del usuario, laboratorios, CTF y máquinas de práctica (HTB, THM, VulnHub, DVWA). Si el objetivo es de un tercero y no hay autorización explícita, haz solo análisis pasivo o teórico.
2. **Nada destructivo por defecto.** Nada de DoS, fuerza bruta contra servicios en producción ni exploits que puedan tumbar algo, salvo que el usuario lo pida para un laboratorio. Ante la duda, usa el modo de solo lectura.
3. **Los secretos no se imprimen.** Si encuentras una clave, un token o una contraseña, muestra solo el tipo, el archivo y la línea, más los primeros 4 caracteres. Recomienda rotarla, no solo borrarla: queda en el historial de git.
4. **Verifica antes de reportar.** Cada hallazgo lleva su evidencia (línea de código, salida de comando, petición y respuesta). Si algo no se puede confirmar, va como "posible" y se explica qué faltó para confirmarlo.
5. **Datos personales.** Si el análisis toca datos de usuarios reales, trabaja con lo mínimo y no copies registros completos al informe.

## Elige el flujo según la tarea

| Tarea | Qué hacer | Referencia |
|---|---|---|
| Revisar una app web o una API | Mapear superficie (rutas, auth, entradas) → revisar por categoría OWASP → confirmar con pruebas locales | `references/web-apis.md` |
| Endurecer Linux, Docker o un VPS | Inventario → comparar con la lista base → aplicar por prioridad, probando cada cambio sin cortar el acceso SSH | `references/hardening.md` |
| Modelar amenazas de un sistema | Diagrama de flujo de datos → STRIDE por elemento → riesgos → controles | `references/amenazas-stride.md` |
| Pentest o CTF autorizado | Reconocimiento → enumeración → explotación → post-explotación → informe | `references/pentest.md` |
| Escribir el informe | Un hallazgo por bloque, con CVSS 4.0, evidencia y corrección | `references/informe.md` |
| Secretos expuestos | `gitleaks detect` o `rg` con patrones → clasificar → rotar → limpiar | sección siguiente |
| Analizar un CVE | Versión afectada, vector, ¿es explotable aquí?, parche o mitigación | sección siguiente |

Lee solo la referencia que corresponde a la tarea. No hace falta cargarlas todas.

## Secretos expuestos (rápido)

```bash
# Si gitleaks está instalado (revisa también el historial de git)
gitleaks detect --source . --redact -v
# Sin gitleaks: patrones comunes en el árbol actual
rg -n --hidden -g '!.git' -e 'AKIA[0-9A-Z]{16}' -e 'ghp_[A-Za-z0-9]{36}' -e 'sk-[A-Za-z0-9_-]{20,}' \
   -e '-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY' -e '(?i)(password|secret|token|api_key)\s*[:=]\s*["'\''][^"'\'']{8,}' .
```

Pasa siempre una ruta a `rg` (aquí, el `.` final): sin ruta y sin terminal se queda esperando la entrada estándar.

Por cada secreto encontrado: ¿está en un repositorio público? ¿sigue vigente? La corrección es rotarlo, moverlo a variables de entorno o a un gestor (Bitwarden, Vault, el gestor del panel de despliegue) y agregar el patrón a `.gitignore`. Reescribir el historial es opcional y solo con permiso del usuario.

## Analizar un CVE

1. Busca la ficha oficial (NVD, aviso del fabricante, GitHub Security Advisories). Si hay acceso a la web, búscala; no cites el CVSS de memoria.
2. Confirma la versión instalada de verdad (`dpkg -l`, `pacman -Q`, `npm ls`, `docker image inspect`), no la que dice el README.
3. Responde: ¿la versión está afectada? ¿se alcanza el componente vulnerable desde fuera? ¿hay un exploit público? ¿aparece en el catálogo KEV de CISA?
4. Cierra con la acción concreta: actualizar a X, mitigar con Y mientras tanto, o "no aplica porque Z".

## Formato de salida

Para una revisión, empieza con un resumen de 3 a 5 líneas (estado general, lo más grave, qué hacer primero) y después los hallazgos ordenados por severidad, con el formato de `references/informe.md`. Si el usuario quiere un documento para entregar (informe de ramo, informe para un cliente), usa la skill de documentos o de Word que tenga la sesión, con la misma estructura.

Cuando un hallazgo es de gobierno (falta una política, nadie es responsable de algo, no hay gestión de riesgos), anótalo y deriva a la skill **ciso**. Si es de red (ACL, VLAN, servicio expuesto en un router), deriva a la skill **redes**.
