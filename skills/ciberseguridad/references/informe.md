# Informe de hallazgos

## Estructura del informe

1. **Portada y control**: título, fecha, versión, autor (seudónimo si es público), clasificación (Público / Interno / Confidencial).
2. **Resumen ejecutivo** (media página, sin jerga): qué se revisó, estado general, los 3 riesgos principales en lenguaje de negocio y qué hacer primero.
3. **Alcance y metodología**: sistemas incluidos y excluidos, fechas, tipo de prueba (caja negra, gris o blanca), estándares usados (OWASP, PTES, NIST SP 800-115) y limitaciones.
4. **Resumen de hallazgos**: tabla con ID, título, severidad y estado.
5. **Hallazgos en detalle** (formato de abajo), de mayor a menor severidad.
6. **Plan de corrección**: qué, quién y para cuándo, agrupado por prioridad.
7. **Anexos**: evidencias extensas, salidas de herramientas, glosario.

## Formato de cada hallazgo

```markdown
### H-03 · IDOR en /api/movimientos/:id · ALTA (CVSS 4.0: 7.1)

**Activo**: API de la app web (producción y staging)
**Categoría**: OWASP A01 — Control de acceso roto · CWE-639
**Vector CVSS 4.0**: CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N

**Descripción**: El endpoint devuelve el movimiento pedido sin verificar que pertenezca al usuario de la sesión.

**Impacto**: Cualquier usuario autenticado puede leer los movimientos bancarios de otros cambiando el identificador.

**Evidencia**:
- `app/api/movimientos/[id]/route.ts:14` — consulta `findUnique({ where: { id } })` sin `userId`.
- Petición de prueba con la cuenta A pidiendo un id de la cuenta B → 200 con datos (anonimizados aquí).

**Corrección**: Filtrar por `userId` de la sesión en la consulta (`where: { id, userId: session.user.id }`) y agregar un test que lo cubra. Revisar los demás endpoints con el mismo patrón.

**Referencias**: OWASP ASVS 5.0 V8 (autorización); CWE-639.
```

## Severidad

Calcula el puntaje con la calculadora oficial de FIRST para **CVSS 4.0** (https://www.first.org/cvss/calculator/4.0). No inventes el número: si no puedes calcularlo, da solo el vector y la severidad cualitativa justificada.

| Severidad | CVSS 4.0 |
|---|---|
| Crítica | 9.0 – 10.0 |
| Alta | 7.0 – 8.9 |
| Media | 4.0 – 6.9 |
| Baja | 0.1 – 3.9 |
| Informativa | 0.0 (buena práctica sin impacto directo) |

Ajusta la prioridad de corrección por contexto (datos personales, dinero, exposición a internet, explotación conocida en el catálogo KEV), y explica el ajuste si se aparta del puntaje.

## Estilo

- Una idea por hallazgo. Si dos fallas tienen la misma causa y la misma corrección, van juntas.
- La corrección debe ser accionable: archivo, configuración o comando concreto.
- Sin datos personales reales en las evidencias: anonimiza.
- Si es un trabajo académico, agrega al final una sección de conclusiones y referencias en el formato que pida la pauta (APA 7 por defecto).
