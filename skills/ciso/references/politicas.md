# Políticas, normas y procedimientos

## Jerarquía documental

| Nivel | Responde a | Quién aprueba | Ejemplo |
|---|---|---|---|
| **Política** | Qué se exige y por qué (corta, estable) | Dirección | Política de control de acceso |
| **Norma o estándar** | Requisitos concretos y medibles | Comité o CISO | Las contraseñas tienen 12 caracteres o más y MFA en cuentas de administración |
| **Procedimiento** | Cómo se hace, paso a paso, y quién lo hace | Dueño del proceso | Alta y baja de usuarios |
| **Instructivo o guía** | Detalle operativo de una tarea | Área técnica | Cómo configurar MFA en el panel X |
| **Registro** | La evidencia de que se hizo | No se aprueba: se conserva | Formulario de baja firmado, log de accesos revisados |

Una política no lleva pasos técnicos; un procedimiento no repite la política. Si un documento mezcla ambos niveles, sepáralo.

## Control documental (encabezado obligatorio)

| Campo | Contenido |
|---|---|
| Código | POL-03 / PRO-07 |
| Versión | 1.0 |
| Clasificación | Público / Interno / Confidencial |
| Dueño | Cargo, no persona |
| Aprobado por | Cargo y fecha |
| Vigencia y revisión | Fecha de entrada en vigencia; revisión anual o ante cambios relevantes |
| Relacionado con | Cláusulas o controles ISO 27001, artículos de ley, otros documentos |
| Historial de cambios | Versión, fecha, autor, cambio |

## Estructura de una política

1. **Objetivo**: para qué existe (una o dos frases).
2. **Alcance**: a quién y a qué aplica (personas, sistemas, terceros).
3. **Definiciones**: solo los términos que se presten a confusión.
4. **Roles y responsabilidades**: dirección, CISO o encargado de seguridad, dueños de activos, usuarios, terceros.
5. **Lineamientos**: declaraciones con "debe" o "está prohibido", numeradas para poder citarlas (3.1, 3.2...). Que sean verificables: "debe revisarse trimestralmente", no "debe revisarse periódicamente".
6. **Excepciones**: cómo se piden, quién las aprueba y cuánto duran.
7. **Cumplimiento y sanciones**: cómo se mide y qué pasa si no se cumple (referido al reglamento interno o al contrato).
8. **Documentos relacionados y revisión.**

## Estructura de un procedimiento

1. Objetivo y alcance.
2. Disparador (qué inicia el procedimiento) y entradas.
3. Roles (matriz RACI si participan varias áreas).
4. **Pasos numerados**: quién, qué, con qué herramienta y en qué plazo.
5. Salidas y **registros** que quedan como evidencia.
6. Diagrama de flujo si tiene ramas (Mermaid).
7. Indicadores (tiempo de respuesta, porcentaje cumplido).

## Conjunto típico para un SGSI ISO 27001

| Documento | Controles Anexo A principales |
|---|---|
| Política de seguridad de la información (paraguas) | 5.1 |
| Roles y responsabilidades de seguridad | 5.2, 5.3, 5.4 |
| Gestión de activos y uso aceptable | 5.9, 5.10, 5.11 |
| Clasificación y etiquetado de la información | 5.12, 5.13 |
| Control de acceso (incluye contraseñas y MFA) | 5.15 – 5.18, 8.2, 8.3, 8.5 |
| Relación con proveedores y servicios en la nube | 5.19 – 5.23 |
| Gestión de incidentes (incluye notificación a autoridades) | 5.24 – 5.28, 6.8 |
| Continuidad del negocio y respaldos | 5.29, 5.30, 8.13, 8.14 |
| Cumplimiento legal y protección de datos personales | 5.31, 5.34 |
| Seguridad de los recursos humanos (ingreso, capacitación, salida) | 6.1 – 6.6 |
| Teletrabajo y dispositivos móviles | 6.7, 8.1 |
| Seguridad física | 7.1 – 7.14 |
| Gestión de vulnerabilidades y parches | 8.8 |
| Gestión de cambios | 8.32 |
| Desarrollo seguro | 8.25 – 8.31 |
| Registro y monitoreo | 8.15, 8.16 |
| Criptografía y gestión de llaves | 8.24 |

## Revisar una política existente: lista de chequeo

- [ ] Tiene control documental completo, dueño y fecha de revisión no vencida.
- [ ] El alcance coincide con la realidad (sistemas, personas, terceros que existen hoy).
- [ ] Cada lineamiento es verificable y tiene un registro que lo demuestra.
- [ ] No contradice otras políticas, los términos de servicio ni el aviso de privacidad.
- [ ] Cumple las leyes aplicables (ver `chile-legal.md`).
- [ ] Hay un procedimiento para cada lineamiento operativo.
- [ ] El lenguaje es claro para quien debe cumplirla (sin jerga innecesaria).
- [ ] Se cruzó con la realidad técnica (ver "Cruce documentos ↔ realidad" en SKILL.md).

Entrega la revisión como tabla: sección · problema · riesgo · redacción propuesta.
