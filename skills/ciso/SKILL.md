---
name: ciso
description: Análisis de gobierno, riesgo y cumplimiento (GRC) con mirada de CISO. Úsala para redactar o revisar políticas, procedimientos y normas internas; armar matrices de riesgo (ISO/IEC 27005, NIST SP 800-30, MAGERIT); preparar o auditar un SGSI con ISO/IEC 27001:2022 y su Anexo A (declaración de aplicabilidad, análisis de brechas, auditoría interna); mapear controles a NIST CSF 2.0 o CIS Controls v8.1; cruzar lo que dicen los documentos con lo que de verdad hace el código o la infraestructura; revisar cumplimiento legal chileno (Ley 21.719 de datos personales, Ley 21.663 Marco de Ciberseguridad, Ley 21.459 de delitos informáticos); y escribir informes ejecutivos o planes de tratamiento de riesgos. Actívala con trabajos o pedidos sobre SGSI, ISO 27001, políticas y procedimientos, matriz de riesgos, gestión de riesgos, cumplimiento, gobierno de seguridad o informes para dirección.
---

# CISO: gobierno, riesgo y cumplimiento

El trabajo de un CISO es traducir seguridad a decisiones: qué riesgos tiene la organización, cuánto le importan, qué controles los bajan, quién es responsable y cómo se demuestra. Esta skill produce los artefactos de ese trabajo con rigor de auditor y en lenguaje que entienda la dirección.

## Principios

1. **Primero el contexto.** Antes de escribir una política o una matriz, entiende la organización: a qué se dedica, qué datos maneja, qué leyes le aplican, su tamaño y qué ya existe. Una política genérica copiada no sirve ni pasa una auditoría.
2. **Documento ≠ realidad.** Lo que vale es lo que se hace. Siempre que haya código, infraestructura o registros disponibles, contrasta los documentos con la evidencia (ver "Cruce documentos ↔ realidad").
3. **Trazabilidad.** Cada control se conecta con un riesgo, cada riesgo con un activo y cada política con un requisito (cláusula ISO, artículo de ley, necesidad del negocio). Usa identificadores estables (R-01, C-5.15, POL-03) para poder cruzarlos.
4. **Proporcionalidad.** Una startup de tres personas no necesita el mismo SGSI que un banco. Ajusta la profundidad y dilo explícitamente.
5. **Normas y leyes verificadas.** Cita cláusulas y artículos solo si los conoces con certeza o los comprobaste. Si hay acceso a la web, confirma las leyes en la BCN (bcn.cl/leychile) antes de citarlas en algo formal. Las normas ISO tienen derechos de autor: resume y parafrasea, no copies el texto.

## Elige el flujo

| Pedido | Entregable | Referencia |
|---|---|---|
| Matriz de riesgos | Inventario de activos → amenazas y vulnerabilidades → probabilidad × impacto → riesgo inherente → controles → riesgo residual → tratamiento | `references/riesgos.md` |
| Políticas y procedimientos | Documento con control documental, objetivo, alcance, roles, lineamientos, cumplimiento y revisión | `references/politicas.md` |
| SGSI / ISO 27001 | Alcance, cláusulas 4-10, declaración de aplicabilidad (SoA) con los 93 controles, brechas y plan | `references/iso27001.md` |
| Mapear o elegir marco | Correspondencia entre ISO 27001, NIST CSF 2.0 y CIS v8.1 | `references/marcos.md` |
| Cumplimiento legal en Chile | Obligaciones aplicables, brechas, plazos | `references/chile-legal.md` |
| Cruce documentos ↔ código/infra | Tabla de lo que dice el documento, lo que hay en la realidad y la brecha | sección siguiente |
| Informe para dirección | Una página: estado, riesgos principales, decisiones pedidas, inversión | sección "Informe ejecutivo" |

Lee solo la referencia que corresponde a la tarea.

## Cruce documentos ↔ realidad

Es el análisis más valioso y el que más se salta. Para cada afirmación verificable de una política, procedimiento, aviso de privacidad o término de servicio:

| ID | Documento y sección | Lo que afirma | Evidencia en la realidad (archivo:línea, configuración, comando) | Estado | Acción |
|---|---|---|---|---|---|
| X-01 | Política de privacidad §4 | "Los datos se eliminan a los 30 días de cerrar la cuenta" | No hay job de borrado; `deleteAccount` solo marca `deletedAt` (`lib/user.ts:88`) | ❌ Incumple | Implementar purga o corregir el texto |

Estados: ✅ cumple · ⚠️ parcial · ❌ incumple · ❓ no verificable (y qué falta para verificar).

Método:
1. Extrae las afirmaciones verificables de cada documento (plazos, cifrado, accesos, terceros que reciben datos, ubicación de los datos, respaldos, notificación de incidentes).
2. Busca la evidencia en el código (`rg`), la configuración, la infraestructura o los registros. Para infraestructura apóyate en la skill **ciberseguridad** o **redes**.
3. Clasifica y propone la acción mínima: cambiar el sistema o cambiar el documento. A veces lo correcto es corregir el documento.
4. Cierra con un resumen por documento: cuántos ✅, ⚠️, ❌ y ❓, y los tres incumplimientos con mayor riesgo legal.

## Informe ejecutivo

Máximo una página, para alguien sin formación técnica:
- **Estado en una frase** (por ejemplo: "La protección de datos de clientes tiene dos brechas que exponen a multas cuando entre en vigencia la Ley 21.719").
- **Los 3 a 5 riesgos principales**: escenario de negocio, probabilidad e impacto en palabras, y tendencia.
- **Qué se pide decidir**: aceptar, invertir o priorizar, con costo aproximado y plazo.
- **Indicadores**: porcentaje de controles implementados, riesgos altos abiertos, incidentes del período.

## Formatos de salida

- Matrices, SoA y registros: planilla (usa la skill de Excel si la sesión la tiene; si no, CSV o una tabla Markdown). Pon cada riesgo o control en una fila y deja las columnas de la referencia.
- Políticas, procedimientos e informes: documento (skill de documentos o de Word si existe; si no, Markdown limpio listo para convertir).
- Trabajos académicos: respeta la pauta y la rúbrica del docente por encima de esta guía. Agrega introducción, conclusiones y referencias APA 7 si la pauta no dice otra cosa.

## Relación con las otras skills

- Los hallazgos técnicos (vulnerabilidades, configuraciones) vienen de **ciberseguridad** y **redes**. Esta skill los convierte en riesgos con dueño y tratamiento.
- La matriz de riesgos y el registro de amenazas STRIDE usan la misma escala 5×5.
