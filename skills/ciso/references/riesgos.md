# Gestión de riesgos y matriz de riesgos

Marco base: **ISO/IEC 27005:2022** (gestión de riesgos de seguridad de la información), compatible con **ISO 31000:2018**. Alternativas: **NIST SP 800-30 Rev. 1** (evaluación de riesgos) y **MAGERIT v3** (metodología española, común en el sector público hispanohablante). Si la pauta de un trabajo exige una metodología, se usa esa.

## Proceso

1. **Contexto**: alcance, criterios de riesgo (escala, apetito y umbral de aceptación) y responsables.
2. **Identificación**: activos → amenazas → vulnerabilidades → controles existentes → consecuencias. ISO 27005:2022 admite dos enfoques: por **activos** (clásico) o por **eventos/escenarios** (más rápido para la dirección). Elige uno y dilo.
3. **Análisis**: probabilidad × impacto = riesgo inherente (sin controles) y residual (con los controles actuales).
4. **Evaluación**: compara con el apetito de riesgo y prioriza.
5. **Tratamiento**: modificar (mitigar con controles), retener (aceptar), evitar (dejar la actividad) o compartir (transferir: seguros, terceros). Los riesgos aceptados los firma su dueño.
6. **Seguimiento**: revisión periódica (al menos anual) y cada vez que cambie algo importante.

## Inventario de activos (columnas)

| ID | Activo | Tipo (información, software, hardware, servicio, persona, instalación) | Dueño | Ubicación | Confidencialidad (1-5) | Integridad (1-5) | Disponibilidad (1-5) | Criticidad (máx. de C, I, D) | Datos personales (sí/no, sensibles) |
|---|---|---|---|---|---|---|---|---|---|

## Escalas 5×5

**Probabilidad**

| Nivel | Nombre | Criterio orientativo |
|---|---|---|
| 1 | Rara | Menos de una vez cada 5 años; requiere capacidades excepcionales |
| 2 | Improbable | Una vez cada 2 a 5 años |
| 3 | Posible | Una vez al año; hay casos conocidos en el sector |
| 4 | Probable | Varias veces al año; la vulnerabilidad es conocida y explotable |
| 5 | Casi segura | Mensual o más; ya ocurrió o se explota activamente |

**Impacto** (se usa el peor de los ejes que apliquen)

| Nivel | Nombre | Financiero | Operación | Legal y reputación | Personas y datos |
|---|---|---|---|---|---|
| 1 | Insignificante | Mínimo | Sin interrupción perceptible | Sin efecto | Sin datos personales |
| 2 | Menor | Bajo | Horas | Reclamo aislado | Pocos datos no sensibles |
| 3 | Moderado | Medio | Un día | Prensa local o reclamo ante autoridad | Datos personales de varios usuarios |
| 4 | Mayor | Alto | Varios días | Sanción probable, prensa nacional | Datos sensibles o financieros de muchos usuarios |
| 5 | Catastrófico | Pone en riesgo la continuidad | Semanas o pérdida irreversible | Multa grave, cierre, acción penal | Exposición masiva de datos sensibles |

Calibra los montos de "financiero" con el tamaño de la organización y escríbelos en el documento (por ejemplo, Menor = menos de $500.000).

**Nivel de riesgo = Probabilidad × Impacto**

| Rango | Nivel | Respuesta |
|---|---|---|
| 1 – 4 | Bajo | Aceptar y monitorear |
| 5 – 9 | Medio | Tratar en el plan anual |
| 10 – 16 | Alto | Tratar con prioridad (trimestre) y con dueño asignado |
| 20 – 25 | Crítico | Acción inmediata; informar a la dirección |

Mapa de calor (probabilidad en filas, impacto en columnas):

```
P\I   1   2   3   4   5
 5    5  10  15  20  25
 4    4   8  12  16  20
 3    3   6   9  12  15
 2    2   4   6   8  10
 1    1   2   3   4   5
```

## Matriz de riesgos (columnas)

| ID | Activo(s) | Amenaza | Vulnerabilidad | Escenario (frase completa) | Dimensión afectada (C/I/D) | Controles existentes | P inherente | I inherente | Riesgo inherente | Eficacia de controles | P residual | I residual | Riesgo residual | Tratamiento | Controles propuestos (ISO 27001 Anexo A) | Dueño | Plazo | Estado |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|

Reglas para llenarla:
- El **escenario** se escribe como frase: "Un atacante externo explota una dependencia vulnerable del frontend y obtiene acceso a la base de datos de clientes".
- Los controles existentes deben ser **verificables**. Si nadie puede mostrar evidencia de un control, no cuenta.
- El riesgo residual normalmente baja la probabilidad. El impacto solo baja si el control lo limita (cifrado, respaldos, segmentación).
- Cada control propuesto cita el control del Anexo A (por ejemplo, 8.8 Gestión de vulnerabilidades técnicas) y, si sirve, la función de NIST CSF.

## Catálogo rápido de amenazas

Externas: ransomware, phishing y robo de credenciales, explotación de vulnerabilidades públicas, ataque a la cadena de suministro, DDoS, fraude, ingeniería social. Internas: error humano, abuso de privilegios, fuga de información, rotación de personal sin traspaso. Terceros: caída del proveedor de nube o del hosting, cambio de las condiciones de una API, brecha en un proveedor. Físicas y ambientales: corte eléctrico, incendio, sismo (relevante en Chile), robo de equipos. Legales: incumplimiento normativo, cambios en la ley.

## Plan de tratamiento (columnas)

| ID riesgo | Acción | Control Anexo A | Responsable | Recursos o costo | Inicio | Término | Indicador de éxito | Estado |
|---|---|---|---|---|---|---|---|---|
