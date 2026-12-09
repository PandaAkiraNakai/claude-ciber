# Marcos complementarios: NIST CSF 2.0 y CIS Controls v8.1

## Cuándo usar cada uno

| Marco | Sirve para | Certificable |
|---|---|---|
| ISO/IEC 27001:2022 | Sistema de gestión formal, auditoría externa, exigencias de clientes | Sí |
| NIST CSF 2.0 (feb. 2024) | Comunicar la madurez a la dirección, perfiles actual y objetivo, organizaciones de cualquier tamaño | No |
| CIS Controls v8.1 (jun. 2024) | Lista priorizada y práctica de controles técnicos; ideal para empezar en una pyme | No |

Combinación habitual: ISO 27001 como sistema de gestión, CSF para reportar a la dirección y CIS para decidir qué controles técnicos van primero.

## NIST CSF 2.0: 6 funciones

| Función | Código | Resume | Categorías |
|---|---|---|---|
| Gobernar | GV | Estrategia, roles, políticas, gestión del riesgo y de la cadena de suministro | GV.OC contexto organizacional · GV.RM estrategia de gestión de riesgos · GV.RR roles y responsabilidades · GV.PO políticas · GV.OV supervisión · GV.SC riesgo de la cadena de suministro |
| Identificar | ID | Conocer activos y riesgos | ID.AM gestión de activos · ID.RA evaluación de riesgos · ID.IM mejora |
| Proteger | PR | Salvaguardas | PR.AA identidad, autenticación y control de acceso · PR.AT concienciación y formación · PR.DS seguridad de los datos · PR.PS seguridad de plataformas · PR.IR resiliencia de la infraestructura tecnológica |
| Detectar | DE | Encontrar ataques y anomalías | DE.CM monitoreo continuo · DE.AE análisis de eventos adversos |
| Responder | RS | Actuar ante un incidente | RS.MA gestión de incidentes · RS.AN análisis · RS.CO comunicación y reporte · RS.MI mitigación |
| Recuperar | RC | Restaurar | RC.RP ejecución del plan de recuperación · RC.CO comunicación de la recuperación |

**Niveles de implementación (tiers)**: 1 Parcial · 2 Informado por riesgos · 3 Repetible · 4 Adaptativo. **Perfiles**: el actual (dónde estamos) y el objetivo (dónde queremos estar). La brecha entre ambos es el plan.

## CIS Controls v8.1: 18 controles

1. Inventario y control de activos empresariales
2. Inventario y control de activos de software
3. Protección de datos
4. Configuración segura de activos empresariales y software
5. Gestión de cuentas
6. Gestión del control de acceso
7. Gestión continua de vulnerabilidades
8. Gestión de registros de auditoría
9. Protección del correo electrónico y del navegador web
10. Defensas contra malware
11. Recuperación de datos
12. Gestión de la infraestructura de red
13. Monitoreo y defensa de la red
14. Concienciación y formación en seguridad
15. Gestión de proveedores de servicios
16. Seguridad del software de aplicación
17. Gestión de respuesta a incidentes
18. Pruebas de penetración

**Grupos de implementación**: **IG1** (higiene básica, 56 salvaguardas, el mínimo para cualquier organización pequeña) · **IG2** (organizaciones con datos sensibles o TI propia) · **IG3** (organizaciones expuestas a atacantes sofisticados). Para una pyme o startup, empieza por cumplir IG1 completo.

## Correspondencia orientativa

| Tema | ISO 27001 Anexo A | NIST CSF 2.0 | CIS v8.1 |
|---|---|---|---|
| Inventario de activos | 5.9 | ID.AM | 1, 2 |
| Gestión de riesgos | Cl. 6.1, 8.2 | GV.RM, ID.RA | — |
| Control de acceso y MFA | 5.15 – 5.18, 8.2, 8.5 | PR.AA | 5, 6 |
| Configuración segura | 8.9 | PR.PS | 4 |
| Vulnerabilidades y parches | 8.8 | ID.RA, PR.PS | 7 |
| Registro y monitoreo | 8.15, 8.16 | DE.CM | 8, 13 |
| Respaldos | 8.13 | PR.DS, RC.RP | 11 |
| Seguridad de red | 8.20 – 8.22 | PR.IR | 12, 13 |
| Proveedores y nube | 5.19 – 5.23 | GV.SC | 15 |
| Desarrollo seguro | 8.25 – 8.29 | PR.PS | 16 |
| Incidentes | 5.24 – 5.28 | RS.*, RC.* | 17 |
| Capacitación | 6.3 | PR.AT | 14 |

La correspondencia oficial y detallada está en la herramienta de referencias informativas de NIST (CPRT) y en los mapeos que publica CIS. Si un trabajo exige precisión, consulta esas fuentes.
