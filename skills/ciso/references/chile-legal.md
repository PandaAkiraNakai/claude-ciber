# Marco legal chileno de ciberseguridad y datos personales

> Las leyes cambian y sus plazos se postergan. **Antes de citar un artículo o un plazo en un documento formal, verifícalo en la BCN** (https://www.bcn.cl/leychile) o en el Diario Oficial. Lo que sigue es un mapa para orientarse, no asesoría legal.

## Ley 21.719 — Protección de datos personales

- Reemplaza en gran parte a la **Ley 19.628** (1999) y la moderniza con un modelo cercano al RGPD europeo. Se publicó en diciembre de 2024.
- **Vigencia**: originalmente el 1 de diciembre de 2026. Según la información disponible a fines de 2026, una ley posterior la postergó al **15 de octubre de 2027**. Confírmalo en la BCN antes de usar la fecha. Mientras no entre en vigencia, rige la Ley 19.628.
- Crea la **Agencia de Protección de Datos Personales**, con facultades de fiscalización y sanción.
- Ejes que conviene revisar en una organización:
  - **Bases de licitud** del tratamiento: consentimiento, contrato, obligación legal, interés legítimo, entre otras. Cada tratamiento debe tener la suya.
  - **Principios**: licitud, finalidad, proporcionalidad, calidad, responsabilidad, seguridad, transparencia y confidencialidad.
  - **Derechos de los titulares**: acceso, rectificación, supresión, oposición, portabilidad y bloqueo, además de la oposición a decisiones automatizadas. Debe existir un canal y plazos para responder.
  - **Datos sensibles** (salud, biométricos, origen, vida sexual, etc.) y datos de niños, niñas y adolescentes, con reglas reforzadas.
  - **Deber de seguridad** y **notificación de vulneraciones** a la Agencia y, cuando corresponda, a los titulares.
  - **Transferencias internacionales**: solo a países con nivel adecuado o con garantías (cláusulas tipo). Esto incluye proveedores de nube con servidores en el extranjero.
  - **Encargados de tratamiento** (proveedores que procesan datos por cuenta de la organización): necesitan un contrato con obligaciones de seguridad.
  - **Modelo de prevención de infracciones** y delegado de protección de datos: son voluntarios, pero atenúan las sanciones.
  - **Sanciones**: infracciones leves, graves y gravísimas, con multas que escalan según el tamaño de la empresa. Revisa los montos vigentes en la ley.
- Artefactos útiles: registro de actividades de tratamiento, mapa de flujos de datos, evaluación de impacto (cuando el tratamiento es de alto riesgo), aviso de privacidad, procedimiento de derechos y de brechas, contratos con encargados.

## Ley 21.663 — Ley Marco de Ciberseguridad

- Publicada en abril de 2024. Crea la **Agencia Nacional de Ciberseguridad (ANCI)** y el **CSIRT Nacional**.
- Aplica a **prestadores de servicios esenciales** (energía, telecomunicaciones, agua, transporte, banca y servicios financieros, salud, infraestructura digital, servicios públicos, entre otros) y, con más obligaciones, a los **operadores de importancia vital (OIV)** que califique la ANCI.
- Obligaciones principales: medidas para prevenir, reportar y resolver incidentes; reporte de incidentes con efectos significativos al CSIRT Nacional en plazos escalonados (un **aviso temprano en pocas horas**, un segundo informe y un informe final). Para los OIV, además: un SGSI, planes de continuidad, auditorías y un delegado de ciberseguridad. Verifica los plazos exactos y las categorías en la ley y en los reglamentos de la ANCI.
- Aunque una organización no esté obligada, la ley es una buena referencia para diseñar el procedimiento de incidentes.

## Ley 21.459 — Delitos informáticos

- Publicada en 2022. Adecúa la ley chilena al **Convenio de Budapest** y deroga la Ley 19.223.
- Tipifica: ataque a la integridad de un sistema informático, **acceso ilícito**, interceptación ilícita, ataque a la integridad de los datos, falsificación informática, receptación de datos, fraude informático y abuso de dispositivos.
- Importa para el **pentesting**: el acceso sin autorización es delito. Por eso hace falta una autorización escrita y un alcance definido. La ley contempla la investigación de vulnerabilidades bajo ciertas condiciones, pero no reemplaza la autorización.
- Para las personas jurídicas, estos delitos se integran al régimen de responsabilidad penal de las empresas (**Ley 20.393**, ampliada por la Ley 21.595 de delitos económicos). Un modelo de prevención de delitos ayuda.

## Otras normas que suelen aparecer

| Norma | Para qué |
|---|---|
| Constitución, art. 19 N° 4 (reforma de la Ley 21.096, 2018) | Consagra la protección de los datos personales como derecho |
| Ley 19.799 | Documentos y firma electrónica |
| Ley 21.521 (Ley Fintec) | Servicios financieros basados en tecnología y sistema de finanzas abiertas; normas de la CMF sobre seguridad y gestión de riesgo operacional. Revisa si la actividad cae en su ámbito |
| Normativa CMF (riesgo operacional y ciberseguridad para entidades fiscalizadas) | Bancos, emisores de tarjetas, entidades Fintec registradas; verifica la circular vigente |
| Ley 19.496 (consumidor) | Términos de servicio, cláusulas abusivas, información al consumidor |
| Ley 21.180 (transformación digital del Estado) y normas técnicas de seguridad para el sector público | Si el cliente es un organismo público |

## Cómo usarlo en un análisis

1. Determina qué normas aplican según la actividad, los datos y el sector, y deja escrita la justificación.
2. Convierte cada obligación en un requisito verificable (ID, artículo, obligación, evidencia esperada).
3. Crúzalo con los documentos y la realidad técnica (tabla de cruce de SKILL.md).
4. Prioriza por exposición: sanción posible × probabilidad de fiscalización o reclamo.
