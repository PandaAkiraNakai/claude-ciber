# Modelado de amenazas con STRIDE

Sirve para diseñar o revisar un sistema antes de que existan los fallos. Las cuatro preguntas de base (Shostack) son: ¿qué estamos construyendo? ¿qué puede salir mal? ¿qué vamos a hacer al respecto? ¿lo hicimos bien?

## 1. Diagrama de flujo de datos (DFD)

Dibújalo en Mermaid o en ASCII con estos elementos:
- **Entidades externas** (usuario, banco, Gmail, proveedor de pagos)
- **Procesos** (frontend, API, worker, bot)
- **Almacenes de datos** (MySQL, Redis, S3, archivos)
- **Flujos de datos** (flechas con el protocolo: HTTPS, SQL, SMTP, IMAP)
- **Límites de confianza** (línea punteada donde cambia el nivel de confianza: internet ↔ servidor, servidor ↔ base de datos, tu sistema ↔ tercero)

```mermaid
flowchart LR
  U[Usuario] -->|HTTPS| W(Frontend/API)
  W -->|SQL| DB[(Base de datos)]
  W -->|OAuth + API| G[Proveedor externo]
  subgraph Servidor
    W
    DB
  end
```

## 2. STRIDE por elemento

| Letra | Amenaza | Propiedad que rompe | Aplica a | Control típico |
|---|---|---|---|---|
| S | Suplantación (Spoofing) | Autenticación | Entidades, procesos | MFA, mTLS, firmas de webhooks |
| T | Manipulación (Tampering) | Integridad | Flujos, almacenes, procesos | TLS, HMAC, validación en el servidor, permisos de BD |
| R | Repudio | No repudio | Entidades, procesos | Logs de auditoría inmutables, sellos de tiempo |
| I | Divulgación de información | Confidencialidad | Flujos, almacenes, procesos | Cifrado, mínimo privilegio, enmascarado |
| D | Denegación de servicio | Disponibilidad | Flujos, almacenes, procesos | Límites de tasa, colas, cuotas, CDN |
| E | Elevación de privilegios | Autorización | Procesos | Control de acceso en el servidor, sandbox, mínimo privilegio |

Recorre cada elemento del diagrama y pregunta por las letras que le aplican. Los flujos que cruzan un límite de confianza merecen más atención.

## 3. Registro de amenazas

| ID | Elemento | STRIDE | Amenaza (escenario concreto) | Probabilidad (1-5) | Impacto (1-5) | Riesgo | Control existente | Control propuesto | Estado |
|---|---|---|---|---|---|---|---|---|---|
| T-01 | API → BD | I | Un IDOR permite leer movimientos de otro usuario | 4 | 5 | 20 | Sesión obligatoria | Filtrar siempre por `userId` de la sesión + test | Abierto |

La escala y los niveles de riesgo son los mismos de la skill **ciso** (matriz 5×5), para que ambos documentos sean coherentes.

## 4. Extras

- **LINDDUN**: si el foco es privacidad (vinculación, identificación, no repudio indeseado, detección, divulgación, desconocimiento, incumplimiento).
- **Árboles de ataque**: para una amenaza crítica, descomponer el objetivo del atacante en sus caminos posibles y marcar cuál es el más barato.
- **MITRE ATT&CK**: para mapear amenazas a técnicas reales de adversarios y pensar en la detección.
