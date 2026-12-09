# Ciber

> Tres skills para [Claude Code](https://claude.com/claude-code), en español, para trabajar en ciberseguridad con evidencia y no con suposiciones.

<!-- profile-excerpt -->Skills de Claude Code en español para ciberseguridad: análisis técnico, gobierno y riesgo con mirada de CISO, y análisis de redes con scripts para configuraciones Cisco/MikroTik y capturas pcap.<!-- /profile-excerpt -->

```
            ┌──────────────────────── claude-ciber ────────────────────────┐
            │                                                              │
  hallazgo  │   ciberseguridad  ──►  riesgo con dueño  ◄──  redes          │
  técnico   │   web · hardening        ciso                 configs · pcap │
            │   pentest · informe      ISO 27001 · matriz   nmap · diagnóstico
            │                          políticas · leyes                   │
            └──────────────────────────────────────────────────────────────┘
```

> [!WARNING]
> **Estado: experimental.** Las skills son recientes y todavía tienen poco uso real. Los scripts son una primera pasada: que no marquen nada **no** significa que una configuración sea segura. Lee siempre la configuración completa y verifica las normas y leyes en su fuente oficial.

## ¿Qué es esto?

Un plugin con tres skills que Claude carga solo cuando la tarea lo pide. Cada una tiene un `SKILL.md` corto que decide el flujo de trabajo y unas referencias que se leen solo si hacen falta, así que no llenan el contexto.

| Skill | Para qué sirve |
|---|---|
| `ciberseguridad` | Revisar apps web y APIs (OWASP Top 10:2025, ASVS 5.0), endurecer Linux, Docker y VPS, modelar amenazas con STRIDE, buscar secretos expuestos, pentesting y CTF autorizados, e informes de hallazgos con CVSS 4.0 |
| `ciso` | Políticas y procedimientos, matrices de riesgo (ISO 27005, NIST SP 800-30, MAGERIT), SGSI con ISO 27001:2022 y sus 93 controles, NIST CSF 2.0, CIS Controls v8.1, leyes chilenas (21.719, 21.663, 21.459) y cruce entre lo que dicen los documentos y lo que hace el sistema |
| `redes` | Auditar y generar configuraciones Cisco IOS y MikroTik, analizar capturas con tshark, escanear redes autorizadas con nmap y diagnosticar conectividad (incluye Docker y Tailscale) |

### Scripts incluidos

| Script | Qué hace |
|---|---|
| `skills/redes/scripts/auditar_config.py` | Primera pasada sobre configuraciones Cisco IOS y MikroTik: 56 tipos de chequeo (39 de Cisco y 17 de MikroTik), como telnet, contraseñas tipo 7, SNMP por defecto, DTP, VLAN nativa 1, port-security, falta de descarte general en la entrada, servicios abiertos y RouterOS vulnerable. Salida en Markdown o JSON; código 1 si hay hallazgos altos y código 3 si la plataforma no está soportada (Cisco ASA). No revisa NAT, forward ni la lógica de las ACL |
| `skills/redes/scripts/resumen_pcap.sh` | Resume una captura: protocolos, conversaciones, DNS, HTTP, SNI de TLS, protocolos en claro, credenciales, escaneos SYN, conflictos ARP y servidores DHCP |

## Instalación

Como plugin, desde Claude Code:

```
/plugin marketplace add PandaAkiraNakai/claude-ciber
/plugin install ciber@claude-ciber
```

O a mano, enlazando cada skill:

```bash
git clone https://github.com/PandaAkiraNakai/claude-ciber.git
for s in claude-ciber/skills/*/; do ln -s "$(realpath "$s")" ~/.claude/skills/; done
```

## Uso

No hay comandos que memorizar: basta con pedir la tarea.

```
Revisa la seguridad de esta API antes de que la despliegue
Audita este show running-config del switch del laboratorio
Arma la matriz de riesgos para esta empresa con escala 5×5
¿Qué dice esta captura? ./captura.pcapng
Cruza la política de privacidad con lo que hace el código
```

Para los scripts necesitas Python 3 y, para las capturas, `tshark`.

## Pruebas

```bash
python3 -m unittest discover -s tests -v
```

Los casos de `tests/casos/` son configuraciones inventadas. Cada prueba viene de un defecto real que tuvo el script, para que no vuelva: una configuración MikroTik insegura que daba por buena, falsos positivos con versiones ya parchadas, un Cisco ASA tratado como IOS, y comandos de las guías que fallaban.

## Principios

- **Autorización primero**: solo se escanea o se ataca lo propio, los laboratorios o lo autorizado por escrito.
- **Evidencia**: cada hallazgo lleva su línea de código, su paquete o su salida de comando.
- **Los secretos no se imprimen**: se reporta el tipo y el lugar, y se recomienda rotarlos.
- **Normas verificadas**: los artículos de ley y los plazos se confirman en la fuente oficial antes de citarlos.

## Privacidad

El repositorio no contiene datos de ninguna organización ni de ninguna persona. Las configuraciones y capturas que analices se quedan en tu equipo.

## Licencia

[MIT](LICENSE)

// blue-team · grc · netsec
