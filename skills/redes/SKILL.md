---
name: redes
description: Análisis de redes. Úsala para revisar o generar configuraciones Cisco IOS/IOS-XE y MikroTik RouterOS (incluidas topologías de Packet Tracer y GNS3); detectar vulnerabilidades y malas prácticas en la configuración de routers, switches y firewalls (CIS Benchmarks); analizar capturas .pcap/.pcapng con tshark (protocolos, anomalías, credenciales en claro, escaneos, ARP spoofing); escanear e inventariar redes autorizadas con nmap; y diagnosticar en vivo problemas de conectividad (rutas, DNS, firewall, VLAN, DHCP, Tailscale, Docker). Actívala cuando el usuario pegue un show running-config o un /export, comparta una captura, pida escanear o mapear una red, pregunte por qué algo no conecta, o quiera auditar la seguridad de una red o de una topología.
---

# Redes: configuración, tráfico, escaneo y diagnóstico

Trabaja con evidencia real: configuraciones, capturas, salidas de comandos. Antes de proponer un cambio en un equipo, explica qué hace cada línea y por qué. Si el usuario lo está aprendiendo, el porqué vale tanto como el comando.

## Reglas

1. **Escanear solo redes autorizadas.** Se puede escanear la red propia, el homelab, la VPN propia (Tailscale), los laboratorios y los rangos que el usuario declare suyos o autorizados. Una IP pública de un tercero no se escanea sin autorización: en Chile, el acceso ilícito es delito (Ley 21.459).
2. **Cambios en equipos vivos**: primero un respaldo de la configuración (`show running-config` o `/export file=respaldo`). En remoto, usa una red de seguridad (`reload in 10` en Cisco, safe mode `Ctrl+X` en MikroTik) para no quedarte fuera.
3. **No pegues contraseñas reales** en informes ni notas públicas. En configuraciones de ejemplo usa marcadores (`<secreto>`).
4. Si existe un vault o cerebro de redes con convenciones propias (contraseñas de laboratorio, nombres de equipos, plantillas), síguelo. Si la skill **cerebros** está disponible, úsala para encontrarlo.

## Elige el flujo

| Entrada | Qué hacer | Referencia |
|---|---|---|
| `show run` de Cisco o `/export` de MikroTik | 1) `scripts/auditar_config.py <archivo>` para los chequeos automáticos. 2) Revisión manual de la lógica (ACL, rutas, VLAN, NAT). 3) Informe con la corrección de cada punto | `references/config-seguridad.md` |
| Generar la configuración de una topología | Orden de configuración → plantilla por equipo → verificación | `references/config-generar.md` |
| Captura `.pcap`/`.pcapng` | 1) `scripts/resumen_pcap.sh <captura>`. 2) Profundizar con filtros de tshark. 3) Conclusiones con número de paquete como evidencia | `references/pcap.md` |
| Escanear o inventariar una red | Descubrimiento → puertos → servicios y versiones → riesgos | `references/escaneo.md` |
| "No conecta", "no tengo internet", "no resuelve" | Diagnóstico por capas, de abajo hacia arriba, con comandos concretos | `references/diagnostico.md` |

Lee solo la referencia que corresponde a la tarea.

## Scripts

- `scripts/auditar_config.py ARCHIVO [--formato md|json]`: detecta si la configuración es de Cisco IOS o MikroTik y revisa una lista fija de malas prácticas (telnet, contraseñas débiles o tipo 7, SNMP con comunidades por defecto, servicios innecesarios, puertos sin port-security, VLAN 1 nativa, DTP, MikroTik con servicios abiertos o sin descarte general en la entrada, entre otras). Código 1 si hay hallazgos altos o críticos; código 3 si la plataforma no está soportada (por ejemplo, un Cisco ASA: no le apliques las reglas de IOS, revísalo a mano).

**El script es una primera pasada, no un veredicto.** Que no encuentre nada no significa que la configuración sea segura: no revisa NAT (puertos publicados), la cadena forward, el orden de las reglas, la lógica de las ACL, las rutas ni las VPN. Después de correrlo, lee **siempre** la configuración completa y busca lo que el script no puede ver. Nunca le digas al usuario que una configuración está "limpia" o "aprobada" solo porque el script no marcó nada.
- `scripts/resumen_pcap.sh CAPTURA [carpeta_salida]`: resumen con tshark (duración, jerarquía de protocolos, conversaciones, DNS, HTTP, SNI de TLS, posibles escaneos SYN, conflictos ARP y protocolos en texto plano). Requiere `tshark`.

Ejecútalos con la ruta absoluta de la carpeta de la skill. Si una herramienta no está instalada, dilo y ofrece el comando para instalarla.

## Formato de salida

- **Auditoría**: resumen (equipo, estado, lo más grave) → tabla de hallazgos (severidad, línea o sección, problema, corrección) → bloque de configuración corregida, listo para pegar.
- **Configuración generada**: un bloque por equipo, en el orden en que se debe aplicar, con comentarios (`!` en Cisco, `#` en MikroTik) y los comandos de verificación al final.
- **Diagnóstico**: hipótesis → prueba → resultado, hasta encontrar la causa. Al final, la causa raíz y cómo evitar que se repita.
