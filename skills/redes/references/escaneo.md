# Escaneo y descubrimiento con nmap

**Solo en redes propias o autorizadas** (red de la casa, homelab, VPN propia, laboratorios, sistemas con autorización escrita). Confirma el rango antes de lanzar el escaneo. Si el usuario da una IP pública, pregunta si es suya.

## Fases

| Fase | Comando | Notas |
|---|---|---|
| Descubrir hosts (LAN) | `nmap -sn 192.168.1.0/24` | En la red local usa ARP, que es rápido y fiable. Sin root, usa conexiones TCP |
| Descubrir hosts (VPN o remoto) | `nmap -sn -PE -PS22,80,443 <rango>` | Si el ICMP está bloqueado, prueba sondas TCP |
| Puertos comunes | `nmap -Pn --top-ports 1000 <host>` | `-Pn` cuando el host no responde al ping |
| Todos los puertos TCP | `nmap -Pn -p- --min-rate 1000 <host>` | Más lento; útil en laboratorios y CTF |
| Servicios y versiones | `nmap -Pn -sV -sC -p <puertos> <host>` | `-sC` corre scripts NSE "default" (seguros) |
| UDP clave | `sudo nmap -sU --top-ports 50 <host>` | DNS 53, DHCP 67, NTP 123, SNMP 161, SSDP 1900, mDNS 5353 |
| Sistema operativo | `sudo nmap -O <host>` | Requiere al menos un puerto abierto y otro cerrado |
| Vulnerabilidades conocidas | `nmap -sV --script vuln <host>` | Más intrusivo: solo con autorización clara; mejor en laboratorio |
| Guardar resultados | `-oA carpeta/nombre` | Genera .nmap, .gnmap y .xml (el XML sirve para informes) |

Velocidad: `-T3` por defecto; `-T4` en una LAN propia; nunca `-T5` en producción. Con `--max-rate` limitas el impacto.

## Del escaneo al inventario

| Host | IP | MAC/fabricante | SO probable | Puerto | Servicio y versión | Expuesto a | Riesgo | Acción |
|---|---|---|---|---|---|---|---|---|

Preguntas para cada servicio abierto: ¿debe estar abierto? ¿para quién (LAN, VPN, internet)? ¿la versión tiene CVE conocidos? ¿usa cifrado? ¿tiene autenticación?

## Señales de riesgo frecuentes

- Paneles de administración (8080, 8443, 9000, 9090, 10000), bases de datos (3306, 5432, 6379, 27017), Docker API (2375/2376) o Elasticsearch (9200) expuestos fuera de la red de gestión.
- Telnet (23), FTP (21), SMBv1, RDP (3389) o VNC (5900) sin restricciones.
- SNMP (161/udp) con comunidad por defecto: `nmap -sU -p161 --script snmp-info <host>`.
- UPnP o SSDP en el router desde la WAN.
- Servicios con versiones antiguas (compara con NVD o con la base de `searchsploit`).

## VPN y nube

- **Tailscale**: los equipos se ven en `100.64.0.0/10`. El acceso real lo definen las ACL o grants del tailnet, no solo el firewall del host. Revisa también qué expone `tailscale serve` o `funnel` (funnel publica a internet).
- **Docker**: un puerto publicado se salta ufw/firewalld. Verifica desde fuera del host, no desde el host mismo.
- **VPS**: escanea tu propia IP pública desde otra red (otra máquina o la conexión móvil) para ver lo mismo que ve un atacante.
