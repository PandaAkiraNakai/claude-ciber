# Análisis de capturas con tshark

Primero corre `scripts/resumen_pcap.sh` para tener el panorama. Después profundiza con filtros. Cita siempre el **número de paquete** (`frame.number`) como evidencia, para que se pueda abrir en Wireshark y comprobarlo.

## Filtros por objetivo

| Objetivo | Comando |
|---|---|
| Datos generales | `capinfos captura.pcap` |
| Jerarquía de protocolos | `tshark -r c.pcap -q -z io,phs` |
| Conversaciones IP y TCP | `tshark -r c.pcap -q -z conv,ip` · `-z conv,tcp` |
| Consultas DNS | `tshark -r c.pcap -Y dns.flags.response==0 -T fields -e frame.number -e ip.src -e dns.qry.name` |
| HTTP (peticiones) | `tshark -r c.pcap -Y http.request -T fields -e frame.number -e ip.src -e http.host -e http.request.method -e http.request.uri` |
| SNI de TLS | `tshark -r c.pcap -Y tls.handshake.type==1 -T fields -e frame.number -e ip.dst -e tls.handshake.extensions_server_name` |
| Credenciales en claro | `tshark -r c.pcap -q -z credentials` y además `-Y 'ftp.request.command in {"USER","PASS"} or http.authorization or pop.request.command in {"USER","PASS"} or imap.request contains "LOGIN" or telnet.data'` |
| Escaneo SYN | `tshark -r c.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e ip.src -e tcp.dstport \| sort \| uniq -c \| sort -rn` (un origen con muchos puertos distintos = escaneo) |
| Respuestas RST (puertos cerrados) | `-Y 'tcp.flags.reset==1'` |
| ARP spoofing | `-Y 'arp.duplicate-address-detected or arp.duplicate-address-frame'` y `-Y arp.opcode==2 -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac` (una IP con más de una MAC) |
| DHCP falso | `-Y 'dhcp.option.dhcp==2' -T fields -e ip.src -e dhcp.option.dhcp_server_id` (más de un servidor que ofrece) |
| Túneles DNS o exfiltración | Nombres de consulta muy largos o con mucha entropía: `-Y dns -T fields -e dns.qry.name \| awk 'length>50'` |
| Extraer archivos | `tshark -r c.pcap --export-objects http,carpeta/` (también `smb`, `tftp`, `imf`) |
| Seguir un flujo | `tshark -r c.pcap -q -z follow,tcp,ascii,<n_stream>` |
| Tráfico por tiempo | `tshark -r c.pcap -q -z io,stat,10` (cada 10 s) |

## Qué buscar

- **Protocolos inseguros**: Telnet, FTP, HTTP con login, POP3/IMAP sin TLS, SNMPv1/v2c (comunidad visible), SMBv1, LLMNR/NBT-NS (permiten envenenamiento con Responder).
- **Reconocimiento**: escaneos SYN, barridos ICMP, consultas DNS hacia muchos nombres inexistentes (NXDOMAIN).
- **Ataques de capa 2**: ARP spoofing, DHCP falso, BPDU desde puertos de usuario, etiquetas dot1Q dobles (VLAN hopping).
- **Malware y C2**: conexiones periódicas a la misma IP (beaconing), dominios recién creados o generados (DGA), User-Agent extraños, tráfico hacia puertos poco comunes.
- **Rendimiento**: retransmisiones (`tcp.analysis.retransmission`), ventanas cero, RTT alto (`tcp.analysis.ack_rtt`).

## Capturar (solo en redes propias o autorizadas)

```bash
# Necesita permisos (grupo wireshark o root). -a duration corta solo.
dumpcap -i <interfaz> -a duration:60 -w /ruta/salida.pcapng
# Filtro de captura para no llenarse de ruido
dumpcap -i <interfaz> -f "not port 22" -a filesize:50000 -w salida.pcapng
```

En Packet Tracer no se generan pcaps reales: usa el modo Simulación y su lista de eventos. En GNS3 se puede capturar en cualquier enlace (clic derecho → Start capture).

## Informe

Resumen de lo observado → hallazgos con su número de paquete, origen, destino y explicación → riesgo → recomendación (por ejemplo, migrar de Telnet a SSH, activar DHCP snooping o DAI, deshabilitar LLMNR).
