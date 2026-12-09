#!/usr/bin/env bash
# Resumen de una captura .pcap/.pcapng con tshark.
# Uso: resumen_pcap.sh CAPTURA [carpeta_salida]
# Imprime un informe en Markdown; si se da carpeta_salida, también lo guarda ahí.
set -uo pipefail

if [[ $# -lt 1 || ! -f "$1" ]]; then
  echo "Uso: $0 CAPTURA [carpeta_salida]" >&2
  exit 2
fi
command -v tshark >/dev/null || { echo "Falta tshark (Arch/CachyOS: pacman -S wireshark-cli; Debian/Ubuntu: apt install tshark)" >&2; exit 2; }

CAP="$1"
SALIDA="${2:-}"
TOP=15

ts() { tshark -r "$CAP" -n "$@" 2>/dev/null; }

informe() {
  echo "# Resumen de captura: $(basename "$CAP")"
  echo
  echo "## Datos generales"
  echo '```'
  if command -v capinfos >/dev/null; then
    capinfos -c -d -u -a -e -y -i "$CAP" 2>/dev/null | sed '1d'
  else
    echo "Paquetes: $(ts -T fields -e frame.number | wc -l)"
  fi
  echo '```'
  echo
  echo "## Jerarquía de protocolos"
  echo '```'
  ts -q -z io,phs | sed -n '/^Protocol Hierarchy/,$p' | grep -v '^=*$' | head -40
  echo '```'
  echo
  echo "## Conversaciones IP principales (por bytes)"
  echo '```'
  ts -q -z conv,ip | sed -n '/<->/p' | head -$TOP
  echo '```'
  echo
  echo "## Consultas DNS más frecuentes"
  echo '```'
  ts -Y 'dns.flags.response==0' -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head -$TOP
  echo '```'
  NX=$(ts -Y 'dns.flags.rcode==3' -T fields -e frame.number | wc -l)
  LARGOS=$(ts -Y 'dns.flags.response==0' -T fields -e dns.qry.name | awk 'length>50' | sort -u | wc -l)
  echo "Respuestas NXDOMAIN: $NX · nombres consultados de más de 50 caracteres (posible túnel DNS): $LARGOS"
  echo
  echo "## HTTP sin cifrar (peticiones)"
  echo '```'
  ts -Y http.request -T fields -e frame.number -e ip.src -e http.host -e http.request.method -e http.request.uri | head -$TOP
  echo '```'
  echo
  echo "## TLS: nombres de servidor (SNI)"
  echo '```'
  ts -Y 'tls.handshake.type==1' -T fields -e tls.handshake.extensions_server_name | sort | uniq -c | sort -rn | head -$TOP
  echo '```'
  echo
  echo "## Protocolos en texto plano detectados"
  echo '```'
  for p in telnet ftp pop imap smtp snmp tftp http.authorization ldap nbns llmnr smb; do
    n=$(ts -Y "$p" -T fields -e frame.number | wc -l)
    [[ "$n" -gt 0 ]] && printf '%-20s %s paquetes (primero: #%s)\n' "$p" "$n" "$(ts -Y "$p" -T fields -e frame.number | head -1)"
  done
  echo '```'
  echo
  echo "## Posibles credenciales (tshark -z credentials)"
  echo '```'
  ts -q -z credentials | sed -n '/Packet/,$p' | head -20
  echo '```'
  echo "_Si aparecen credenciales, NO las copies al informe: indica solo protocolo, paquete y usuario._"
  echo
  echo "## Posible escaneo de puertos (SYN sin ACK)"
  echo '```'
  ts -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e ip.src -e tcp.dstport \
    | sort -u | awk '{c[$1]++} END {for (s in c) if (c[s]>=20) printf "%-40s %d puertos distintos\n", s, c[s]}' | sort -k2 -rn | head -$TOP
  echo '```'
  echo "_Se muestran orígenes con 20 o más puertos de destino distintos._"
  echo
  echo "## ARP: una IP anunciada por varias MAC (posible spoofing)"
  echo '```'
  ts -Y 'arp.opcode==2' -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac | sort -u \
    | awk '{m[$1]=m[$1]" "$2; c[$1]++} END {for (i in c) if (c[i]>1) print i" ->"m[i]}'
  DUP=$(ts -Y 'arp.duplicate-address-detected' -T fields -e frame.number | wc -l)
  echo "Alertas de IP duplicada de Wireshark: $DUP"
  echo '```'
  echo
  echo "## DHCP: servidores que ofrecen direcciones"
  echo '```'
  ts -Y 'dhcp.option.dhcp==2' -T fields -e ip.src -e dhcp.option.dhcp_server_id | sort | uniq -c
  echo '```'
  echo "_Más de un servidor distinto puede indicar un DHCP falso._"
  echo
  echo "## Calidad TCP"
  RET=$(ts -Y tcp.analysis.retransmission -T fields -e frame.number | wc -l)
  ZW=$(ts -Y tcp.analysis.zero_window -T fields -e frame.number | wc -l)
  RST=$(ts -Y 'tcp.flags.reset==1' -T fields -e frame.number | wc -l)
  echo "Retransmisiones: $RET · ventanas cero: $ZW · RST: $RST"
}

if [[ -n "$SALIDA" ]]; then
  mkdir -p "$SALIDA"
  informe | tee "$SALIDA/resumen-$(basename "${CAP%.*}").md"
else
  informe
fi
