# Seguridad en la configuración de equipos de red

Referencias formales: el **CIS Cisco IOS Benchmark**, la guía de endurecimiento de Cisco IOS ("Cisco Guide to Harden Cisco IOS Devices"), la **NSA Network Infrastructure Security Guide** y, para MikroTik, la guía oficial **"Securing your router"** de su documentación. Organiza la revisión en tres planos: gestión, control y datos.

## Lo que hay que leer a mano siempre

`auditar_config.py` solo cubre una lista fija de chequeos. Estas cosas no las ve y suelen ser lo más grave:

- **Orden y cierre de las reglas**: ¿cada cadena o ACL termina negando lo que no se permitió antes? ¿hay un permiso amplio antes de las reglas específicas?
- **NAT y puertos publicados**: cada `dst-nat` o `ip nat inside source static` expone un servicio. RDP (3389), SMB (445), bases de datos y paneles de administración no deberían salir a internet: van por VPN.
- **Tráfico que atraviesa el equipo**: en MikroTik, la cadena `forward` debe descartar lo que llega de la WAN sin `dstnat`; en Cisco, revisa en qué interfaz y en qué sentido está aplicada cada ACL.
- **Usuarios, contraseñas y versión**: el export de MikroTik no trae los usuarios, y ninguna configuración dice si la versión tiene vulnerabilidades publicadas.
- **Plataformas no soportadas**: Cisco ASA, FortiGate y otros firewalls se revisan a mano (zonas o `security-level`, ACL por interfaz, NAT, acceso de gestión, VPN).

## Cisco IOS / IOS-XE

### Plano de gestión (cómo se administra el equipo)

| Revisar | Bueno | Malo |
|---|---|---|
| Contraseña de enable | `enable algorithm-type scrypt secret` o `enable secret` (tipo 9/8/5) | `enable password` (texto plano o tipo 7, se descifra al instante) |
| Usuarios locales | `username X privilege 15 algorithm-type scrypt secret ...` | `username X password ...` |
| Cifrado de contraseñas | `service password-encryption` (solo oculta, no protege) + secrets fuertes | Sin ninguno de los dos |
| Acceso remoto | `transport input ssh`, `ip ssh version 2`, llave RSA de 2048 bits o más, `login local` | `transport input telnet` o `all` |
| Restringir quién administra | `access-class <ACL> in` en las VTY | VTY abiertas a cualquier origen |
| Tiempo de sesión | `exec-timeout 5 0` (o similar) en consola y VTY | `exec-timeout 0 0` (sesión eterna) |
| Fuerza bruta | `login block-for 120 attempts 3 within 60` | Sin límite |
| Servicios innecesarios | `no ip http server`, `no ip http secure-server` si no se usa, `no service tcp-small-servers`, `no ip finger`, `no service pad`, `no ip bootp server` | HTTP habilitado sin uso |
| SNMP | SNMPv3 con `priv` (authPriv), o v2c con una comunidad robusta y una ACL | `snmp-server community public` o `private`, y comunidades con permiso RW |
| Registro y hora | `logging host`, `logging buffered`, `service timestamps log datetime msec`, NTP con autenticación | Sin logs ni hora sincronizada |
| Aviso legal | `banner login` o `banner motd` con advertencia de acceso autorizado | Sin aviso (debilita acciones legales) |
| AAA | `aaa new-model` y, en entornos grandes, TACACS+ o RADIUS con respaldo local | — |

### Plano de control (protocolos que mantienen la red)

- **CDP/LLDP**: `no cdp run` o `no cdp enable` en interfaces hacia redes no confiables (revelan modelo, versión e IPs).
- **Enrutamiento**: autenticación en OSPF (`ip ospf authentication message-digest` o, mejor, autenticación SHA con key-chain), EIGRP con key-chain, BGP con contraseña MD5 o TCP-AO. `passive-interface default` y activar solo las interfaces hacia otros routers.
- `no ip source-route`, `no ip redirects`, `no ip unreachables` y `no ip proxy-arp` en interfaces externas.
- CoPP (Control Plane Policing) en equipos expuestos.

### Plano de datos y switching

| Revisar | Bueno | Malo |
|---|---|---|
| Puertos de acceso | `switchport mode access` + `switchport nonegotiate` | Puertos en `dynamic auto/desirable` (DTP: permite VLAN hopping) |
| Troncales | `switchport mode trunk`, `switchport nonegotiate`, `switchport trunk allowed vlan` explícito | Troncal con todas las VLAN permitidas |
| VLAN nativa | Una VLAN sin uso (por ejemplo, 999) en los troncales | VLAN 1 como nativa o como VLAN de datos o de gestión |
| Puertos sin uso | `shutdown` + asignados a una VLAN de cuarentena | Activos en la VLAN 1 |
| Port-security | `switchport port-security`, `maximum`, `violation restrict` o `shutdown`, `mac-address sticky` | Sin port-security en puertos de usuario |
| DHCP snooping | `ip dhcp snooping`, `ip dhcp snooping vlan X`, troncales/uplinks como `trust` | Sin protección ante DHCP falsos |
| ARP | `ip arp inspection vlan X` (requiere DHCP snooping) | Vulnerable a ARP spoofing |
| STP | `spanning-tree portfast` + `bpduguard enable` en acceso, `root guard` en la distribución | BPDU aceptadas en puertos de usuario |
| VTP | `vtp mode transparent` u `off`, o servidor con contraseña y VTPv3 | Servidor VTP sin contraseña (un switch nuevo puede borrar las VLAN) |
| Antispoofing | `ip verify unicast source reachable-via rx` (uRPF) o ACL de entrada con RFC 1918 y bogons en el borde | — |
| ACL | Al final un `deny ip any any log` explícito si se quieren registros. Las ACL estándar van cerca del destino y las extendidas cerca del origen | `permit ip any any` que anula la ACL; ACL aplicada en la interfaz o el sentido equivocado |

## MikroTik RouterOS (v7)

| Revisar | Bueno | Malo |
|---|---|---|
| Usuario por defecto | Usuario `admin` deshabilitado o renombrado; usuario propio con contraseña robusta | `admin` sin contraseña (versiones antiguas) |
| Servicios IP (`/ip service`) | Solo `ssh` y `winbox`, con `address=` restringida a la red de gestión | `telnet`, `ftp`, `www`, `api` habilitados y abiertos |
| Descubrimiento | `/ip neighbor discovery-settings set discover-interface-list=LAN` (o `none`) | Descubrimiento en la WAN |
| Acceso por MAC | `/tool mac-server set allowed-interface-list=LAN` (o `none`), lo mismo para `mac-winbox` | MAC-Telnet/MAC-Winbox en todas las interfaces |
| Firewall de entrada | Cadena `input`: aceptar established/related, descartar invalid, aceptar ICMP limitado, aceptar la gestión desde la LAN y **descartar el resto** (en especial desde la WAN) | Sin regla final de `drop` en `input` |
| Forward | Descartar invalid, aceptar established/related, descartar lo que venga de la WAN sin `dstnat` | — |
| DNS | `allow-remote-requests=yes` solo si el firewall bloquea el puerto 53 desde la WAN | Resolver abierto a internet (amplificación DDoS) |
| Servicios extra | `/ip socks`, `/ip proxy`, `/tool bandwidth-server` y UPnP deshabilitados si no se usan | Habilitados por defecto |
| Versión | RouterOS al día (canal stable o long-term) | Versiones con CVE conocidos (por ejemplo, Winbox CVE-2018-14847) |
| Respaldos | `/export` periódico fuera del equipo; `/system backup` con contraseña | Sin respaldo |

## Cómo informar

Agrupa los hallazgos por plano y severidad:
- **Crítica**: acceso de administración expuesto sin cifrar o con contraseña por defecto, SNMP con comunidad RW por defecto.
- **Alta**: telnet, contraseñas tipo 7, sin firewall de entrada, DTP en puertos de usuario.
- **Media**: sin port-security, VLAN 1 nativa, CDP en la WAN, sin `exec-timeout`.
- **Baja**: sin banner, sin timestamps.

Cierra con un bloque de configuración que corrija todo, en el orden en que debe aplicarse.
