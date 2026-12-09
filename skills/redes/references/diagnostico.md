# Diagnóstico de conectividad

Método: **de abajo hacia arriba** (capas 1 → 7), una hipótesis por vez, y cada prueba con su resultado anotado. No cambies varias cosas a la vez.

## Linux (equipo del usuario o servidor)

| Capa / pregunta | Comandos |
|---|---|
| ¿Hay enlace? | `ip -br link` · `ethtool <if>` · `nmcli dev status` · `iw dev <if> link` (Wi-Fi) |
| ¿Tengo IP? | `ip -br addr` · `nmcli dev show <if>`. Una 169.254.x.x (APIPA) significa que el DHCP falló |
| ¿Llego al gateway? | `ip route` · `ping -c3 <gateway>` · `ip neigh` (¿se resolvió la MAC?) |
| ¿Salgo a internet por IP? | `ping -c3 1.1.1.1` · `tracepath 1.1.1.1` o `mtr -rw 1.1.1.1` |
| ¿Resuelve DNS? | `resolvectl status` · `resolvectl query ejemplo.cl` · `dig @1.1.1.1 ejemplo.cl` (si con un DNS externo funciona, el problema es el DNS local) |
| ¿Responde el servicio? | `curl -v https://host` · `nc -zv host puerto` · `openssl s_client -connect host:443 -servername host` |
| ¿Escucha el servicio local? | `ss -tulpn \| grep <puerto>` (¿en 127.0.0.1 o en 0.0.0.0?) |
| ¿Lo bloquea el firewall? | `sudo nft list ruleset` · `sudo ufw status verbose` · `sudo firewall-cmd --list-all` |
| ¿MTU? | `ping -M do -s 1472 <destino>` (bajar hasta que pase; típico en VPN y PPPoE) |

## Docker

- `docker ps` (¿el contenedor está arriba y con el puerto publicado?) · `docker logs <c>` · `docker inspect <c> --format '{{json .NetworkSettings.Networks}}'`.
- Dentro de la red de Docker, los contenedores se ven por **nombre de servicio**, no por `localhost`. `localhost` dentro de un contenedor es el propio contenedor.
- Para alcanzar el host desde un contenedor: `host.docker.internal` (con `extra_hosts: ["host.docker.internal:host-gateway"]` en Linux).
- Conflictos de subred: las redes de Docker (172.17-31.x) pueden chocar con la LAN o la VPN. Revísalo con `ip route`.

## Tailscale

- `tailscale status` (¿el par está online? ¿la conexión es directa o va por relay DERP?) · `tailscale ping <host>` · `tailscale netcheck` (NAT, UDP, DERP más cercano).
- Si `tailscale ping` funciona pero el servicio no responde: el problema es el firewall del host o el servicio, no la VPN. Si `tailscale ping` falla: revisa las ACL o grants del tailnet, si el equipo está "expired" y si un exit node está activo sin querer.
- MagicDNS: `resolvectl status tailscale0`, y prueba el nombre corto y el FQDN `host.<tailnet>.ts.net`.

## Cisco y Packet Tracer

| Síntoma | Revisar |
|---|---|
| PC con 169.254.x.x | ¿Pool DHCP creado? ¿`excluded-address` deja IPs libres? ¿`ip helper-address` si el DHCP está en otro segmento? ¿El puerto está en la VLAN correcta? ¿La subinterfaz tiene la encapsulación correcta? |
| No hay ping entre VLAN | `show ip interface brief` (¿subinterfaces up/up?) · ¿la interfaz física tiene `no shutdown`? · `show interfaces trunk` (¿VLAN permitidas? ¿nativa igual en ambos lados?) · gateway de los PC |
| "Destination host unreachable" | Falta una ruta o el gateway está mal (la respuesta viene del router) |
| "Request timed out" | La ruta de ida existe, pero falta la de vuelta, o una ACL bloquea |
| Puerto en err-disabled | `show interfaces status err-disabled` · `show port-security interface X`. Se recupera con `shutdown` / `no shutdown` después de corregir la causa |
| OSPF sin vecinos | `show ip ospf interface` (misma área, misma red y máscara, timers iguales, autenticación igual, interfaz no pasiva), `debug ip ospf adj` |
| No hay salida a internet | `show ip nat translations` · ¿`ip nat inside/outside` en las interfaces correctas? · ¿la ACL de NAT cubre la red? · ¿ruta por defecto? |

Comandos de verificación generales: `show running-config`, `show ip route`, `show vlan brief`, `show mac address-table`, `show arp`, `show cdp neighbors`, `ping` y `traceroute` extendidos con origen.

## MikroTik

`/interface print` · `/ip address print` · `/ip route print` · `/ip firewall filter print stats` (¿qué regla está sumando paquetes?) · `/tool ping` · `/tool traceroute` · `/tool torch interface=<if>` (tráfico en vivo) · `/log print where topics~"firewall"`.

## Cierre

Cuando encuentres la causa, explica qué pasaba, por qué se produjo la falla y cómo evitar que se repita. Si es un error frecuente del usuario, sugiere guardarlo como nota de diagnóstico en su vault o cerebro de redes.
