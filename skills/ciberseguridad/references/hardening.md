# Hardening de Linux, Docker y VPS

Orden de trabajo: inventario → comparar con esta lista → aplicar por prioridad → verificar. **Regla de oro en un servidor remoto**: antes de tocar SSH o el firewall, deja una segunda sesión abierta y prueba el acceso desde una conexión nueva antes de cerrar la anterior.

## 1. Inventario (solo lectura)

```bash
uname -a; cat /etc/os-release | head -3
ss -tulpn                              # qué escucha y en qué interfaz
systemctl list-units --type=service --state=running
sudo -l 2>/dev/null; getent group sudo wheel docker
last -n 20; lastb -n 20 2>/dev/null    # logins y fallidos
find / -perm -4000 -type f 2>/dev/null # binarios SUID
docker ps --format '{{.Names}}\t{{.Ports}}\t{{.Image}}' 2>/dev/null
```

Para una auditoría automática general: `lynis audit system` (no modifica nada). Úsala como insumo, no como verdad: sus recomendaciones hay que priorizarlas.

## 2. Lista base por prioridad

### Crítico
- [ ] SSH: `PermitRootLogin no` (o `prohibit-password`), `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, solo llaves. Revisa también `/etc/ssh/sshd_config.d/*.conf`, que puede pisar lo anterior. Valida con `sshd -t` y aplica con `systemctl reload sshd`.
- [ ] Nada de servicios de administración (bases de datos, paneles, Docker API 2375, Redis, Elasticsearch) escuchando en `0.0.0.0` sin necesidad. Deben quedar en `127.0.0.1`, en la VPN (Tailscale/WireGuard) o detrás de un proxy con autenticación.
- [ ] Firewall activo con política por defecto de entrada `drop` (nftables, ufw o firewalld). Abre solo lo necesario.
- [ ] Actualizaciones de seguridad al día y un plan para aplicarlas (unattended-upgrades en Debian/Ubuntu, o una rutina semanal).
- [ ] Ningún secreto en archivos legibles por todos (`.env` con permisos 600 y dueño correcto).

### Alto
- [ ] fail2ban o CrowdSec para SSH y para los servicios expuestos.
- [ ] Usuarios: sin cuentas sin contraseña (`awk -F: '($2==""){print $1}' /etc/shadow`), sin UID 0 extra y sudo solo para quien lo necesita.
- [ ] Respaldos automáticos, cifrados y **probados** (restaurar al menos una vez). Uno fuera del servidor.
- [ ] Logs persistentes (`journald` con `Storage=persistent`) y alguien que los mire (alertas mínimas).
- [ ] TLS en todo lo expuesto (Let's Encrypt). HSTS en los sitios.

### Medio
- [ ] Parámetros del kernel (`/etc/sysctl.d/`): `net.ipv4.conf.all.rp_filter=1`, `accept_redirects=0`, `send_redirects=0`, `accept_source_route=0`, `tcp_syncookies=1`, `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `fs.protected_symlinks=1`.
- [ ] Desinstalar servicios que no se usan, revisar timers y crons (`systemctl list-timers`, `crontab -l`, `/etc/cron.*`).
- [ ] AppArmor o SELinux en modo enforcing si la distribución lo trae.
- [ ] Integridad: AIDE o una revisión periódica de paquetes (`debsums`, `pacman -Qkk`).

## 3. Docker

- [ ] **Pertenecer al grupo `docker` equivale a ser root.** Revisa quién está en él.
- [ ] Docker publica puertos saltándose ufw/firewalld (escribe sus propias reglas de iptables o nftables). Publica en `127.0.0.1:PUERTO:PUERTO` o usa redes internas, y verifica desde fuera con `nmap`.
- [ ] Nunca montar `/var/run/docker.sock` dentro de un contenedor salvo que sea imprescindible (Traefik, Portainer, Coolify): quien controla ese contenedor controla el host.
- [ ] Contenedores sin `--privileged`, con `cap_drop: [ALL]` y solo las capacidades necesarias, `no-new-privileges:true`, usuario no root (`user:`) y `read_only: true` cuando se pueda.
- [ ] Imágenes fijadas por versión (idealmente por digest), oficiales o verificadas, y escaneadas: `trivy image <imagen>`, `docker scout cves`.
- [ ] Secretos por variables de entorno del orquestador o por `secrets:`, no copiados dentro de la imagen. Revisa `docker history --no-trunc`.
- [ ] Límites de recursos (`mem_limit`, `cpus`) para que un contenedor no tumbe el host.
- [ ] Referencia formal: CIS Docker Benchmark; herramienta: `docker-bench-security`.

## 4. Paneles PaaS (Coolify, Portainer, Dokploy, CapRover)

- El panel tiene control total del servidor: MFA obligatorio, acceso solo por VPN o con lista de IPs permitidas si se puede, y versión al día.
- Revisa qué aplicaciones exponen puertos directos además del proxy.
- Los webhooks de despliegue deben ir firmados.
- Respalda la base de datos del panel junto con los volúmenes de las aplicaciones.

## 5. Verificación

Después de aplicar los cambios, repite el inventario y escanea desde fuera (otra máquina o red): `nmap -Pn -sV --top-ports 1000 <ip>`. El informe final compara antes y después.
