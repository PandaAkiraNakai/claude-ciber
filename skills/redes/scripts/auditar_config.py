#!/usr/bin/env python3
"""Primera pasada de seguridad sobre configuraciones Cisco IOS/IOS-XE y MikroTik RouterOS.

Uso:
    auditar_config.py ARCHIVO [--formato md|json] [--plataforma auto|cisco|mikrotik]

Revisa una lista fija de malas prácticas comunes. NO es una auditoría completa:
que no haya hallazgos no significa que la configuración sea segura. La lógica de
la red (orden de las reglas, NAT, ACL, rutas, VPN) hay que leerla a mano siempre.

Códigos de salida:
    0  ningún hallazgo alto o crítico en los chequeos automáticos (no es un aprobado)
    1  hay hallazgos altos o críticos
    2  error de uso o archivo ilegible
    3  plataforma detectada pero no soportada (por ejemplo, Cisco ASA)
"""
from __future__ import annotations

import argparse
import inspect
import json
import re
import sys
from dataclasses import dataclass, asdict

ORDEN = {"crítica": 0, "alta": 1, "media": 2, "baja": 3, "info": 4}


@dataclass
class Hallazgo:
    severidad: str
    regla: str
    ubicacion: str
    problema: str
    correccion: str


# ---------------------------------------------------------------- Cisco IOS

@dataclass
class Bloque:
    cabecera: str
    linea: int
    hijos: list[tuple[int, str]]

    def tiene(self, patron: str) -> bool:
        return any(re.search(patron, h) for _, h in self.hijos)

    def busca(self, patron: str):
        for n, h in self.hijos:
            if re.search(patron, h):
                return n, h
        return None


def parsear_cisco(texto: str) -> tuple[list[tuple[int, str]], list[Bloque]]:
    globales: list[tuple[int, str]] = []
    bloques: list[Bloque] = []
    actual: Bloque | None = None
    lineas = texto.splitlines()
    i = 0
    while i < len(lineas):
        n, linea = i + 1, lineas[i].rstrip()
        i += 1
        if not linea.strip() or linea.strip() == "!":
            if linea.strip() == "!":
                actual = None
            continue
        if linea[0] in " \t":
            if actual is not None:
                actual.hijos.append((n, linea.strip()))
            continue
        globales.append((n, linea))
        actual = Bloque(linea, n, [])
        bloques.append(actual)
        # El cuerpo de un banner es texto libre: se salta hasta su delimitador de cierre.
        m = re.match(r"^banner \S+ (.+)$", linea)
        if m:
            resto = m.group(1).lstrip()
            delim = "^C" if resto.startswith("^C") else resto[:1]
            if delim and delim not in resto[len(delim):]:
                # Solo se salta si el cierre aparece cerca; si no, se sigue leyendo como configuración.
                cierre = next((j for j in range(i, min(i + 60, len(lineas))) if delim in lineas[j]), None)
                if cierre is not None:
                    i = cierre + 1
    return globales, bloques


def g_busca(globales, patron):
    for n, l in globales:
        if re.search(patron, l):
            return n, l
    return None


def auditar_cisco(texto: str) -> list[Hallazgo]:
    H: list[Hallazgo] = []
    globales, bloques = parsear_cisco(texto)
    add = lambda *a: H.append(Hallazgo(*a))

    es_switch = any(b.tiene(r"^switchport\b") for b in bloques) or bool(g_busca(globales, r"^vlan \d+"))

    # Contraseñas
    ep = g_busca(globales, r"^enable password\b")
    es = g_busca(globales, r"^enable (algorithm-type \S+ )?secret\b")
    if ep and not es:
        add("alta", "enable-password", f"línea {ep[0]}", "Se usa 'enable password' (texto plano o tipo 7, reversible) y no hay 'enable secret'.",
            "enable algorithm-type scrypt secret <secreto>  (o enable secret); después: no enable password")
    elif ep and es:
        add("baja", "enable-password-sobra", f"línea {ep[0]}", "Hay 'enable password' además de 'enable secret' (el secret manda, pero sobra).", "no enable password")
    elif not es:
        add("alta", "sin-enable-secret", "global", "No hay contraseña para el modo privilegiado.", "enable algorithm-type scrypt secret <secreto>")

    for n, l in globales:
        if re.match(r"^username \S+ .*\bpassword\b", l):
            add("alta", "username-password", f"línea {n}", f"Usuario con 'password' (reversible): {re.sub(r'password.*', 'password ****', l)}",
                "username <u> privilege 15 algorithm-type scrypt secret <secreto>")

    tipo7 = [n for n, l in globales if re.search(r"\bpassword 7 \S+", l)] + \
            [n for b in bloques for n, h in b.hijos if re.search(r"\bpassword 7 \S+", h)]
    if tipo7:
        add("media", "password-tipo-7", "líneas " + ", ".join(map(str, tipo7[:10])),
            "Contraseñas tipo 7: solo están ofuscadas y se descifran al instante con herramientas públicas.",
            "En consola y VTY: 'login local' con 'username <u> secret <s>'. Donde exista, usar 'secret' (tipo 8/9).")

    planas = [n for b in bloques for n, h in b.hijos if re.match(r"^password (?!7 )(0 )?\S+", h)]
    if planas and not g_busca(globales, r"^service password-encryption"):
        add("media", "sin-password-encryption", "global", "Hay contraseñas en texto plano en las líneas y falta 'service password-encryption'.",
            "service password-encryption (solo oculta; además usar login local con secrets)")

    # Líneas VTY y consola
    vtys = [b for b in bloques if re.match(r"^line vty", b.cabecera)]
    for b in vtys:
        ubic = f"{b.cabecera} (línea {b.linea})"
        ti = b.busca(r"^transport input\b")
        if ti is None:
            add("alta", "vty-transport-por-defecto", ubic, "Sin 'transport input': en muchas versiones acepta telnet por defecto.", "transport input ssh")
        elif re.search(r"\b(telnet|all)\b", ti[1]):
            add("alta", "vty-telnet", f"línea {ti[0]}", f"Acceso remoto sin cifrar: '{ti[1]}'.", "transport input ssh  (y configurar ip ssh version 2)")
        if b.tiene(r"^no login$"):
            add("crítica", "vty-sin-login", ubic, "Las VTY no piden autenticación ('no login').", "login local")
        elif not b.tiene(r"^login\b"):
            add("alta", "vty-sin-login", ubic, "Las VTY no tienen 'login' configurado.", "login local")
        if b.tiene(r"^exec-timeout 0( 0)?$"):
            add("media", "vty-exec-timeout-0", ubic, "Sesiones remotas sin tiempo de expiración.", "exec-timeout 5 0")
        if not b.tiene(r"^access-class\b"):
            add("media", "vty-sin-access-class", ubic, "Cualquier origen puede intentar administrar el equipo.", "access-class <ACL_GESTION> in")

    for b in bloques:
        if re.match(r"^line con", b.cabecera):
            if not (b.tiene(r"^password\b") or b.tiene(r"^login local")):
                add("media", "consola-sin-clave", f"{b.cabecera} (línea {b.linea})", "La consola no tiene contraseña.", "password <clave> + login  (o login local)")
            if b.tiene(r"^exec-timeout 0( 0)?$"):
                add("baja", "consola-exec-timeout-0", f"{b.cabecera} (línea {b.linea})", "Consola sin tiempo de expiración.", "exec-timeout 5 0")

    # SSH
    usa_ssh = any(b.tiene(r"transport input .*ssh") for b in vtys)
    if g_busca(globales, r"^ip ssh version 1"):
        add("alta", "ssh-v1", "global", "SSH versión 1 (insegura).", "ip ssh version 2")
    elif usa_ssh and not g_busca(globales, r"^ip ssh version 2"):
        add("media", "ssh-sin-v2", "global", "Se usa SSH pero no se fuerza la versión 2.", "ip ssh version 2  (llave RSA de 2048 bits o más)")

    # Servicios
    hs = g_busca(globales, r"^ip http server")
    if hs:
        add("media", "http-server", f"línea {hs[0]}", "Servidor HTTP de administración habilitado (sin cifrar).", "no ip http server  (y no ip http secure-server si no se usa)")
    for n, l in globales:
        m = re.match(r"^snmp-server community (\S+)\s*(RO|RW|ro|rw)?\s*(\S+)?", l)
        if m:
            com, perm, acl = m.group(1), (m.group(2) or "RO").upper(), m.group(3)
            if com.lower() in {"public", "private", "cisco", "community"}:
                sev = "crítica" if perm == "RW" else "alta"
                add(sev, "snmp-comunidad-por-defecto", f"línea {n}", f"Comunidad SNMP adivinable '{com}' con permiso {perm}.",
                    "Migrar a SNMPv3 authPriv; si no se puede, comunidad robusta + ACL, y nunca RW.")
            elif perm == "RW":
                add("alta", "snmp-rw", f"línea {n}", "Comunidad SNMP con permiso de escritura (RW).", "Quitar RW o migrar a SNMPv3 con vistas restringidas.")
            elif not acl:
                add("media", "snmp-sin-acl", f"línea {n}", "Comunidad SNMP sin ACL que limite quién consulta.", f"snmp-server community <comunidad> RO <ACL>")
    for svc in ("service tcp-small-servers", "service udp-small-servers", "ip finger", "service finger", "ip bootp server", "service pad"):
        hit = g_busca(globales, rf"^{svc}$")
        if hit:
            add("baja", "servicio-innecesario", f"línea {hit[0]}", f"Servicio innecesario habilitado: {svc}.", f"no {svc}")

    # Registro, hora y avisos
    if not g_busca(globales, r"^banner (login|motd)"):
        add("baja", "sin-banner", "global", "No hay aviso legal de acceso autorizado.", "banner motd ^Acceso solo para personal autorizado^")
    if not g_busca(globales, r"^logging (host )?\d"):
        add("baja", "sin-logging-remoto", "global", "No se envían logs a un servidor externo.", "logging host <ip_syslog>")
    if not g_busca(globales, r"^service timestamps log"):
        add("baja", "sin-timestamps", "global", "Los logs no llevan fecha y hora.", "service timestamps log datetime msec localtime")
    if not g_busca(globales, r"^ntp server"):
        add("baja", "sin-ntp", "global", "Sin servidor NTP: la hora de los logs no es confiable.", "ntp server <ip>")
    if usa_ssh or vtys:
        if not g_busca(globales, r"^login block-for"):
            add("baja", "sin-login-block", "global", "Sin protección contra fuerza bruta en el login.", "login block-for 120 attempts 3 within 60")
    if not g_busca(globales, r"^no ip source-route"):
        add("baja", "source-route", "global", "No se deshabilita el enrutamiento por origen (habilitado por defecto en IOS antiguos).", "no ip source-route")
    if not g_busca(globales, r"^no cdp run"):
        add("info", "cdp", "global", "CDP activo: revela modelo, versión e IPs a los vecinos.", "no cdp run, o 'no cdp enable' en interfaces hacia redes no confiables.")

    # Enrutamiento
    ospf = [b for b in bloques if re.match(r"^router ospf", b.cabecera)]
    if ospf:
        auth = any(b.tiene(r"area \S+ authentication") for b in ospf) or \
               any(b.tiene(r"^ip ospf (authentication|message-digest-key)") for b in bloques if b.cabecera.startswith("interface"))
        if not auth:
            add("media", "ospf-sin-autenticacion", ospf[0].cabecera, "OSPF sin autenticación: un equipo falso puede inyectar rutas.",
                "ip ospf authentication message-digest + ip ospf message-digest-key 1 md5 <clave> (o autenticación SHA con key-chain)")
        for b in ospf:
            if not b.tiene(r"^passive-interface"):
                add("baja", "ospf-sin-passive", b.cabecera, "OSPF sin interfaces pasivas: envía hellos hacia las LAN.", "passive-interface default + no passive-interface <hacia routers>")

    # ACL
    for b in bloques:
        if re.match(r"^ip access-list", b.cabecera):
            hit = b.busca(r"^(\d+ )?permit ip any any")
            if hit:
                add("media", "acl-permit-any", f"línea {hit[0]}", f"'{b.cabecera}' contiene 'permit ip any any', que puede anular las reglas anteriores.", "Revisar la intención y reemplazarlo por permisos explícitos.")
    for n, l in globales:
        if re.match(r"^access-list \d+ permit ip any any", l):
            add("media", "acl-permit-any", f"línea {n}", f"'{l}' permite todo.", "Revisar la intención y reemplazarlo por permisos explícitos.")

    # Switching
    if es_switch:
        sin_ps, dtp, sin_uso, bpdu = [], [], [], []
        for b in bloques:
            if not re.match(r"^interface (Fa|Gi|Te|Eth|FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet)\S*\d", b.cabecera, re.I):
                continue
            nombre = b.cabecera.split(None, 1)[1]
            apagada = b.tiene(r"^shutdown$")
            modo = b.busca(r"^switchport mode (\S+)")
            if b.tiene(r"^ip address") or b.tiene(r"^no switchport"):
                continue
            if modo is None and not apagada:
                if not b.hijos or all(re.match(r"^(description|switchport access vlan|speed|duplex)", h) for _, h in b.hijos):
                    (sin_uso if not b.hijos else dtp).append(nombre)
                else:
                    dtp.append(nombre)
            elif modo and "dynamic" in modo[1] and not apagada:
                dtp.append(nombre)
            if modo and modo[1].endswith("access") and not apagada and not b.tiene(r"^switchport port-security$"):
                sin_ps.append(nombre)
            if modo and modo[1].endswith("trunk"):
                if not b.tiene(r"^switchport trunk native vlan"):
                    add("media", "trunk-vlan-nativa-1", f"{b.cabecera} (línea {b.linea})", "Troncal con VLAN nativa 1 (riesgo de VLAN hopping por doble etiqueta).",
                        "switchport trunk native vlan 999  (una VLAN sin uso, igual en ambos extremos)")
                if not b.tiene(r"^switchport trunk allowed vlan"):
                    add("baja", "trunk-todas-vlan", f"{b.cabecera} (línea {b.linea})", "Troncal que permite todas las VLAN.", "switchport trunk allowed vlan <lista>")
                if not b.tiene(r"^switchport nonegotiate"):
                    add("baja", "trunk-dtp", f"{b.cabecera} (línea {b.linea})", "El troncal sigue negociando DTP.", "switchport nonegotiate")
            if b.tiene(r"^spanning-tree portfast") and not b.tiene(r"bpduguard enable"):
                bpdu.append(nombre)
        if dtp:
            add("media", "dtp-puertos-dinamicos", ", ".join(dtp[:8]) + (" …" if len(dtp) > 8 else ""),
                f"{len(dtp)} puerto(s) activos sin 'switchport mode' fijo (DTP: permite formar troncales y saltar de VLAN).",
                "switchport mode access + switchport nonegotiate (o mode trunk explícito)")
        if sin_uso:
            add("baja", "puertos-sin-uso-activos", ", ".join(sin_uso[:8]) + (" …" if len(sin_uso) > 8 else ""),
                f"{len(sin_uso)} puerto(s) sin configurar y sin apagar.", "interface range <...> + switchport access vlan <cuarentena> + shutdown")
        if sin_ps:
            add("media", "sin-port-security", ", ".join(sin_ps[:8]) + (" …" if len(sin_ps) > 8 else ""),
                f"{len(sin_ps)} puerto(s) de acceso sin port-security.",
                "switchport port-security / maximum 2 / violation restrict / mac-address sticky")
        if bpdu:
            add("baja", "portfast-sin-bpduguard", ", ".join(bpdu[:8]), "PortFast sin BPDU Guard: un switch conectado ahí puede alterar STP.", "spanning-tree bpduguard enable")
        if not g_busca(globales, r"^ip dhcp snooping$"):
            add("baja", "sin-dhcp-snooping", "global", "Sin DHCP snooping: un servidor DHCP falso puede redirigir el tráfico.", "ip dhcp snooping / ip dhcp snooping vlan <lista> / 'ip dhcp snooping trust' en uplinks")
        vtp = g_busca(globales, r"^vtp mode server")
        if vtp and not g_busca(globales, r"^vtp password"):
            add("media", "vtp-server-sin-clave", f"línea {vtp[0]}", "VTP en modo servidor sin contraseña.", "vtp mode transparent  (o vtp password <clave> / vtp version 3)")
    return H


# ------------------------------------------------------------ MikroTik ROS

def parsear_mikrotik(texto: str) -> list[tuple[int, str, str]]:
    """Devuelve (línea, ruta, comando) con continuaciones unidas."""
    salida, ruta, buffer, inicio = [], "", "", 0
    for n, cruda in enumerate(texto.splitlines(), 1):
        l = cruda.rstrip()
        if l.lstrip().startswith("#") or not l.strip():
            continue
        if buffer:
            buffer += " " + l.strip()
        else:
            buffer, inicio = l.strip(), n
        if buffer.endswith("\\"):
            buffer = buffer[:-1].rstrip()
            continue
        linea, buffer = buffer, ""
        if linea.startswith("/"):
            partes = linea.split(None, 1)
            # '/ip service' sola cambia la ruta; '/ip service set ...' es un comando en una línea
            tokens = partes[0].split("/")[1:]
            resto = partes[1] if len(partes) > 1 else ""
            m = re.match(r"^((?:[\w-]+ )*?)(add|set|remove|print|enable|disable)\b(.*)$", resto)
            if m:
                ruta = "/" + " ".join(tokens + m.group(1).split())
                salida.append((inicio, ruta, (m.group(2) + m.group(3)).strip()))
            else:
                ruta = "/" + " ".join(tokens + resto.split())
        else:
            salida.append((inicio, ruta, linea))
    return salida


ATRIBUTO = re.compile(r'([\w-]+)=("(?:[^"\\]|\\.)*"|\S*)')
# Atributos que no limitan una regla a un caso particular
NEUTROS = {"chain", "action", "comment", "log", "log-prefix", "in-interface", "in-interface-list", "disabled"}


def es_descarte_general(cmd: str) -> bool:
    """True si la regla descarta en 'input' todo lo que llegue (como mucho, acotado por interfaz)."""
    a = dict(ATRIBUTO.findall(cmd))
    if a.get("chain") != "input" or a.get("action") not in ("drop", "reject") or a.get("disabled") == "yes":
        return False
    return not (set(a) - NEUTROS)


def auditar_mikrotik(texto: str) -> list[Hallazgo]:
    H: list[Hallazgo] = []
    add = lambda *a: H.append(Hallazgo(*a))
    cmds = parsear_mikrotik(texto)

    def en(ruta):
        return [(n, c) for n, r, c in cmds if r == ruta]

    m = re.search(r"by RouterOS (\d+)\.(\d+)(?:\.(\d+))?", texto)
    if m:
        v = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
        ver = m.group(0).split()[-1]
        # CVE-2018-14847 (Winbox): afecta de 6.29 a 6.42; corregido en 6.40.8 (rama bugfix) y en 6.42.1.
        if (6, 29, 0) <= v < (6, 40, 8) or (6, 41, 0) <= v < (6, 42, 1):
            add("crítica", "routeros-antiguo", "cabecera", f"RouterOS {ver}: afectado por CVE-2018-14847 (Winbox, lectura de credenciales), explotado activamente.",
                "Actualizar a la rama stable o long-term actual y cambiar todas las contraseñas.")
        elif v < (6, 29, 0):
            add("alta", "routeros-muy-antiguo", "cabecera", f"RouterOS {ver}: versión muy antigua, con vulnerabilidades conocidas.", "Actualizar a una versión con soporte.")
        elif v[0] == 6:
            add("media", "routeros-6", "cabecera", f"RouterOS {ver}: la rama 6 solo recibe correcciones puntuales; la rama activa es la 7.", "Planificar la actualización a RouterOS 7 (stable).")

    # Servicios IP (por defecto todos habilitados)
    servicios = {s: {"disabled": False, "address": None, "linea": None} for s in ("telnet", "ftp", "www", "www-ssl", "ssh", "api", "api-ssl", "winbox")}
    servicios["www-ssl"]["disabled"] = True
    servicios["api-ssl"]["disabled"] = False
    for n, c in en("/ip service"):
        mm = re.match(r"set (?:\[ find name=)?\"?([\w-]+)\"?\s*\]?\s*(.*)", c)
        if not mm:
            continue
        nombre, attrs = mm.group(1), mm.group(2)
        if nombre in servicios:
            d = re.search(r"disabled=(yes|no)", attrs)
            if d:
                servicios[nombre]["disabled"] = d.group(1) == "yes"
            a = re.search(r"address=(\S+)", attrs)
            if a:
                servicios[nombre]["address"] = a.group(1)
            servicios[nombre]["linea"] = n
    for s, sev, motivo in (("telnet", "alta", "sin cifrar"), ("ftp", "alta", "sin cifrar"), ("www", "media", "administración web sin cifrar"),
                           ("api", "media", "API sin cifrar"), ("api-ssl", "baja", "API expuesta")):
        if not servicios[s]["disabled"]:
            add(sev, f"servicio-{s}", f"/ip service {s}", f"Servicio '{s}' habilitado ({motivo}).", f"/ip service set {s} disabled=yes")
    for s in ("ssh", "winbox"):
        if not servicios[s]["disabled"] and not servicios[s]["address"]:
            add("media", f"{s}-sin-restriccion", f"/ip service {s}", f"'{s}' acepta conexiones desde cualquier dirección.", f"/ip service set {s} address=<red_de_gestion>")

    # Firewall
    filtro = en("/ip firewall filter")
    input_drop = [n for n, c in filtro if es_descarte_general(c)]
    if not filtro:
        add("alta", "sin-firewall", "/ip firewall filter", "No hay reglas de firewall: el router acepta todo lo que llega.",
            "Agregar la configuración por defecto: aceptar established/related, descartar invalid y descartar input desde la WAN (in-interface-list=!LAN).")
    elif not input_drop:
        add("alta", "input-sin-drop", "/ip firewall filter", "La cadena 'input' no tiene un descarte general (solo descartes parciales o ninguno): el router acepta todo lo que no coincida con las reglas anteriores.", "add chain=input action=drop in-interface-list=!LAN comment=\"descartar todo lo que no venga de la LAN\"")
    if filtro and not any("connection-state=invalid" in c and "action=drop" in c for _, c in filtro):
        add("baja", "sin-drop-invalid", "/ip firewall filter", "No se descartan las conexiones en estado inválido.", "add chain=forward action=drop connection-state=invalid (y lo mismo en input)")

    # DNS abierto
    for n, c in en("/ip dns"):
        if "allow-remote-requests=yes" in c:
            sev = "alta" if not input_drop else "baja"
            add(sev, "dns-abierto", f"línea {n}", "El router responde DNS a otros equipos; sin un drop en input desde la WAN queda como resolver abierto (amplificación).",
                "Bloquear UDP/TCP 53 desde la WAN en la cadena input, o allow-remote-requests=no si no se usa.")

    # Acceso por MAC y descubrimiento
    def configurado(ruta, patron):
        return any(re.search(patron, c) for _, c in en(ruta))
    if not configurado("/tool mac-server", r"allowed-interface-list=(?!all)"):
        add("media", "mac-telnet", "/tool mac-server", "MAC-Telnet disponible en todas las interfaces.", "/tool mac-server set allowed-interface-list=LAN  (o none)")
    if not configurado("/tool mac-server mac-winbox", r"allowed-interface-list=(?!all)"):
        add("media", "mac-winbox", "/tool mac-server mac-winbox", "MAC-Winbox disponible en todas las interfaces.", "/tool mac-server mac-winbox set allowed-interface-list=LAN")
    if not configurado("/ip neighbor discovery-settings", r"discover-interface-list=(?!all)"):
        add("baja", "neighbor-discovery", "/ip neighbor discovery-settings", "El descubrimiento de vecinos (MNDP/CDP/LLDP) está activo en todas las interfaces.", "/ip neighbor discovery-settings set discover-interface-list=LAN")
    if not configurado("/tool bandwidth-server", r"enabled=no"):
        add("baja", "bandwidth-server", "/tool bandwidth-server", "Servidor de pruebas de ancho de banda habilitado.", "/tool bandwidth-server set enabled=no")
    for ruta, sev, nombre in (("/ip socks", "alta", "proxy SOCKS"), ("/ip proxy", "media", "proxy web"), ("/ip upnp", "media", "UPnP")):
        if configurado(ruta, r"enabled=yes"):
            add(sev, f"{nombre.split()[-1].lower()}-habilitado", ruta, f"{nombre} habilitado (a menudo lo activa malware o queda abierto a internet).", f"{ruta} set enabled=no")
    for n, c in en("/snmp community"):
        if re.search(r"name=(public|private)\b", c) or re.search(r"\[ find default=yes \]", c):
            add("alta", "snmp-comunidad-por-defecto", f"línea {n}", "Comunidad SNMP por defecto.", "/snmp community set [find default=yes] name=<robusta> addresses=<red_gestion> (o SNMPv3)")
    if configurado("/snmp", r"enabled=yes") and not en("/snmp community"):
        add("alta", "snmp-public", "/snmp", "SNMP habilitado con la comunidad por defecto 'public'.", "Cambiar la comunidad, restringir addresses o deshabilitar SNMP.")
    add("info", "revisar-usuarios", "/user", "El export no incluye los usuarios: revisa a mano que 'admin' esté deshabilitado o con una contraseña robusta.", "/user print ; /user disable admin (tras crear un usuario propio)")
    return H


# ------------------------------------------------------------------- común

def detectar(texto: str) -> str:
    if re.search(r"^(ASA|PIX|FWSM) Version ", texto, re.M) or \
            (re.search(r"^\s+nameif \S+", texto, re.M) and re.search(r"^\s+security-level \d+", texto, re.M)):
        return "asa"
    if re.search(r"^/(ip|interface|system|routing|tool)\b", texto, re.M) or "by RouterOS" in texto:
        return "mikrotik"
    if re.search(r"^(hostname|interface \S+|line (vty|con)|version \d)", texto, re.M):
        return "cisco"
    return "desconocida"


NO_SOPORTADA = {
    "asa": "Cisco ASA detectado: esta herramienta no audita ASA (solo Cisco IOS/IOS-XE y MikroTik RouterOS). "
           "Las reglas de IOS no valen para un ASA: revisa la configuración a mano (ACL por interfaz y security-level, "
           "NAT, acceso de gestión con ssh/http/telnet, VPN, usuarios y AAA).",
}
NO_CUBRE = {
    "cisco": "la lógica y el orden de las ACL, NAT, rutas, VPN/IPsec, AAA externo ni las versiones de IOS con CVE",
    "mikrotik": "las reglas NAT (puertos publicados con dst-nat), la cadena forward, el orden de las reglas, "
                "los usuarios y sus contraseñas, las VPN ni los scripts programados",
}


def contar_chequeos(func) -> int:
    """Cuenta los tipos de chequeo de una función de auditoría a partir de sus reglas."""
    return len(set(re.findall(r'add\(\s*(?:sev|"[a-zí]+")\s*,\s*f?"([^"]+)"', inspect.getsource(func))))


def a_markdown(plataforma: str, archivo: str, H: list[Hallazgo], chequeos: int) -> str:
    cuenta = {s: sum(1 for h in H if h.severidad == s) for s in ORDEN}
    out = [f"## Primera pasada de configuración: `{archivo}` ({plataforma})", ""]
    if H:
        out += ["Resumen: " + " · ".join(f"{s}: {n}" for s, n in cuenta.items() if n), "",
                "| Severidad | Regla | Ubicación | Problema | Corrección |", "|---|---|---|---|---|"]
        for h in sorted(H, key=lambda x: ORDEN[x.severidad]):
            fila = [h.severidad, h.regla, h.ubicacion, h.problema, f"`{h.correccion}`"]
            out.append("| " + " | ".join(c.replace("|", "\\|") for c in fila) + " |")
    else:
        out.append(f"Sin hallazgos en los {chequeos} tipos de chequeo automáticos.")
    out += ["", f"_Esto no es una auditoría completa ni un aprobado: son {chequeos} tipos de chequeo fijos. "
                f"No revisa {NO_CUBRE[plataforma]}. Lee la configuración completa antes de dar un veredicto._"]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archivo")
    ap.add_argument("--formato", choices=("md", "json"), default="md")
    ap.add_argument("--plataforma", choices=("auto", "cisco", "mikrotik"), default="auto")
    a = ap.parse_args()
    try:
        with open(a.archivo, encoding="utf-8", errors="replace") as f:
            texto = f.read()
    except OSError as e:
        print(f"No se pudo leer {a.archivo}: {e}", file=sys.stderr)
        return 2
    plat = detectar(texto) if a.plataforma == "auto" else a.plataforma
    if plat in NO_SOPORTADA:
        if a.formato == "json":
            print(json.dumps({"plataforma": plat, "archivo": a.archivo, "soportada": False, "aviso": NO_SOPORTADA[plat]}, ensure_ascii=False, indent=2))
        else:
            print(f"## `{a.archivo}` ({plat}): plataforma no soportada\n\n{NO_SOPORTADA[plat]}")
        return 3
    if plat == "desconocida":
        print("No se reconoce la plataforma; usa --plataforma cisco|mikrotik.", file=sys.stderr)
        return 2
    auditar = auditar_cisco if plat == "cisco" else auditar_mikrotik
    H = auditar(texto)
    chequeos = contar_chequeos(auditar)
    if a.formato == "json":
        print(json.dumps({"plataforma": plat, "archivo": a.archivo, "soportada": True, "chequeos": chequeos,
                          "aviso": f"No es una auditoría completa. No revisa {NO_CUBRE[plat]}.",
                          "hallazgos": [asdict(h) for h in sorted(H, key=lambda x: ORDEN[x.severidad])]},
                         ensure_ascii=False, indent=2))
    else:
        print(a_markdown(plat, a.archivo, H, chequeos))
    return 1 if any(h.severidad in ("crítica", "alta") for h in H) else 0


if __name__ == "__main__":
    sys.exit(main())
