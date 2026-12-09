# Generar configuraciones para una topología

## Antes de escribir

1. Lista los equipos con su rol (router de borde, router interno, switch de acceso o de distribución) y su etiqueta (en Packet Tracer, el nombre visible).
2. Arma la **tabla de direccionamiento**: equipo, interfaz, IP/máscara, gateway y VLAN. Calcula las subredes (VLSM si las piden ajustadas) y comprueba que no se solapen.
3. Define las VLAN (ID, nombre, red, gateway), los troncales y los enlaces entre routers (/30 o /31).
4. Si existe un vault o cerebro con convenciones propias (contraseñas de laboratorio, nombres, orden de configuración, formato de entrega), úsalo antes que esta guía.

## Orden de configuración recomendado

1. **Básico de cada equipo**: `hostname`, `no ip domain-lookup`, banner, contraseñas (`enable secret`, consola, VTY), `service password-encryption`.
2. **Switches**: crear las VLAN y nombrarlas → puertos de acceso → troncales (VLAN nativa y VLAN permitidas) → SVI de gestión y `ip default-gateway` → seguridad de puertos → apagar los puertos sin uso.
3. **Routers**: interfaces físicas → subinterfaces con `encapsulation dot1Q` (router-on-a-stick) → enlaces WAN.
4. **Servicios**: `ip dhcp excluded-address` primero y después los pools; `ip helper-address` si el DHCP está en otro segmento.
5. **Enrutamiento**: rutas estáticas o protocolo dinámico (OSPF con `router-id`, redes y wildcards correctas, `passive-interface` hacia las LAN).
6. **NAT y ACL** si corresponden.
7. **SSH**: `ip domain-name`, `crypto key generate rsa modulus 2048`, `ip ssh version 2`, `username`, `line vty` con `login local` y `transport input ssh`.
8. **Guardar**: `copy running-config startup-config` (o `write memory`).

## Plantillas mínimas (Cisco)

```
! --- Router-on-a-stick ---
interface g0/0
 no shutdown
interface g0/0.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
! --- DHCP ---
ip dhcp excluded-address 192.168.10.1 192.168.10.10
ip dhcp pool VLAN10
 network 192.168.10.0 255.255.255.0
 default-router 192.168.10.1
 dns-server 8.8.8.8
! --- OSPF ---
router ospf 1
 router-id 1.1.1.1
 network 192.168.10.0 0.0.0.255 area 0
 passive-interface g0/0.10
```

```
! --- Switch: acceso y troncal ---
vlan 10
 name VENTAS
interface range f0/1 - 10
 switchport mode access
 switchport access vlan 10
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation restrict
 switchport port-security mac-address sticky
 spanning-tree portfast
 spanning-tree bpduguard enable
interface g0/1
 switchport mode trunk
 switchport trunk native vlan 999
 switchport trunk allowed vlan 10,20,99,999
 switchport nonegotiate
```

## MikroTik (equivalente básico)

```
/interface vlan add name=vlan10 vlan-id=10 interface=bridge
/ip address add address=192.168.10.1/24 interface=vlan10
/ip pool add name=pool10 ranges=192.168.10.11-192.168.10.254
/ip dhcp-server add name=dhcp10 interface=vlan10 address-pool=pool10
/ip dhcp-server network add address=192.168.10.0/24 gateway=192.168.10.1 dns-server=8.8.8.8
/routing ospf instance add name=default router-id=1.1.1.1
/routing ospf area add name=backbone area-id=0.0.0.0 instance=default
/routing ospf interface-template add networks=192.168.10.0/24 area=backbone passive
```

## Verificación (incluirla siempre al final)

`show ip interface brief` · `show vlan brief` · `show interfaces trunk` · `show ip route` · `show ip ospf neighbor` · `show ip dhcp binding` · `show port-security interface X` · ping y traceroute entre las VLAN. En MikroTik: `/ip address print`, `/routing ospf neighbor print`, `/ip dhcp-server lease print`.

Si el usuario pide un formato de entrega concreto (por ejemplo, HTML con un bloque y un botón de copiar por equipo), genéralo con ese formato.
