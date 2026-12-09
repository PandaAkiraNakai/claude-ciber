# 2026-12-08 22:00:00 by RouterOS 6.40.1
# software id = ABCD-1234
/ip dns
set allow-remote-requests=yes servers=8.8.8.8
/ip socks
set enabled=yes
/snmp
set enabled=yes
/ip address
add address=192.168.88.1/24 interface=bridge
