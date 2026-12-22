#!/bin/sh
# D-Link's DIR routers (built by Alpha Networks: DIR-645, DIR-868L): the
# firmware's configuration database (xmldb) and service manager (servd) run,
# and bring up the LAN and its web servers. Left out: the switch, Wi-Fi, and
# the WAN, which have no hardware here.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc none /proc
mount -t ramfs ramfs /var
mount -t sysfs sysfs /sys
mount -t devtmpfs none /dev 2>/dev/null
for m in mii pcnet32 llc stp bridge; do [ -f /lab/$m.ko ] && insmod /lab/$m.ko; done
sh /etc/init.d/S19init.sh
sh /etc/init.d/S20init.sh
brctl addbr br0
brctl addif br0 eth0
ifconfig lo 127.0.0.1 up
ifconfig eth0 up
ifconfig br0 192.168.0.1 up
for s in S21layout S40event S41event S41inf S65user; do sh /etc/init0.d/$s.sh start; done
while :; do sleep 60; done
