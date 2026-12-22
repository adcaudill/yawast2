#!/bin/sh
# NETGEAR's R7000 router: its httpd alone, started as acos_service starts it,
# with nvram.c's library in place of the NVRAM it keeps its settings in.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc none /proc
mount -t sysfs sysfs /sys
mount -t tmpfs none /tmp
mount -t tmpfs none /dev
mknod /dev/null c 1 3; mknod /dev/zero c 1 5; mknod /dev/random c 1 8; mknod /dev/urandom c 1 9
mknod /dev/tty c 5 0; mknod /dev/console c 5 1
# The NAT driver's device: without it httpd waits for it forever.
ln -s /dev/null /dev/acos_nat_cli
chmod 666 /dev/null /dev/zero /dev/random /dev/urandom /dev/tty
mkdir -p /tmp/var/run /tmp/var/lock /tmp/www /tmp/etc
# Already set up: a new one sends every page to its setup wizard.
printf 'blank_state=0\nlan_ipaddr=192.168.1.1\nlan_ifname=br0\nlan_netmask=255.255.255.0\n' > /lab/nvram
brctl addbr br0
brctl addif br0 eth0
ifconfig lo 127.0.0.1 up
ifconfig eth0 up
ifconfig br0 192.168.1.1 netmask 255.255.255.0 up
cd /www
export LD_PRELOAD=/lab/nvram.so
httpd -S -E /usr/sbin/ca.pem /usr/sbin/httpsd.pem
while :; do sleep 60; done
