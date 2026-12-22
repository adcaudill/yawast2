#!/bin/sh
# ASUS's ASUSWRT routers: the web server alone, started as rc starts it, with
# nvram.c's library in place of the NVRAM it keeps its settings in.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc none /proc
mount -t sysfs sysfs /sys
# /etc is a link into /tmp.
cp -a /tmp/etc /lab/etc
mount -t tmpfs none /tmp
mount -t tmpfs none /var
mount -t tmpfs none /jffs
mount -t tmpfs none /dev
mknod /dev/null c 1 3; mknod /dev/zero c 1 5; mknod /dev/random c 1 8; mknod /dev/urandom c 1 9
mknod /dev/tty c 5 0; mknod /dev/console c 5 1
chmod 666 /dev/null /dev/zero /dev/random /dev/urandom /dev/tty
mkdir -p /tmp/var /var/run /var/lock /var/log
cp -a /lab/etc /tmp/etc
# Already set up: a new one sends every page to its setup wizard.
printf 'x_Setting=1\nw_Setting=1\nlan_ipaddr=192.168.50.1\nlan_ifname=br0\nlan_netmask=255.255.255.0\nhttp_username=admin\nhttp_passwd=yawast-Lab-1\nproductid=GT-AC2900\nsw_mode=1\n' > /lab/nvram
brctl addbr br0
brctl addif br0 eth0
ifconfig lo 127.0.0.1 up
ifconfig eth0 up
ifconfig br0 192.168.50.1 netmask 255.255.255.0 up
# It won't start without a certificate, which rc makes.
[ -f /etc/key.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=router.asus.com -config /etc/openssl.cnf -keyout /etc/key.pem -out /etc/cert.pem
cd /www
export LD_PRELOAD=/lab/nvram.so
httpd -i br0 &
while :; do sleep 60; done
