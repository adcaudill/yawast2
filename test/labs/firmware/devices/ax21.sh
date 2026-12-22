#!/bin/sh
# TP-Link's Archer AX21: the web server and LuCI, with ubus, which they ask
# for the settings.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc none /proc
mount -t sysfs none /sys
mount -t tmpfs none /tmp
mount -t tmpfs none /dev
mknod /dev/null c 1 3; mknod /dev/zero c 1 5; mknod /dev/random c 1 8; mknod /dev/urandom c 1 9
mknod /dev/tty c 5 0; mknod /dev/console c 5 1
mkdir -p /tmp/run /tmp/lock /tmp/state /tmp/luci-sessions /tmp/log
ifconfig lo 127.0.0.1 up
ifconfig eth0 up
brctl addbr br-lan; brctl addif br-lan eth0
ifconfig br-lan 192.168.0.1 netmask 255.255.255.0 up
ubusd &
sleep 1
uhttpd -f -h /www -r AX21 -x /cgi-bin -t 60 -T 30 -p 0.0.0.0:80 &
while :; do sleep 60; done
