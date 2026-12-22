#!/bin/sh
# NETGEAR's WNAP320 access point: its lighttpd and PHP, as its own
# S045lighttpd.sh starts them. The configuration daemon isn't started.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs none /dev
insmod /lab/mii.ko
insmod /lab/pcnet32.ko
ifconfig lo 127.0.0.1 up
ifconfig eth0 192.168.0.100 netmask 255.255.255.0 up
/sbin/lighttpd -f /etc/lighttpd.conf
while :; do sleep 60; done
