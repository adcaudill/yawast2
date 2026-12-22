#!/bin/sh
# DrayTek's Vigor2960 (an old OpenWrt): the factory's configuration in place
# of the flash's, and the web server's own init script. Left out: the
# switch, the packet engine, the VPNs, and the rest of rc.d, which is for them.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc none /proc
mount -t sysfs none /sys
mount -t tmpfs none /tmp
mount -t tmpfs none /dev
mknod /dev/null c 1 3; mknod /dev/zero c 1 5; mknod /dev/random c 1 8; mknod /dev/urandom c 1 9
mknod /dev/tty c 5 0; mknod /dev/console c 5 1; mknod /dev/ptmx c 5 2
chmod 666 /dev/*
mkdir -p /dev/pts /dev/shm /var/run /var/log /var/lock /var/state /etc/config
mount -t devpts none /dev/pts
cp -a /etc/config-default/. /etc/config/
# What draytek_flash_partition does: the pages are in a zip.
mkdir -p /data/www /etc/persistence /tmp/captcha /tmp/captcha_txt /tmp/web_apply_lock
unzip -q -o /www/ajax.zip -d /data/www
for f in /data/www/*; do [ -e "/www/${f##*/}" ] || ln -s "$f" /www; done
ln -s /tmp/captcha /www/captcha
ifconfig lo 127.0.0.1 up
ifconfig eth0 192.168.1.1 netmask 255.255.255.0 up
sh /etc/rc.common /etc/init.d/lighttpd start
while :; do sleep 60; done
