#!/bin/sh
# Tenda's AC15: the web server, and cfmd, which keeps its settings, started
# as rcS does. Left out: the switch, Wi-Fi, and netctrl, which drive the
# hardware.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc none /proc
mount -t sysfs none /sys
mount -t tmpfs none /var
mount -t tmpfs none /tmp
mount -t tmpfs none /dev
mdev -s # there is no mknod
mkdir -p /dev/pts /var/etc /var/media /var/webroot /var/run /var/home /var/root /var/etc/upan /var/ppp
mount -t devpts none /dev/pts
cp -rf /etc_ro/* /etc/
cp -rf /webroot_ro/* /webroot/
ifconfig lo 127.0.0.1 up
ifconfig eth0 up
brctl addbr br0; brctl addif br0 eth0
ifconfig br0 192.168.0.1 netmask 255.255.255.0 up || ifconfig eth0 192.168.0.1 netmask 255.255.255.0 up
printf 'et0macaddr=52:54:00:12:34:56\ndefault_nvram=default_nvram\n' > /lab/nvram
export LD_PRELOAD="/lab/nvram.so /lab/msg.so"
cfmd &
sleep 3
httpd &
while :; do sleep 60; done
