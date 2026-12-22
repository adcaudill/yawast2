#!/bin/sh
# TP-Link TL-WR841N v9: one program is the web server and everything else.
# Its settings are in flash that tplink.so stands in for. With no Wi-Fi
# calibration in it, httpd takes the router for one still at the factory, and
# waits a minute or two for downloads from a server that isn't there:
# tplink.so has them fail at once.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/etc/ath
mount -t proc none /proc
mount -t sysfs none /sys
mount -t ramfs none /tmp
mount -t ramfs none /var
mkdir -p /tmp/dropbear /var/run
/lab/insmod /lab/mii.ko /lab/pcnet32.ko
ifconfig lo 127.0.0.1 up
ifconfig eth0 up
brctl addbr br0; brctl addif br0 eth0
ifconfig br0 192.168.0.1 netmask 255.255.255.0 up
for n in ar7100_flash_chrdev ar7100_gpio_chrdev caldata; do rm -f /dev/$n; cat /dev/null > /dev/$n; done
LD_PRELOAD=/lab/tplink.so /usr/bin/httpd &
while :; do sleep 60; done
