#!/bin/sh
# D-Link's DIR-866L: its lighttpd, whose CGI (ssi) serves the pages, with
# the firmware's default settings in nvram.c's library in place of the
# NVRAM. Left out: the services that drive the hardware.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc none /proc
mount -t sysfs none /sys
mount -t tmpfs none /tmp
for m in mii pcnet32; do insmod /lab/$m.ko; done
[ -c /dev/null ] || mknod /dev/null c 1 3
mkdir -p /tmp/run /tmp/log/lighttpd /tmp/misc /tmp/etc /tmp/graph
ifconfig lo 127.0.0.1 up
ifconfig eth0 192.168.0.1 netmask 255.255.255.0 up
[ -e /lib/libm.so.0 ] || cp /lab/libm.so /lib/libm-0.9.30.so # see pow.c
cp /etc/nvram.default /lab/nvram
# As its own service manager (cli) does.
mkdir -p /tmp/lighttpd /tmp/etc
cp /etc/lighttpd_base.conf /tmp/lighttpd/lighttpd.conf
cp /etc/conf.d/auth_base.conf /tmp/lighttpd/auth.conf
echo 'admin:' > /tmp/lighttpd/lighttpd.user
echo 'root:x:0:0:root:/root:/bin/ash' > /tmp/etc/passwd
echo 'root:x:0:' > /tmp/etc/group
export LD_PRELOAD=/lab/nvram.so
lighttpd -f /etc/lighttpd.conf -m /lib
while :; do sleep 60; done
