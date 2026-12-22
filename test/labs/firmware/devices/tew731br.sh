#!/bin/sh
# TRENDnet's TEW-731BR, version 2: ncc2 (the settings, and the pages that
# aren't files) and the web server it starts, on an empty flash, which it
# fills with the factory's settings. Left out: the switch, Wi-Fi, and the WAN.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc none /proc
mount -t sysfs none /sys
mount -t tmpfs none /var
/lab/insmod /lab/mii.ko /lab/pcnet32.ko
mkdir -p /var/tmp /var/web /var/log /var/run /var/lock /var/system /var/dnrd /var/lib/misc /var/ppp/peers /var/1x /var/spool/cron/crontabs
for n in 0 1 2 3 4; do
  rm -f /dev/mtd$n /dev/mtdblock$n; : > /dev/mtdblock$n; : > /dev/mtd$n
done
ifconfig lo 127.0.0.1 up
ifconfig eth0 up
brctl addbr br0; brctl addif br0 eth0
ifconfig br0 192.168.10.1 netmask 255.255.255.0 up
LD_PRELOAD=/lab/files.so ncc2 &
while :; do sleep 60; done
