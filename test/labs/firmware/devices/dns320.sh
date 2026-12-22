#!/bin/sh
# D-Link's DNS-320 and DNS-320L NAS: the firmware's own system_init, with the factory's
# configuration where the flash would be, and without chk_io, which reads the
# buttons (with none, the power button reads as held, and it shuts down).
# The DNS-320L's mount and ip are in the squashfs (/usr/local/modules).
export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/modules/sbin
export LD_LIBRARY_PATH=/usr/local/modules/lib:/usr/local/modules/usrlib
mount -t proc none /proc
mount -t sysfs sysfs /sys
mount -t tmpfs none /dev
mknod /dev/null c 1 3; mknod /dev/zero c 1 5; mknod /dev/random c 1 8; mknod /dev/urandom c 1 9
mknod /dev/tty c 5 0; mknod /dev/console c 5 1; mknod /dev/ptmx c 5 2
chmod 666 /dev/*
mkdir /dev/pts; mount -t devpts none /dev/pts
mkdir -p /usr/local/config
cp /usr/local/modules/default/* /usr/local/config/
printf '#!/bin/sh\n' > /usr/local/modules/usrsbin/chk_io
ip link set eth0 name egiga0 || /usr/local/modules/sbin/ip link set eth0 name egiga0
unset LD_LIBRARY_PATH
sh /usr/local/modules/script/system_init &
while :; do ifconfig egiga0 192.168.0.32 netmask 255.255.255.0 up; sleep 10; done
