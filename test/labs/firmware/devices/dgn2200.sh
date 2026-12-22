#!/bin/sh
# NETGEAR's DGN2200 modem router: its httpd alone, with nvram.c's library in
# place of the NVRAM it keeps its settings in.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc none /proc
mount -t sysfs none /sys
mount -t tmpfs none /tmp
mount -t tmpfs none /dev
mknod /dev/null c 1 3; mknod /dev/zero c 1 5; mknod /dev/random c 1 8; mknod /dev/urandom c 1 9
mknod /dev/tty c 5 0; mknod /dev/console c 5 1; mknod /dev/hda b 3 0
ln -s /dev/null /dev/acos_nat_cli
chmod 666 /dev/null /dev/zero /dev/random /dev/urandom /dev/tty
/lab/insmod /lab/mii.ko /lab/pcnet32.ko
mkdir -p /tmp/var/run /tmp/var/lock /tmp/www /tmp/etc
# Already set up: a new one sends every page to its setup wizard.
printf 'blank_state=0\nlan_ipaddr=192.168.0.1\nlan_ifname=br0\nlan_netmask=255.255.255.0\nhttp_username=admin\nhttp_passwd=password\nhttp_lanport=80\nhttp_rmport=8080\nhttp_rmenable=0\nusb_wan_http_port=8081\nusb_wan_http_enable=0\nhttp_timeout=5\n' > /lab/nvram
ifconfig lo 127.0.0.1 up
ifconfig eth0 up
brctl addbr br0; brctl addif br0 eth0
ifconfig br0 192.168.0.1 netmask 255.255.255.0 up
cd /www
export LD_PRELOAD="/lab/nvram.so /lab/dgn2200.so"
while :; do
	httpd -S -E /usr/sbin/ca.pem /usr/sbin/httpsd.pem
	sleep 3
	# It goes into the background; when it dies, it's started again.
	while kill -0 $(cat /var/run/httpd.pid) 2>/dev/null; do sleep 2; done
done
