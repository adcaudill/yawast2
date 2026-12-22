#!/bin/bash
# Boots the image. The guest has one network card, on a network QEMU makes up:
# restrict=on keeps it from reaching anything (old firmware calls home), and
# only its web ports are forwarded in: 80 as 8080, 443 as 8443, and 49152
# (UPnP's SOAP on D-Links) as 8152. socat takes the connections first, so that
# QEMU sees them come from this host, and the guest from its own LAN: it has no
# route to anywhere else. The guest's console is the container's log.
set -e
case $ARCH in
  mipsel) args=(qemu-system-mipsel -M malta -vga none -cpu 74Kf -initrd /image/initrd); nic=pcnet; con=ttyS0; root="rdinit=/lab/init";;
  mips)   args=(qemu-system-mips -M malta -vga none -cpu 24Kc -drive file=/image/disk,format=raw,if=ide); nic=pcnet; con=ttyS0; root="root=/dev/sda rootwait init=/lab/init";;
  arm)    args=(qemu-system-arm -M virt -cpu "${CPU:-cortex-a15}" -drive file=/image/disk,format=raw,if=none,id=d -device virtio-blk-device,drive=d); nic=virtio-net-device; con=ttyAMA0; root="root=/dev/vda rootwait init=/lab/init";;
esac
for p in 8080 8443 8152; do socat "TCP-LISTEN:$p,fork,reuseaddr" "TCP:127.0.0.1:1$p" 2>/dev/null & done

# -snapshot: writes go to a temporary file, so a restart is a factory reset.
exec "${args[@]}" -snapshot -m 256 -kernel /image/kernel -append "$root rw quiet panic=1 console=$con" \
  -netdev "user,id=n,restrict=on,net=${GUEST%.*}.0/24,host=${GUEST%.*}.254,dns=${GUEST%.*}.253,hostfwd=tcp:127.0.0.1:18080-$GUEST:80,hostfwd=tcp:127.0.0.1:18443-$GUEST:443,hostfwd=tcp:127.0.0.1:18152-$GUEST:49152" \
  -device "$nic,netdev=n,mac=$MAC" -nographic -no-reboot </dev/null
