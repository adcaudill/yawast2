# syntax=docker/dockerfile:1
# A device's firmware, from its vendor's download site, booted by QEMU in full
# system emulation: the vendor's root filesystem under a stock kernel, with
# devices/<name>.sh as its init. See README.md.

ARG ARCH

# The MIPS (little-endian) kernel is Debian's: some firmware uses the FPU,
# which OpenWrt's kernels leave out. The others are OpenWrt's.
FROM debian:trixie-slim AS kernel-mipsel
ADD --chmod=644 --checksum=sha256:7814a3e09dcd75835963be7beeea8e01d8b7db5edcd4dc91e6a2fc1e1b380168 https://snapshot.debian.org/archive/debian/20260801T000000Z/pool/main/l/linux/linux-image-6.1.0-50-4kc-malta_6.1.176-1_mipsel.deb /k.deb
RUN mkdir -p /kernel/modules && dpkg-deb -x /k.deb /k && mv /k/boot/vmlinuz-* /kernel/kernel \
 && for m in mii pcnet32 llc stp bridge; do find /k/lib/modules -name "$m.ko" -exec mv {} /kernel/modules/ \; ; done

FROM debian:trixie-slim AS kernel-mips
ADD --chmod=644 --checksum=sha256:6fbb7dc76ac99a6657dae37b051dbbeea2e7550d053ddac76d9b68b5af2040c7 https://downloads.openwrt.org/releases/24.10.0/targets/malta/be/openwrt-24.10.0-malta-be-vmlinux.elf /kernel/kernel
ADD --chmod=644 --checksum=sha256:293fdf55c15a471ff7fec5aa6b85f576b6f1d1816f30b70883b5addc0948a087 https://downloads.openwrt.org/releases/24.10.0/targets/malta/be/openwrt-24.10.0-malta-be-default-rootfs.tar.gz /r.tgz
RUN mkdir /kernel/modules && tar -xzf /r.tgz -C /kernel/modules --strip-components=4 ./lib/modules/6.6.73/mii.ko ./lib/modules/6.6.73/pcnet32.ko

FROM debian:trixie-slim AS kernel-arm
ADD --chmod=644 --checksum=sha256:b96c101fa0908f2c4d3cc2626f7da3e86b6f196a6408c3fe5b1c7b45b0963823 https://downloads.openwrt.org/releases/24.10.0/targets/armsr/armv7/openwrt-24.10.0-armsr-armv7-generic-kernel.bin /kernel/kernel
RUN mkdir /kernel/modules

FROM debian:trixie-slim AS tools
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-lzo cpio gzip e2fsprogs curl ca-certificates gcc-arm-linux-gnueabi gcc-mips-linux-gnu gcc-mipsel-linux-gnu
# sasquatch: unsquashfs, with the vendors' variants of squashfs.
RUN set -e; case $(dpkg --print-architecture) in \
      amd64) s=efbc92bd27594e01211e1b582f105a463a0017360a0746a93de3f283906ade95;; \
      arm64) s=28e57a4ff545da32a65c3e061ff8a51e5ebaa5d170985c49f0b3eef08923476e;; \
    esac; curl -fsSLo /s.deb "https://github.com/onekey-sec/sasquatch/releases/download/sasquatch-v4.5.1-6/sasquatch_1.0_$(dpkg --print-architecture).deb"; \
    echo "$s  /s.deb" | sha256sum -c && apt-get install -y /s.deb && rm /s.deb
COPY extract.py nvram.c msg.c pow.c ifname.c files.c insmod.c tplink.c dgn2200.c /lab/
# The stand-ins, for ARM and big-endian MIPS: NVRAM, message queues, and ip.
RUN set -e; mkdir -p /lab/arm /lab/mips; o="-Os -fPIC -shared -nostdlib -ffreestanding -fno-stack-protector -Wl,--hash-style=sysv"; \
    for f in nvram msg ifname; do \
      arm-linux-gnueabi-gcc $o -march=armv7-a -marm -mfloat-abi=soft -o /lab/arm/$f.so /lab/$f.c; \
      mips-linux-gnu-gcc $o -march=mips32r2 -msoft-float -o /lab/mips/$f.so /lab/$f.c; done; \
    mips-linux-gnu-gcc $o -march=mips32r2 -msoft-float -o /lab/mips/libm.so /lab/pow.c; \
    mips-linux-gnu-gcc $o -march=mips32r2 -msoft-float -o /lab/mips/files.so /lab/files.c; \
    mips-linux-gnu-gcc $o -march=mips32r2 -msoft-float -o /lab/mips/tplink.so /lab/tplink.c; \
    mips-linux-gnu-gcc $o -march=mips32r2 -msoft-float -o /lab/mips/dgn2200.so /lab/dgn2200.c; \
    mkdir /lab/mipsel; mipsel-linux-gnu-gcc $o -march=mips32r2 -msoft-float -o /lab/mipsel/files.so /lab/files.c; \
    for a in mips mipsel; do \
      $a-linux-gnu-gcc -Os -static -nostdlib -ffreestanding -fno-stack-protector -mno-abicalls -fno-pic \
        -march=mips32r2 -o /lab/$a/insmod /lab/insmod.c; \
    done

FROM kernel-${ARCH} AS kernel

FROM tools AS image
ARG DEVICE ARCH FIRMWARE SHA256
RUN curl -fsSL --retry 3 -A Mozilla/5.0 -o /fw "$FIRMWARE" && echo "$SHA256  /fw" | sha256sum -c
COPY --from=kernel /kernel /kernel
COPY devices/${DEVICE}.sh /lab/init
# No network: what's unpacked is the vendor's. A firmware with a ramdisk
# (the DNS-320) boots from that, with the squashfs mounted inside it.
# A file that can't be unpacked is left out (the DIR-866L has two).
RUN --network=none set -e; mkdir /w; python3 -I /lab/extract.py /fw /w; r=/w/root; \
    if [ -f /w/ramdisk ]; then mkdir $r /w/m; debugfs -R "rdump / $r" /w/ramdisk 2>/dev/null; \
      sasquatch -no-xattrs -f -d /w/m /w/squashfs >/dev/null; mkdir -p $r/usr/local/modules; cp -a /w/m/. $r/usr/local/modules/; \
    elif [ -f /w/rootfs.tar ]; then mkdir $r; tar -xf /w/rootfs.tar -C $r; \
    else sasquatch -no-xattrs -ignore-errors -no-exit-code -d $r /w/squashfs >/dev/null; [ -d $r/bin ]; fi; \
    mkdir -p $r/lab $r/proc $r/sys $r/dev; cp /lab/init $r/lab/; cp /lab/$ARCH/* /kernel/modules/* $r/lab/ 2>/dev/null || true; \
    chmod 755 $r/lab/init; mkdir /image; \
    if [ "$ARCH" = mipsel ]; then (cd $r && find . | cpio -o -H newc --quiet | gzip -1) > /image/initrd; \
    else mke2fs -q -t ext4 -d $r /image/disk 384M; fi

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends qemu-system-mips qemu-system-arm ipxe-qemu socat curl \
 && rm -rf /var/lib/apt/lists/*
ARG ARCH GUEST MAC=52:54:00:12:34:56
ENV ARCH=${ARCH} GUEST=${GUEST} MAC=${MAC}
COPY run.sh /run.sh
COPY --from=kernel /kernel/kernel /image/kernel
COPY --from=image /image /image
USER nobody
HEALTHCHECK --interval=5s --timeout=4s --start-period=90s --retries=6 CMD curl -so /dev/null http://127.0.0.1:8080/
ENTRYPOINT ["bash", "/run.sh"]
