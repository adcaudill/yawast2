# Device firmware lab

Router, access point, and NAS firmware, booted in QEMU: the vendor's own
root filesystem and web server, from the vendor's own download, so that the
devices in CISA's known exploited vulnerabilities (`dev-docs/cve.md`'s
device firmware list) can be scanned. No hardware, and nothing privileged:
each device is a virtual machine inside an ordinary container.

| Port | Device | CPU | Known exploited vulnerability |
|---|---|---|---|
| 11050 | D-Link DIR-645 1.04B12 | MIPS | CVE-2015-2051: HNAP's `SOAPAction` runs commands |
| 11051 | D-Link DIR-645 1.05B01 | MIPS | fixed (401) |
| 11052, 11053 (UPnP) | D-Link DIR-868L 1.12B04 | ARM | CVE-2018-6530: `soap.cgi`'s `service` runs commands, on the UPnP port |
| 11054 | NETGEAR WNAP320 2.0.3 | MIPS, big-endian | CVE-2016-1555: `boardDataWW.php`'s `macAddress` runs commands |
| 11055 | NETGEAR WNAP320 3.0.5.0 | MIPS, big-endian | fixed (a redirect to sign in) |
| 11056 | D-Link DNS-320 2.05B08 | ARM | CVE-2019-16057: `login_mgr.cgi`'s `port` runs commands |
| 11057 | NETGEAR R7000 1.0.7.2 | ARM | CVE-2016-6277: the path after `/cgi-bin/;` runs as a command |

```sh
docker compose -f test/labs/firmware/compose.yaml up -d --build
python3 test/labs/firmware/validate.py        # or: validate.py R7000
docker compose -f test/labs/firmware/compose.yaml down
```

`validate.py` asks each injection to sleep, for two lengths of time, and
does nothing else. All seven need 2 to 3 GB of memory; name a service
after `up -d` to run one. The routers are up in seconds, the NAS in about
one minute. Built and run on an arm64 host; the images are meant to build
on amd64 too, untried. A device's console is its container's log. Nothing it writes
is kept: restarting the container is a factory reset.

yawast has no checks for these vulnerabilities yet. The lab is what they
can be written against.

## How it works

`Dockerfile` downloads the firmware (checked against a SHA-256: none is
kept in this repository), `extract.py` finds the squashfs in it, and
`run.sh` boots it with a stock kernel for one of QEMU's boards. The
vendor's kernel isn't used: it expects the device's own chips.
`devices/<name>.sh` takes the place of its init. It mounts what's needed,
gives the network card the device's address, and starts the firmware's own
services, leaving out the switch, Wi-Fi, and flash.

The device can't reach anything, the internet included (`restrict=on` in
`run.sh`), as old firmware calls home, and only its web ports are
forwarded in.

What it took to get each of these running:

* The DIR-645's programs use the FPU, which OpenWrt's MIPS kernel doesn't
  emulate ("Attempted to kill init! exitcode=0x00000004"), so
  little-endian MIPS boots Debian's.
* A device that changes its card's MAC address stops answering, as QEMU's
  network remembers the first one: `MAC` in `compose.yaml` sets the same
  one from the start.
* The DNS-320 reads its buttons through a chip; with no chip, the power
  button reads as held, and it shuts down. `chk_io` is left out.
* The R7000 keeps its settings in NVRAM, through `libnvram.so`. `nvram.c`
  is preloaded in its place, and fills itself from the defaults in the
  firmware's own library.

## Adding a device

1. Find the download, for the last affected version and the first fixed
   one. D-Link (`support.dlink.com/resource/PRODUCTS/`) and NETGEAR
   (`downloads.netgear.com/files/GDC/`) still serve many old models'.
2. Add a service to `compose.yaml`. `ARCH` is the CPU (`file` on the
   firmware's `bin/busybox`): `mipsel`, `mips`, or `arm`. `GUEST` is the
   address the device gives itself.
3. Reuse a file in `devices/`, or write one: read the firmware's `etc/inittab`
   and `etc/init.d/rcS` for how it starts its web server. D-Link's DIR
   routers with `/htdocs/cgibin` share `dlink.sh`: the DIR-865L (1.07.B01,
   `mipsel`) booted, and showed CVE-2018-6530, with nothing new but its
   URL and checksum. NETGEAR's routers with `acosNvramConfig_` functions
   in `libnvram.so` should be close to `r7000.sh`; none but the R7000 has
   been tried.

## What won't work

* Encrypted or scrambled images: `extract.py` finds no squashfs (D-Link's
  DCS-2530L camera, for one).
* Vulnerabilities in what isn't here: Wi-Fi, the switch, the flash, the
  vendor's kernel modules.
* Firmware with no public download, or sold as a licensed virtual machine.

DD-WRT publishes x86 images that boot in QEMU as they are, but its known
exploited vulnerability, CVE-2021-27137, is a memory overflow in UPnP's
discovery over UDP. That can't be proven without crashing it, and isn't a
web request, so it isn't in the lab.
