# Device firmware lab

Router, access point, and NAS firmware, booted in QEMU: the vendor's own
root filesystem and web server, from the vendor's own download, so that the
devices in CISA's known exploited vulnerabilities (`dev-docs/cve.md`'s
device firmware list) can be scanned. No hardware, and nothing privileged:
each device is a virtual machine inside an ordinary container.

| Port | Service | Device | CPU | Known exploited vulnerabilities, and what finds them |
|---|---|---|---|---|
| 11050 | `dir645-104` | D-Link DIR-645 1.04B12 | MIPS | CVE-2015-2051, CVE-2021-40655, CVE-2024-0769: `apps.dlink-router` |
| 11051 | `dir645-105` | D-Link DIR-645 1.05B01 | MIPS | CVE-2015-2051 fixed (401); CVE-2021-40655 and CVE-2024-0769 aren't |
| 11052, 11053 (UPnP) | `dir868l` | D-Link DIR-868L 1.12B04 | ARM | CVE-2021-40655, CVE-2024-0769; on the UPnP port, CVE-2018-6530, CVE-2019-17621: `apps.dlink-router` |
| 11062 | `dir866l` | D-Link DIR-866L 1.03B04 | MIPS, big-endian | CVE-2019-16920: `apps.dlink-router` |
| 11063 | `dns320-200` | D-Link DNS-320 2.00 | ARM | CVE-2020-25506: `apps.dlink-nas`, proven at intrusive |
| 11056 | `dns320` | D-Link DNS-320 2.05B08 | ARM | CVE-2019-16057: `inject.cmdi` at intrusive, from the sign-in form; CVE-2020-25506 fixed (404) |
| 11058 | `dns320l` | D-Link DNS-320L 1.11B01 | ARM | CVE-2024-3272, CVE-2024-3273: `apps.dlink-nas` |
| 11054 | `wnap320-203` | NETGEAR WNAP320 2.0.3 | MIPS, big-endian | CVE-2016-1555: `apps.netgear` |
| 11055 | `wnap320-305` | NETGEAR WNAP320 3.0.5.0 | MIPS, big-endian | fixed (a redirect to sign in) |
| 11057 | `r7000` | NETGEAR R7000 1.0.7.2 | ARM | CVE-2016-6277: `apps.netgear` |
| 11066 | `r8500` | NETGEAR R8500 1.0.2.26 | ARM | CVE-2016-6277, CVE-2017-5521: `apps.netgear` |
| 11067 | `r8500-fixed` | NETGEAR R8500 1.0.2.100 | ARM | both fixed |
| 11064 | `tew731br` | TRENDnet TEW-731BR (version 2) 2.01b01 | MIPS, big-endian | CVE-2015-1187: `apps.trendnet` |
| 11065 | `tew731br-202` | TRENDnet TEW-731BR (version 2) 2.02b01 | MIPS, big-endian | CVE-2015-1187 still, after a newline: the published payloads are refused |
| 11059 | `vigor2960-144` | DrayTek Vigor2960 1.4.4 | ARM | CVE-2020-8515; CVE-2020-15415 at intrusive: `apps.draytek` |
| 11060 | `vigor2960-151` | DrayTek Vigor2960 1.5.1 | ARM | CVE-2020-8515 fixed; CVE-2020-15415 isn't, though NVD says so |
| 11061 | `ac15` | Tenda AC15 15.03.05.19 | ARM | CVE-2020-10987: `apps.tenda` |
| 11080 | `ax21` | TP-Link Archer AX21 (V1.20) 200518 | ARM | CVE-2023-1389: `apps.tplink` at intrusive |
| 11083 | `ax21-fixed` | TP-Link Archer AX21 (V1.20) 230426 | ARM | fixed |
| 11081 | `wr841n-150104` | TP-Link TL-WR841N (V9) 150104 | MIPS, big-endian | CVE-2015-3035: `http.static-traversal` |
| 11082 | `wr841n-150310` | TP-Link TL-WR841N (V9) 150310 | MIPS, big-endian | fixed |
| 11084 | `gt-ac2900` | ASUS GT-AC2900 386.41793 | ARM | CVE-2021-32030: `apps.asus` |
| 11085 | `gt-ac2900-fixed` | ASUS GT-AC2900 386.45956 | ARM | fixed |
| 11086 | `dgn2200` | NETGEAR DGN2200 (V1) 1.0.0.50 | MIPS, big-endian | CVE-2017-6077, CVE-2017-6334: `apps.netgear`, signed in (`admin`, `password`) |

```sh
python3 test/labs/firmware/validate.py        # or: validate.py dns320
```

`validate.py` starts each device, scans it with yawast, compares the
findings with the table, and removes it: one at a time, to spare
memory (each device gets 256 MB, and QEMU takes its own). To keep one up:

```sh
docker compose -f test/labs/firmware/compose.yaml up -d --build r7000
```

The routers are up in seconds, a NAS within a minute, the TL-WR841N in a
minute and a half. Built and run on an
arm64 host; the images are meant to build on amd64 too, untried. A device's
console is its container's log. Nothing it writes is kept: restarting the
container is a factory reset.

The general checks were tried on each first, from the front page and from
the vulnerable page itself. CVE-2019-16057 is in a form they reach,
CVE-2015-3035 is a traversal they try, and `inject.cmdi` finds CVE-2017-6077
when started at the DGN2200's `/DIAG_diag.htm`; the others are in headers, paths, other ports, or pages nothing links to before
signing in, and have checks of their own.

## How it works

`Dockerfile` downloads the firmware (checked against a SHA-256: none is
kept in this repository), `extract.py` finds the root filesystem in it, and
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
* That program is in another directory in the 2.00 release, which also has
  nothing that renames the network card: `ifname.c`, preloaded, does.
* The R7000 and the AC15 keep their settings in NVRAM, through
  `libnvram.so`. `nvram.c` is preloaded in its place, and fills itself from
  the defaults in the firmware's own library.
* The TEW-731BR's own `insmod` is too old for this kernel's modules:
  `insmod.c`. Its `ncc2` reads files that drivers make without looking
  whether they opened: `files.c`, preloaded, gives it empty ones.
* The AC15's web server tells another program about each change through a
  System V message queue, which the kernel here leaves out, and tries for 30
  seconds: `msg.c` takes the messages.
* The Vigor2960's firmware is a UBIFS image, which `extract.py` reads, and
  its web interface is in a zip that its boot unpacks.
* The TL-WR841N's web server waits on the flash and on a TFTP server: `tplink.c`
  answers for the first and leaves the second out. It answers only requests
  with its own address as `Referer`.
* ASUS's programs need newer instructions than the other ARM devices' CPU has
  (`CPU: max` in `compose.yaml`), and five refused tokens lock the sign-in for
  five minutes.
* The DGN2200 keeps its settings in memory that a driver shares: `dgn2200.c`
  makes it. Its web server can crash under a scan; the device's script starts
  it again.
* Two files in the DIR-866L's image can't be unpacked. One is `libm`:
  `pow.c` has the functions its programs use.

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
   in `libnvram.so` run on `r7000.sh`: the R8500 does with
   nothing new. The R6400 (1.0.1.12) starts too, but there and on the R7000
   CVE-2017-5521's page answers that its number has expired.

## What won't work

* Encrypted or scrambled images: `extract.py` finds no squashfs (D-Link's
  DCS-2530L camera, and DrayTek's 1.5.1.1 and later, with CVE-2024-12987).
* Firmware whose management program depends on its Wi-Fi driver. D-Link's
  DIR-810L (revisions A, B and C), DIR-626L and DIR-836L (CVE-2015-1187,
  CVE-2021-45382) start their web server, then `ncc` crashes reading the
  driver's state. TRENDnet's TEW-731BR, on another chip, doesn't.
* Broadcom's DSL routers: everything in the DSL-2750B (CVE-2016-20017)
  waits for a program that stops without `/dev/brcmboard`.
* TRENDnet's devices with Realtek's SDK (CVE-2021-35395). Their web servers do
  start, with the settings and pages from the firmware written to a file in
  the flash's place, but neither gives access to the vulnerable forms: the
  TEW-736RE only takes a form that a page of its own holds, and none holds
  these, and the TEW-820AP (1.00B16) refused each one, signed in too.
* Vulnerabilities in what isn't here: Wi-Fi, the switch, the flash, the
  vendor's kernel modules.
* Firmware with no public download, or sold as a licensed virtual machine.

DD-WRT publishes x86 images that boot in QEMU as they are, but its known
exploited vulnerability, CVE-2021-27137, is a memory overflow in UPnP's
discovery over UDP. That can't be proven without crashing it, and isn't a
web request, so it isn't in the lab.
