---
layout: doc
title: SSH servers
permalink: /ssh/
description: Check an SSH server with yawast ssh — its software and known vulnerabilities, algorithms, host keys, sign-in methods, and SSHFP records.
lede: "`yawast ssh` connects to an SSH server without signing in and reports what it shows: the software and its known vulnerabilities, the cryptography it offers, its host keys, and how it lets users sign in."
---

```sh
yawast ssh bastion.example.com          # port 22
yawast ssh git.example.com:2222
yawast ssh 192.0.2.10 --format json
```

yawast never signs in. It reads what any client sees: the server's
identification, its key exchange offer (sent before encryption), its host
keys (by stopping each handshake once the key is shown), and the
authentication methods it asks a made-up user for. To learn those, it
records that the server asked for a password or an answer, and stops: no
password, answer, or key is ever sent.

## What it reports

| Check | Reports |
|---|---|
| `ssh.server` | The identification (software, version, protocol), and SSH protocol 1 (`ssh.protocol.v1`) |
| `ssh.algorithms` | Weak key exchange (SHA-1, 1024-bit groups), broken ciphers (3DES, RC4, Blowfish) and CBC modes, weak and SHA-1 MACs, SHA-1 host key signatures (`ssh-rsa`, `ssh-dss`), no post-quantum key exchange, and **Terrapin** (CVE-2023-48795: ChaCha20-Poly1305 or CBC with an encrypt-then-MAC MAC, without strict key exchange) |
| `ssh.hostkeys` | Each host key's type, size, and SHA256 fingerprint (as `ssh-keygen -l` shows it); RSA keys under 2048 bits, DSA keys, ROCA keys, and Debian's weak keys (with `--debian-weak-keys`) |
| `ssh.auth` | The sign-in methods offered, and the message shown before signing in; password sign-in (keyboard-interactive counts unless it asks only for a one-time code), and sign-in without any credential |
| `ssh.vulnerabilities` | Known vulnerabilities of the version: OpenSSH regreSSHion (CVE-2024-6387), the 9.1p1 double free (CVE-2023-25136), the ping exhaustion (CVE-2025-26466), and user enumeration (CVE-2018-15473, CVE-2016-6210); libssh's authentication bypass (CVE-2018-10933); Erlang/OTP's pre-authentication code execution (CVE-2025-32433); and Dropbear before 2016.74 |
| `ssh.software` | OpenSSH or Dropbear older than the latest release (`software.outdated`) |
| `ssh.sshole` | **`--level dangerous` only.** CVE-2026-123158 ("sshole"): sshd before 10.6p2 on musl without PAM (Alpine) signs in an account whose password field is `*` with any password of 257 to 1024 bytes. Where the version and password sign-in allow it, it sends `alpine` and `root` a short wrong password and then 300 random bytes on one connection; a sign-in is reported and the connection closed at once, with no session opened |
| `ssh.sshfp` | For a host name: no SSHFP records, records matching none of the host keys, or records in a zone without DNSSEC |

Observations record the server (`ssh.server`), every algorithm it offers
(`ssh.algorithms`), each host key (`ssh.hostkey`), and its sign-in methods
(`ssh.auth`).

## Versions and distributions

Vulnerabilities found by version are firm for an upstream build. A
distribution's build says so in the identification
(`OpenSSH_8.9p1 Ubuntu-3ubuntu0.18`) and often carries fixes without a new
upstream version. Where yawast knows the distribution's fixed build (for
regreSSHion: Debian 12's `2+deb12u3`, and Ubuntu 22.04's, 23.10's, and
24.04's), it compares; otherwise the finding is tentative, to confirm with
the vendor. Recent OpenSSH identifications also leave out the portable patch
level (`OpenSSH_9.9`, not `9.9p2`): where that decides, the finding is
tentative too.

## CVE-2026-123158 (sshole)

Only a sign-in shows it: the banner can't show musl, and Alpine's fixed
packages keep the upstream version. So at every level, a server whose
version is before 10.6p2, whose banner names no glibc distribution, and that
offers password sign-in is reported as tentative. With `--level dangerous`,
`ssh.sshole` tries the two accounts the researchers name as having `*` on
Alpine (`alpine`, in its tiny-cloud images, and `root`, which takes
passwords only with `PermitRootLogin yes`). A sign-in makes the finding
certain; yawast disconnects at once and does nothing with it. A real
password never matches 300 random bytes, so no other account can be let in;
the attempts do show in the server's logs as two failed sign-ins per
account.

OpenSSH 9.8 and later penalize an address that fails to sign in, or asks
about a user who doesn't exist, by dropping its connections for a while
(`PerSourcePenalties`). yawast waits that out and tries again, and says so
when it couldn't test an account.

## Options

`--timeout` bounds each connection, `--debian-weak-keys` checks RSA host
keys against Debian's lists, `--dns-server` picks the resolver for SSHFP,
and `--compliance pci-dss` frames the findings by PCI DSS requirements.
