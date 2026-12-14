# SSH servers

| Port | Server | Configuration |
|---|---|---|
| 2201 | OpenSSH (Alpine 3.21) | public keys only |
| 2202 | OpenSSH (Debian 12's package) | default |
| 2203 | OpenSSH (Ubuntu 22.04's package) | default |
| 2204 | OpenSSH 9.3p1, built from source | for old clients: passwords, CBC and 3DES, SHA-1 key exchange and MACs, `ssh-rsa`, a 1024-bit RSA host key |
| 2205 | Dropbear (Alpine 3.21) | default |
| 2206 | Erlang/OTP 27.3.2 (ssh 5.2.9) | `ssh:daemon` with a password user |
| 2207 | OpenSSH 10.6p1, built on Alpine (musl, no PAM) | `alpine` with password field `*`, `lab` with a SHA-512 password: CVE-2026-123158 |
| 2208 | OpenSSH 10.6p2, built the same way | fixed |

```sh
docker compose -f test/labs/ssh/compose.yaml up -d --build
for p in 2201 2202 2203 2204 2205 2206; do yawast ssh 127.0.0.1:$p; done
for p in 2207 2208; do yawast ssh 127.0.0.1:$p --level dangerous; done
docker compose -f test/labs/ssh/compose.yaml down
```

## Results

| Port | Found |
|---|---|
| 2201 | `ssh.mac.sha1`; `ssh.openssh.cve-2025-26466` tentative (the banner, `OpenSSH_9.9`, doesn't say whether it's 9.9p2); `software.outdated` |
| 2202 | `ssh.auth.password`, `ssh.mac.sha1`, `software.outdated` tentative; regreSSHion not reported (`Debian-2+deb12u10` is fixed) |
| 2203 | the same; regreSSHion not reported (`Ubuntu-3ubuntu0.18` is fixed) |
| 2204 | `ssh.openssh.cve-2024-6387`, `ssh.terrapin`, `ssh.kex.weak`, `ssh.cipher.weak`, `ssh.cipher.cbc`, `ssh.mac.weak`, `ssh.mac.sha1`, `ssh.hostkey-alg.sha1`, `ssh.hostkey.weak` (RSA 1024), `ssh.auth.password`, `software.outdated` |
| 2205 | `ssh.auth.password`, `ssh.kex.weak`, `ssh.hostkey-alg.sha1`, `ssh.mac.sha1`, `ssh.kex.no-post-quantum`, `software.outdated` |
| 2207 | at `--level dangerous`, `ssh.openssh.cve-2026-123158` certain: a 300-byte random password signed in to `alpine` (the server logs the sign-in, then the connection closing) |
| 2208 | `ssh.openssh.cve-2026-123158` tentative only: `alpine` and `root` refused the long password, but the banner (`OpenSSH_10.6`) doesn't show the patch level |
| 2206 | `ssh.erlang.cve-2025-32433`, `ssh.auth.password` (password and keyboard-interactive), `ssh.cipher.weak`, `ssh.cipher.cbc`, `ssh.mac.sha1`, `ssh.kex.no-post-quantum` |

No password, answer, or key is sent to any of them: the sign-in methods are
learned from what each server asks for. The targets are addresses, so
SSHFP isn't checked here (unit tests cover it with a fake resolver).

OpenSSH 9.8 and later drop a scanner's connections for about 19 seconds
after it asks about a user who doesn't exist (`PerSourcePenalties`): the
sshole test waits that out. Before it did, the long-password attempts never
reached the server.
