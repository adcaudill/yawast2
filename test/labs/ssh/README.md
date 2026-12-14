# SSH servers

| Port | Server | Configuration |
|---|---|---|
| 2201 | OpenSSH (Alpine 3.21) | public keys only |
| 2202 | OpenSSH (Debian 12's package) | default |
| 2203 | OpenSSH (Ubuntu 22.04's package) | default |
| 2204 | OpenSSH 9.3p1, built from source | for old clients: passwords, CBC and 3DES, SHA-1 key exchange and MACs, `ssh-rsa`, a 1024-bit RSA host key |
| 2205 | Dropbear (Alpine 3.21) | default |
| 2206 | Erlang/OTP 27.3.2 (ssh 5.2.9) | `ssh:daemon` with a password user |

```sh
docker compose -f test/labs/ssh/compose.yaml up -d --build
for p in 2201 2202 2203 2204 2205 2206; do yawast ssh 127.0.0.1:$p; done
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
| 2206 | `ssh.erlang.cve-2025-32433`, `ssh.auth.password` (password and keyboard-interactive), `ssh.cipher.weak`, `ssh.cipher.cbc`, `ssh.mac.sha1`, `ssh.kex.no-post-quantum` |

No password, answer, or key is sent to any of them: the sign-in methods are
learned from what each server asks for. The targets are addresses, so
SSHFP isn't checked here (unit tests cover it with a fake resolver).
