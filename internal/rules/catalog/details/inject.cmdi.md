---
impact: >-
  An attacker runs operating-system commands on the server with the
  application's privileges: reading files and secrets, installing malware or
  cryptominers, and moving on to other systems the server can reach. This is
  usually a complete compromise of the server.
---
The application passes the parameter to a shell (`sh -c`, `cmd.exe /c`,
`system()`, backticks, `exec` with a command string), and shell syntax in the
value (`;`, `|`, `&&`, `$(...)`, backticks) runs commands of the attacker's
choice. yawast confirms it by having the shell join a split marker, which
plain reflection cannot produce, or, for blind injection, with a delay.

## How to fix it

Avoid the shell: call the program directly with an argument list, so the
value is one argument whatever it contains.

```python
subprocess.run(["ping", "-c", "1", host], check=True)   # not shell=True
```

```javascript
execFile("ping", ["-c", "1", host]);                     // not exec(`ping ${host}`)
```

Validate the value against what it should be (a host name, an IP address)
before using it, and add `--` before user-supplied arguments so they cannot be
read as options. Better still, use a library for the task (DNS lookups, image
conversion) instead of a command.
