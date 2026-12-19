# Shell-less images lab

The classic injection mistakes on Chainguard's minimal images, which have no
shell: what a scan can find, and prove, when there's no `/bin/sh` to run an
injected command.

| Port | App | Image | Programs |
|---|---|---|---|
| 10700 | Flask (`python/`) | `cgr.dev/chainguard/python:latest` | no shell; Python and a few library tools |
| 10701 | Express (`node/`) | `cgr.dev/chainguard/node:latest-slim` | no shell; eight programs (`node:latest` ships BusyBox, with a shell) |

Each app has a ping page that builds a shell command from its input
(`subprocess.run(..., shell=True)`, `child_process.exec`), a calculator that
`eval`s its input, and (Python) a greeting rendered as a Jinja2 template
built from its input. Errors come back as the exception's text (Python) or
the error object as JSON (Node), as many apps answer them. Each app's
dependencies are installed on Chainguard's `-dev` (or full) image and copied
onto the minimal one.

```sh
docker compose -f test/labs/shellless/compose.yaml up -d --build
python3 test/labs/shellless/validate.py
docker compose -f test/labs/shellless/compose.yaml down
```

## What a scan finds

| Flaw | Python | Node |
|---|---|---|
| Code injection (`/calc`, `eval`) | `inject.code`, certain | `inject.code`, certain |
| Template injection (`/greet`, Jinja2) | `inject.ssti`, certain | (none) |
| Shell command built from input (`/ping`) | `inject.cmdi.no-shell`, tentative | `inject.cmdi.no-shell`, firm |
| Command injection proved | no | no |

- **Code and template injection don't need a shell.** The interpreter
  computes what it's sent, and has everything a shell command would give
  an attacker (files, the network, the environment, the process itself):
  the image's lack of programs doesn't limit them. Both are proved as on
  any image.
- **Shell command injection can't run, so it can't be proved.** Every
  request to the ping page fails before any command runs: the runtime
  can't start `/bin/sh`. Output, a delay or a DNS lookup from an injected
  command (how `inject.cmdi` proves it) can't happen; neither can the
  attack.
- **What can be shown is the code flaw.** The error for the missing shell
  names it: Node's names the command line too (`spawnargs`, `cmd`), with
  the input in it as sent (`ping -c 1 127.0.0.1;yw…`): the input is put in a
  shell command, firm. Python's names only the missing shell (`[Errno 2] No
  such file or directory: '/bin/sh'`), the same whatever the input: the
  page runs a shell command, tentative. `inject.cmdi.no-shell` reports
  either, at medium severity: nothing runs now, and on an image with a
  shell (a base image changed, a `-dev` image used to debug) the same code
  is command injection. Once the shell is known to be missing, the delay
  and lookup probes aren't sent for that input.
- An app that hides its errors shows nothing of the ping page's flaw: its
  page fails the same with or without an injection.
