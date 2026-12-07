---
impact: >-
  An attacker reads any file the application can: source code, configuration
  with database passwords and API keys, private keys, and other users' files.
  Where the file is included as code (PHP `include`), it can lead to remote
  code execution.
---
The application builds a file path from the parameter, and `../` sequences
(or an absolute path) in it reach files outside the intended directory.
yawast confirms it by reading a file every system has (`/etc/passwd`,
`win.ini`) and finding its content in the response; the finding's `technique`
names how, including filter bypasses such as `....//` or encoded slashes. On
Java sites it also reads the application's `/WEB-INF/web.xml`: a servlet's
own file lookups (`getResourceAsStream`, `getRealPath`) can't leave the
application, but reach `WEB-INF`, with its configuration, classes, and
libraries (techniques `java-root` and `java-relative-1` to `-4`, the
directories climbed).

## How to fix it

Do not build paths from input. Map what the user may choose to files you
control: an ID or a name looked up in a table or an allowlist. When a path is
unavoidable, resolve it and check that the result is inside the base
directory:

```python
base = Path("/srv/downloads").resolve()
target = (base / name).resolve()
if not target.is_relative_to(base):
    abort(404)
```

```go
// Go 1.24+: os.Root confines every open to the directory.
root, _ := os.OpenRoot("/srv/downloads")
f, err := root.Open(name)
```

Never pass input to `include`, `require`, or template loaders.
