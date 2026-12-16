# Server clock lab

For `http.clock` (SC-45, clocks synchronized): Python's HTTP server under
libfaketime.

| Port | Clock | Expected |
|---|---|---|
| 9591 | ten minutes behind | `http.clock-skew` |
| 9592 | the real clock | nothing |

```sh
docker compose up -d --build
./validate.py /path/to/yawast
docker compose down
```

nginx isn't used: its worker processes lose libfaketime's shift.
