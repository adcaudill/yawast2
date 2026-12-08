import secrets

from django.http import HttpResponse
from django.urls import path

PAGE = """<!doctype html><title>Rooms</title><h1>Rooms</h1>
<script>
for (const room of ["open", "checked"]) {
  const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/" + room + "/");
  ws.onmessage = (e) => console.log(room, e.data);
}
</script>"""


def index(request):
    request.session.setdefault("visitor", "visitor-" + secrets.token_hex(3))
    return HttpResponse(PAGE)


urlpatterns = [path("", index)]
