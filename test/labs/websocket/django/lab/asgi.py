# Channels routing as its tutorial does it, with and without
# AllowedHostsOriginValidator:
#   /ws/open/     SessionMiddlewareStack only: any origin (vulnerable)
#   /ws/checked/  AllowedHostsOriginValidator: the Origin's host must be in
#                 ALLOWED_HOSTS
import django
from django.core.asgi import get_asgi_application

django.setup()

from channels.generic.websocket import JsonWebsocketConsumer  # noqa: E402
from channels.routing import ProtocolTypeRouter, URLRouter  # noqa: E402
from channels.security.websocket import AllowedHostsOriginValidator  # noqa: E402
from channels.sessions import SessionMiddlewareStack  # noqa: E402
from django.urls import path  # noqa: E402


class Room(JsonWebsocketConsumer):
    def connect(self):
        visitor = self.scope["session"].get("visitor")
        if not visitor:
            self.close()  # before accept: the handshake is refused (403)
            return
        self.accept()
        self.send_json({"type": "hello", "visitor": visitor, "room": self.scope["path"]})


application = ProtocolTypeRouter({
    "http": get_asgi_application(),
    "websocket": URLRouter([
        path("ws/open/", SessionMiddlewareStack(Room.as_asgi())),
        path("ws/checked/", AllowedHostsOriginValidator(SessionMiddlewareStack(Room.as_asgi()))),
    ]),
})
