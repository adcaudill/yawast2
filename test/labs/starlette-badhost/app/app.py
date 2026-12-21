# A Starlette app whose middleware lets public paths through by
# request.url.path and asks for a token elsewhere, as many FastAPI and
# Starlette apps do: /admin (linked from the home page) answers 401
# without it.
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

PUBLIC = {"/", "/login", "/health"}


class TokenGate(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.url.path in PUBLIC or request.headers.get("authorization") == "Bearer lab-only-token":
            return await call_next(request)
        return JSONResponse({"detail": "Not authenticated"}, status_code=401)


async def home(request):
    return HTMLResponse('<html><body><h1>Lab API</h1><a href="/admin">Admin</a> <a href="/login">Sign in</a></body></html>')


async def login(request):
    return HTMLResponse("<html><body><form method=post><input name=token></form></body></html>")


async def health(request):
    return JSONResponse({"status": "ok"})


async def admin(request):
    return JSONResponse({"users": ["labadmin"], "secret": "lab-admin-panel"})


app = Starlette(routes=[Route("/", home), Route("/login", login), Route("/health", health), Route("/admin", admin)],
                middleware=[Middleware(TokenGate)])
