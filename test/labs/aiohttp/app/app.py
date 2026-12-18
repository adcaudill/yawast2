# An aiohttp app serving static files with follow_symlinks=True: before
# 3.9.2 the static route doesn't contain ../ then (CVE-2024-23334).
from aiohttp import web


async def index(request):
    return web.Response(text='<html><body>yawast aiohttp lab<script src="/static/app.js"></script></body></html>',
                        content_type="text/html")

app = web.Application()
app.router.add_get("/", index)
app.router.add_static("/static/", "static", follow_symlinks=True)
web.run_app(app, host="0.0.0.0", port=8080)
