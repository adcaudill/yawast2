# aiohttp with normalize_path_middleware, as its documentation shows it:
# a path without its trailing slash is redirected to the one with it
# (CVE-2021-21330's redirect).
from aiohttp import web
from aiohttp.web_middlewares import normalize_path_middleware

async def page(request):
    return web.FileResponse("public/docs/guide/intro.html")

async def index(request):
    return web.FileResponse("public/index.html")

app = web.Application(middlewares=[normalize_path_middleware()])
app.router.add_get("/", index)
app.router.add_get("/docs/guide/", page)
app.router.add_get("/docs/guide/intro.html", page)
web.run_app(app, port=3000)
