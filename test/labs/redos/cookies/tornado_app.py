# A Tornado app that greets a returning visitor by a cookie. Tornado parses
# the Cookie header with its own copy of http.cookies' unquoting, quadratic
# over backslash escapes before 6.4.2 (CVE-2024-52804).
import asyncio
import tornado
import tornado.web


class Home(tornado.web.RequestHandler):
    def get(self):
        name = self.get_cookie("name") or "visitor"
        self.set_cookie("seen", "1")
        self.write("<!doctype html><title>Cookies: Tornado %s</title><h1>Hello, %s</h1>" % (tornado.version, name))


async def main():
    tornado.web.Application([(r"/", Home)]).listen(8000)
    await asyncio.Event().wait()


asyncio.run(main())
