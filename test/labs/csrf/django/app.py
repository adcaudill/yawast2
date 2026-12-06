"""A one-file Django app: the same form protected by Django's CSRF
middleware (/protected) and with the view exempted (/exempt), as a
developer might by mistake. The token is still rendered in both."""
import sys
from django.conf import settings
from django.core.management import execute_from_command_line
from django.http import HttpResponse
from django.middleware.csrf import get_token
from django.urls import path
from django.views.decorators.csrf import csrf_exempt, ensure_csrf_cookie

settings.configure(
    DEBUG=False, ALLOWED_HOSTS=["*"], ROOT_URLCONF=__name__, SECRET_KEY="lab-only-not-secret",
    MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
)

def form_page(request, action):
    if request.method == "POST":
        return HttpResponse("<p>Saved " + request.POST.get("email", "") + "</p>")
    return HttpResponse(
        f'<form method="post" action="{action}"><input type="hidden" name="csrfmiddlewaretoken" '
        f'value="{get_token(request)}"><input name="email"><input type="submit" value="Save"></form>')

def protected(request):
    return form_page(request, "/protected")

@csrf_exempt
def exempt(request):
    return form_page(request, "/exempt")

# A client-rendered page whose script POSTs JSON to two APIs on load, with
# Django's documented AJAX pattern: X-CSRFToken from the csrftoken cookie.
APP_JS = """var t = (document.cookie.match(/csrftoken=([^;]+)/) || [])[1];
["/api/protected", "/api/exempt"].forEach(function (p) {
  fetch(p, {method: "POST", headers: {"Content-Type": "application/json", "X-CSRFToken": t}, body: JSON.stringify({seen: true})});
});
document.getElementById("root").textContent = "Notifications";"""

@ensure_csrf_cookie
def spa(request):
    return HttpResponse('<!doctype html><html><head><script src="/app.js" defer></script></head>'
                        '<body><div id="root"></div><noscript>Enable JavaScript.</noscript></body></html>')

def app_js(request):
    return HttpResponse(APP_JS, content_type="text/javascript")

def api(request):
    import json
    json.loads(request.body or b"{}")
    return HttpResponse('{"ok": true}', content_type="application/json")

api_protected = api
api_exempt = csrf_exempt(api)

def index(request):
    return HttpResponse('<a href="/protected">protected</a> <a href="/exempt">exempt</a> <a href="/spa">app</a>')

urlpatterns = [path("", index), path("protected", protected), path("exempt", exempt), path("spa", spa),
               path("app.js", app_js), path("api/protected", api_protected), path("api/exempt", api_exempt)]

if __name__ == "__main__":
    execute_from_command_line(sys.argv)
