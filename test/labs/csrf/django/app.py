"""A one-file Django app: the same form protected by Django's CSRF
middleware (/protected) and with the view exempted (/exempt), as a
developer might by mistake. The token is still rendered in both."""
import sys
from django.conf import settings
from django.core.management import execute_from_command_line
from django.http import HttpResponse
from django.middleware.csrf import get_token
from django.urls import path
from django.views.decorators.csrf import csrf_exempt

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

def index(request):
    return HttpResponse('<a href="/protected">protected</a> <a href="/exempt">exempt</a>')

urlpatterns = [path("", index), path("protected", protected), path("exempt", exempt)]

if __name__ == "__main__":
    execute_from_command_line(sys.argv)
