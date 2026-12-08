# Django with Channels: sessions in signed cookies (no database), with
# Django's defaults otherwise (the session cookie is SameSite=Lax).
SECRET_KEY = "websocket-lab-not-secret"
DEBUG = False
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
INSTALLED_APPS = ["daphne", "django.contrib.sessions", "channels"]
MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware"]
SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"
ROOT_URLCONF = "lab.urls"
ASGI_APPLICATION = "lab.asgi.application"
DATABASES = {}
