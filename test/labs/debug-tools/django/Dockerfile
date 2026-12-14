FROM python:3.12-slim
RUN pip install --no-cache-dir "django==5.1.*" "django-debug-toolbar==4.4.*"
WORKDIR /app
RUN django-admin startproject shop . && python - <<'PY'
p = "shop/settings.py"
s = open(p).read()
s = s.replace("ALLOWED_HOSTS = []", "ALLOWED_HOSTS = ['*']")
s = s.replace("'django.contrib.staticfiles',", "'django.contrib.staticfiles',\n    'debug_toolbar',")
s = s.replace("MIDDLEWARE = [", "MIDDLEWARE = [\n    'debug_toolbar.middleware.DebugToolbarMiddleware',")
s = s.replace("DEBUG = True", "import os\nDEBUG = os.environ.get('DEBUG', '1') == '1'")
# Shown to everyone, as when INTERNAL_IPS is set aside "to see it from anywhere".
s += "\nDEBUG_TOOLBAR_CONFIG = {'SHOW_TOOLBAR_CALLBACK': lambda request: DEBUG}\n"
open(p, "w").write(s)
u = "shop/urls.py"
s = open(u).read()
s = s.replace("from django.urls import path", "from django.urls import include, path\nfrom django.http import HttpResponse")
s = s.replace("urlpatterns = [", "urlpatterns = [\n    path('', lambda r: HttpResponse('<html><head><title>Shop</title></head><body><h1>Shop</h1></body></html>')),\n    path('__debug__/', include('debug_toolbar.urls')),")
open(u, "w").write(s)
PY
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
