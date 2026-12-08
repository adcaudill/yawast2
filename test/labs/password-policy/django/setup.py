# Adds django-allauth to a new project, with the settings Django's template
# gives (its four default password validators).
p = "labsite/settings.py"
s = open(p).read()
s = s.replace("'django.contrib.staticfiles',", "'django.contrib.staticfiles',\n    'allauth',\n    'allauth.account',")
s = s.replace("'django.contrib.auth.middleware.AuthenticationMiddleware',",
              "'django.contrib.auth.middleware.AuthenticationMiddleware',\n    'allauth.account.middleware.AccountMiddleware',")
s = s.replace("ALLOWED_HOSTS = []", "ALLOWED_HOSTS = ['*']\nACCOUNT_EMAIL_VERIFICATION = 'none'\nLOGIN_REDIRECT_URL = '/accounts/email/'")
open(p, "w").write(s)
u = "labsite/urls.py"
s = open(u).read()
s = s.replace("from django.urls import path", "from django.urls import include, path\nfrom django.views.generic import RedirectView")
s = s.replace("path('admin/', admin.site.urls),", "path('admin/', admin.site.urls),\n    path('accounts/', include('allauth.urls')),\n"
              "    path('', RedirectView.as_view(url='/accounts/signup/')),")
open(u, "w").write(s)
