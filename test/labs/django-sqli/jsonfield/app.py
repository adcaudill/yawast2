# One app in vulhub's shape for three Django SQL injections whose input is a
# name, not a value: CVE-2022-28346 (annotate()'s aliases), CVE-2019-14234
# (a JSON key in a filter, PostgreSQL) and CVE-2024-42005 (values() on a
# JSON field). Its tables are made with migrate --run-syncdb.
import os
import sys


os.environ.setdefault("DJANGO_SETTINGS_MODULE", __name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEBUG = True
SECRET_KEY = 'lab'
USE_TZ = False
ALLOWED_HOSTS = ['*']
MIDDLEWARE = [
    'django.middleware.common.CommonMiddleware',
]

ROOT_URLCONF = 'vuln.urls'
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
        },
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': os.getenv('DJANGO_LOG_LEVEL', 'WARNING'),
        },
    },
}
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'jsonfield',
        'USER': 'postgres',
        'PASSWORD': 'postgres',
        'HOST': 'db',
        'PORT': '5432',
    }
}
if os.getenv('DB') == 'sqlite':  # DB=sqlite: a file of its own, no server
    DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': '/tmp/jsonfield.sqlite3'}}
INSTALLED_APPS = [
    'django.contrib.contenttypes',
    'django.contrib.postgres',
    'vuln',
]


from django.core.management import execute_from_command_line
execute_from_command_line(sys.argv)
