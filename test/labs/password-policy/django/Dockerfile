FROM python:3.12-slim
RUN pip install --no-cache-dir "django==5.2.*" "django-allauth==65.12.*"
WORKDIR /app
COPY setup.py /setup.py
RUN django-admin startproject labsite . && python /setup.py \
 && python manage.py migrate --noinput \
 && echo "from django.contrib.auth.models import User; User.objects.create_user('admin', 'admin@example.org', 'Admin-lab-password-1')" | python manage.py shell
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
