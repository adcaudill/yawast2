from django.db import models

try:
    from django.db.models import JSONField  # Django 3.1 and later
except ImportError:
    from django.contrib.postgres.fields import JSONField


class Item(models.Model):
    name = models.CharField(max_length=64)
    color = models.CharField(max_length=32)
    data = JSONField(default=dict)

    class Meta:
        app_label = 'vuln'
