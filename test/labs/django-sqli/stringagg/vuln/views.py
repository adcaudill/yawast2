# CVE-2020-7471: StringAgg's delimiter, taken from the request, is put in the
# SQL as a string literal without escaping (Django before 3.0.3, 2.2.10 and
# 1.11.28).
from django.contrib.postgres.aggregates import StringAgg
from django.http import JsonResponse
from .models import WebLog


def create_log(request):
    WebLog.objects.create(method=request.method, url=request.build_absolute_uri(),
                          user_agent=request.META.get('HTTP_USER_AGENT') or '')


def vul(request):
    create_log(request)
    sep = request.GET.get('sep', ',')
    objects = list(WebLog.objects.values('method').annotate(agents=StringAgg('user_agent', delimiter=sep)))
    return JsonResponse(data=objects, safe=False)
