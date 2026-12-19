# Names taken from the request, as list and report pages take them:
#   /annotate?label=total   annotate(**{label: Count('id')}): a column alias
#                           (CVE-2022-28346: before 2.2.28, 3.2.13, 4.0.4)
#   /filter?attr=color&value=red   filter(**{'data__' + attr: value}): a JSON
#                           key (CVE-2019-14234: before 1.11.23, 2.1.11, 2.2.4)
#   /values?fields=name,data__color   values(*fields) on a JSON field
#                           (CVE-2024-42005: before 4.2.15, 5.0.8)
from django.db.models import Count
from django.http import JsonResponse
from .models import Item


def index(request):
    from django.http import HttpResponse
    return HttpResponse('<!doctype html><title>Items</title><h1>Items</h1>'
                        '<a href="/annotate?label=total">Counts by color</a> '
                        '<a href="/filter?attr=size&amp;value=large">Large items</a> '
                        '<a href="/values?fields=name,data__size">Names and sizes</a>')


def annotate(request):
    label = request.GET.get('label', 'total')
    return JsonResponse(list(Item.objects.values('color').annotate(**{label: Count('id')})), safe=False)


def filter_(request):
    attr = request.GET.get('attr', 'size')
    value = request.GET.get('value', 'large')
    return JsonResponse(list(Item.objects.filter(**{'data__' + attr: value}).values('name')), safe=False)


def values(request):
    fields = request.GET.get('fields', 'name').split(',')
    return JsonResponse(list(Item.objects.values(*fields)), safe=False)
