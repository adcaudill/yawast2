from django.urls import path
from . import views

urlpatterns = [
    path('', views.index),
    path('annotate', views.annotate),
    path('filter', views.filter_),
    path('values', views.values),
]
