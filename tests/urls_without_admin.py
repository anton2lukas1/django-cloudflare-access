from django.http import HttpResponse
from django.urls import path

urlpatterns = [path("internal/", lambda request: HttpResponse("ok"))]
