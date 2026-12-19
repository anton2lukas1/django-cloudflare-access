from django.contrib import admin
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import path
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from django_cloudflare_access.drf import CloudflareAccessAuthentication


def whoami(request: HttpRequest) -> JsonResponse:
    identity = getattr(request, "cloudflare_access", None)
    return JsonResponse(
        {
            "identity": identity.email if identity else None,
            "service": identity.common_name if identity else None,
            "user": request.user.get_username() if request.user.is_authenticated else None,
        }
    )


def public(request: HttpRequest) -> HttpResponse:
    return HttpResponse("public")


class ApiWhoami(APIView):
    authentication_classes = (CloudflareAccessAuthentication,)
    permission_classes = (IsAuthenticated,)

    def get(self, request: Request) -> Response:
        return Response({"user": request.user.get_username(), "email": request.auth.email})

    def post(self, request: Request) -> Response:
        return self.get(request)


urlpatterns = [
    path("secret-admin/", admin.site.urls),
    path("secret-admin-whoami/", whoami),
    path("internal/whoami/", whoami),
    path("public/", public),
    path("api/whoami/", ApiWhoami.as_view()),
]
