from django.contrib import admin, auth
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect, JsonResponse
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


def logout(request: HttpRequest) -> HttpResponse:
    auth.logout(request)
    target = request.GET.get("next")
    response = HttpResponseRedirect(target) if target else HttpResponse("logged out")
    response.set_cookie("bye", "1")
    return response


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
    path("logout/", logout),
    path("internal/logout/", logout),
    path("api/whoami/", ApiWhoami.as_view()),
]
