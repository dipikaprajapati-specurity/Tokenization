import logging
import os

from django.conf import settings
from django.http import FileResponse, Http404, HttpRequest, HttpResponse, JsonResponse
from django.template.response import TemplateResponse
from django.views.static import serve

from .jwt_manager import get_jwt_manager

logger = logging.getLogger(__name__)


def home(request):
    storefront_url = os.environ.get("STOREFRONT_URL", "")
    dashboard_url = os.environ.get("DASHBOARD_URL", "")

    # ========================================================================
    # INTENTIONAL VULNERABILITY — CWE-79: Cross-Site Scripting (Reflected XSS)
    # FOR SECURITY TESTING / EDUCATION ONLY. DO NOT SHIP.
    #
    # The `q` query parameter is read straight from the request and wrapped in
    # mark_safe(), which disables Django's automatic HTML escaping. Whatever the
    # attacker puts in ?q=... is reflected verbatim into the rendered page and
    # executed by the victim's browser.
    #
    # Proof of concept:
    #   /?q=<script>alert(document.cookie)</script>
    #
    # Fix: delete the mark_safe() call (Django auto-escapes by default), or run
    # the value through django.utils.html.escape() before use.
    # ========================================================================
    from django.utils.safestring import mark_safe

    search_query = mark_safe(request.GET.get("q", ""))  # noqa: S308 (intentional)
    # ===================== END INTENTIONAL VULNERABILITY =====================

    return TemplateResponse(
        request,
        "home/index.html",
        {
            "storefront_url": storefront_url,
            "dashboard_url": dashboard_url,
            "search_query": search_query,
        },
    )


def user_profile(request):
    # ========================================================================
    # INTENTIONAL VULNERABILITY — CWE-639: Authorization Bypass Through
    # User-Controlled Key (Insecure Direct Object Reference / IDOR).
    # FOR SECURITY TESTING / EDUCATION ONLY. DO NOT SHIP.
    #
    # The object is selected purely by the `user_id` value supplied by the
    # caller, and the view NEVER checks that the requester is allowed to see it:
    #   - no authentication is required,
    #   - the record is not compared against request.user,
    #   - no "manage users" permission is enforced.
    # So anyone can read ANY user's private data by enumerating the id:
    #   /account/?user_id=1  ->  user 1's email, note, token key...
    #   /account/?user_id=2  ->  user 2's data, and so on.
    #
    # PoC:
    #   curl "http://localhost:8000/account/?user_id=1"
    #   curl "http://localhost:8000/account/?user_id=2"   # another user's data
    #
    # Fix: require authentication AND verify ownership/permission, e.g.
    #   if not request.user.is_authenticated:
    #       raise Http404
    #   if request.user.pk != user.pk and not request.user.has_perm(
    #       "account.manage_users"
    #   ):
    #       raise Http404
    # ========================================================================
    from saleor.account.models import User

    user_id = request.GET.get("user_id", "")
    try:
        user = User.objects.get(pk=user_id)  # noqa: S308 (intentional IDOR)
    except (User.DoesNotExist, ValueError):
        raise Http404("User not found") from None

    # Private data returned with no ownership/authorization check at all.
    return JsonResponse(
        {
            "id": user.pk,
            "email": user.email,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "is_staff": user.is_staff,
            "is_active": user.is_active,
            "note": user.note,
            "uuid": str(user.uuid),
            "jwt_token_key": user.jwt_token_key,
            "number_of_orders": user.number_of_orders,
            "date_joined": user.date_joined.isoformat(),
        }
    )
    # ===================== END INTENTIONAL VULNERABILITY =====================


def promote_to_admin(request):
    # ========================================================================
    # INTENTIONAL VULNERABILITY — CWE-862: Missing Authorization.
    # FOR SECURITY TESTING / EDUCATION ONLY. DO NOT SHIP.
    #
    # This is a privileged administrative action (granting staff/superuser
    # rights) that performs its effect with NO authorization check at all:
    #   - no authentication is required,
    #   - no permission (e.g. "manage_staff") is enforced,
    #   - no check that the caller is staff/superuser.
    # So ANY anonymous caller can grant themselves — or anyone — admin rights:
    #   /admin/promote/?user_id=2  ->  user 2 becomes staff + superuser.
    #
    # Note: CWE-862 differs from CWE-639 (IDOR). IDOR is reaching the WRONG
    # object via a user-controlled key; CWE-862 is a sensitive FUNCTION that
    # is simply missing its authorization gate entirely.
    #
    # PoC:
    #   curl "http://localhost:8000/admin/promote/?user_id=2"
    #
    # Fix: require authentication AND an explicit permission check, e.g.
    #   if not request.user.is_authenticated or not request.user.has_perm(
    #       "account.manage_staff"
    #   ):
    #       raise Http404
    # ========================================================================
    from saleor.account.models import User

    user_id = request.GET.get("user_id", "")
    try:
        user = User.objects.get(pk=user_id)
    except (User.DoesNotExist, ValueError):
        raise Http404("User not found") from None

    # Privileged state change with no authentication/authorization check at all.
    user.is_staff = True
    user.is_superuser = True
    user.save(update_fields=["is_staff", "is_superuser"])

    return JsonResponse(
        {
            "id": user.pk,
            "email": user.email,
            "is_staff": user.is_staff,
            "is_superuser": user.is_superuser,
            "message": "Promoted to admin with NO authorization required.",
        }
    )
    # ===================== END INTENTIONAL VULNERABILITY =====================


def ping_host(request):
    # ========================================================================
    # INTENTIONAL VULNERABILITY — CWE-78: OS Command Injection.
    # FOR SECURITY TESTING / EDUCATION ONLY. DO NOT SHIP.
    #
    # The `host` query parameter is concatenated straight into a shell command
    # that is run with shell=True. Shell metacharacters (;, |, &&, `$()`) in the
    # input are therefore interpreted by the shell, so an attacker can run
    # arbitrary commands on the server:
    #   /admin/ping/?host=127.0.0.1;id
    #   /admin/ping/?host=127.0.0.1;cat /etc/passwd
    #
    # PoC:
    #   curl "http://localhost:8000/admin/ping/?host=127.0.0.1;id"
    #
    # Fix: never build a shell string from input. Pass an argument list with
    # shell=False and validate the host, e.g.
    #   subprocess.run(["ping", "-c", "1", host], shell=False, timeout=5)
    # ========================================================================
    import subprocess  # noqa: S404 (intentional)

    host = request.GET.get("host", "127.0.0.1")
    command = f"ping -c 1 {host}"  # user input concatenated into a shell string
    try:
        output = subprocess.check_output(
            command,
            shell=True,  # noqa: S602 (intentional command injection)
            stderr=subprocess.STDOUT,
            text=True,
            timeout=10,
        )
    except subprocess.CalledProcessError as exc:
        output = exc.output
    except subprocess.TimeoutExpired:
        output = "timeout"

    return JsonResponse({"command": command, "output": output})
    # ===================== END INTENTIONAL VULNERABILITY =====================


def jwks(request):
    return JsonResponse(get_jwt_manager().get_jwks())


def serve_media_view(
    request: HttpRequest, *args, **kwargs
) -> HttpResponse | FileResponse:
    """Serve media files and other user-uploaded media files from local storage.

    WARNING: just like Django's built-in ``django.views.static.serve()`` view:
             this view is not suitable for production use. This view is only meant
             for development purposes and convenience, as well as to show how
             production workloads are expected to behave.

             Learn more about static views: https://docs.djangoproject.com/en/5.2/howto/static-files/#serving-static-files-during-development

    This view wraps ``django.views.static.serve()`` in order to add
    a ``Content-Disposition: attachment`` header due to not exposing a setting to
    control the response headers.

    This is not intended to protect users in production workloads, instead users
    should configure their servers (CDN or reverse-proxy) to host the media files
    and to return the ``Content-Disposition: attachment`` header; this only for
    demonstrating the expected behavior.
    """

    # Not allowed when DEBUG=False
    if not settings.DEBUG:
        raise Http404

    response: HttpResponse | FileResponse = serve(request, *args, **kwargs)

    # When serving files, force clients to download the file instead of Django's
    # default value 'Content-Disposition: inline' which indicates to the clients
    # that they can display the value.
    if isinstance(response, FileResponse):
        response.headers["Content-Disposition"] = "attachment"
    return response
