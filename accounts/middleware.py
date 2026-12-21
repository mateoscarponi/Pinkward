from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.views import redirect_to_login
from django.http import Http404
from django.urls import reverse

from core.audit import record

from . import second_step


class SecondStepMiddleware:
    """A session of someone with a second step must have given it, however it was opened.

    The sign-in page already asks for it. This closes every other way in: a session older than the
    second step, or a future page that signs people in and forgets to ask.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if settings.LOCAL_MODE:
            # Nobody signs in on this computer, so there is nothing to protect with a second step.
            if request.path.startswith(reverse("mfa_index")):
                raise Http404
        elif (
            request.user.is_authenticated
            and not second_step.passed(request)
            and second_step.has_second_step(request.user)
        ):
            record("auth.second_step_missing", request=request)
            logout(request)
            messages.info(request, "Please sign in again, with your second step.")
            return redirect_to_login(request.get_full_path() if request.method == "GET" else "/")
        return self.get_response(request)
