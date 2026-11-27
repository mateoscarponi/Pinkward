from django.conf import settings


class SecurityHeadersMiddleware:
    """Add the headers Django does not set itself.

    Django's ``SecurityMiddleware`` already covers HSTS, ``nosniff``, ``Referrer-Policy`` and
    ``Cross-Origin-Opener-Policy``. This adds a strict Content-Security-Policy, a restrictive
    Permissions-Policy and ``Cross-Origin-Resource-Policy``.
    """

    def __init__(self, get_response):
        self.get_response = get_response
        self.csp = settings.CONTENT_SECURITY_POLICY
        self.permissions_policy = settings.PERMISSIONS_POLICY

    def __call__(self, request):
        response = self.get_response(request)
        response.headers.setdefault("Content-Security-Policy", self.csp)
        response.headers.setdefault("Permissions-Policy", self.permissions_policy)
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        return response
