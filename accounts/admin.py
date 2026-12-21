"""The admin site signs in through the platform's own page, and never shows sign-in secrets."""

from allauth.account.decorators import secure_admin_login
from allauth.account.models import EmailAddress
from allauth.mfa.models import Authenticator
from django.contrib import admin

# Without this, the admin's own form would let a password alone in.
admin.site.login = secure_admin_login(admin.site.login)

# Their rows are changed by the person or by ``manage.py reset_second_step``, which write it down.
admin.site.unregister([EmailAddress, Authenticator])
