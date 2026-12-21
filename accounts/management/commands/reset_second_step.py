from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from accounts import second_step


class Command(BaseCommand):
    help = (
        "Remove a person's second step at sign-in, for someone who lost their phone and their "
        "recovery codes. Make sure it is really them first. Ends their open sessions; their "
        "password does not change. Written in the audit log."
    )

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, **options):
        user = get_user_model().objects.filter(username=options["username"]).first()
        if user is None:
            raise CommandError(f"No account {options['username']!r}.")
        kinds, ended = second_step.reset(user)
        if not kinds:
            self.stdout.write(f"{user.get_username()} had no second step. Sessions ended: {ended}.")
            return
        self.stdout.write(
            self.style.SUCCESS(
                f"Second step of {user.get_username()} removed ({', '.join(kinds)}). "
                f"Sessions ended: {ended}. They can sign in with their password and set up a new "
                "one."
            )
        )
