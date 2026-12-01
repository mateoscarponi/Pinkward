from django.dispatch import Signal

# Sent after a posture run saved its results: ``organization``, the saved ``results`` and
# ``checked_at``. Surface monitoring takes its photo from it.
checks_finished = Signal()
