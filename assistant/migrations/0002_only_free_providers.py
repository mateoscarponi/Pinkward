from django.db import migrations, models

CHOICES = [("offline", "Built-in (offline)"), ("local", "Local model (Ollama)")]


def back_to_built_in(apps, schema_editor):
    """An organization that used the paid provider goes on with the built-in rules."""
    settings = apps.get_model("assistant", "AssistantSettings")
    settings.objects.filter(provider="hosted").update(provider="offline")


class Migration(migrations.Migration):
    dependencies = [("assistant", "0001_initial")]

    operations = [
        migrations.RunPython(back_to_built_in, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="assistantsettings",
            name="provider",
            field=models.CharField(choices=CHOICES, default="offline", max_length=10),
        ),
        migrations.AlterField(
            model_name="draft",
            name="provider",
            field=models.CharField(choices=CHOICES, max_length=10),
        ),
    ]
