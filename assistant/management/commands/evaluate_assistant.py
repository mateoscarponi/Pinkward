import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from assistant import evals


class Command(BaseCommand):
    help = (
        "Ask a model about every entry of the knowledge base, on made-up findings, and count how "
        "many drafts the checks refuse. Built-in rules or a model on this computer: free."
    )

    def add_arguments(self, parser):
        parser.add_argument("--provider", choices=[str(p) for p in evals.PROVIDERS], required=True)
        parser.add_argument("--repeat", type=int, default=1, help="Times to ask about each case.")
        parser.add_argument("--limit", type=int, help="Only the first cases, to try it out.")
        parser.add_argument("--output", type=Path, help="A JSON file for the whole result.")

    def handle(self, *, provider, repeat, limit, output, **options):
        if repeat < 1 or (limit is not None and limit < 1):
            raise CommandError("--repeat and --limit start at 1.")
        result = evals.run(
            evals.asker(provider),
            repeat=repeat,
            limit=limit,
            on_case=lambda name: self.stderr.write(name) if options["verbosity"] > 1 else None,
        )
        low, high = evals.interval(result.refused, result.answered)
        lines = [
            f"Model: {', '.join(sorted(result.models)) or 'none answered'}",
            f"Asked {result.asked} times; {result.answered} answers.",
            f"Refused by the checks: {result.refused} (95 % interval: {low:.1%} to {high:.1%}).",
            *(f"  {check}: {count}" for check, count in result.failed.most_common()),
            *(f"No answer, {count} times: {why}" for why, count in result.no_answer.most_common()),
            "The checks catch invented commands, packages, addresses and flaws, and missing "
            "steps. They do not say whether a draft reads well: people do.",
        ]
        self.stdout.write("\n".join(lines))
        if output:
            data = {"provider": provider, "repeat": repeat, **result.as_dict()}
            output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
