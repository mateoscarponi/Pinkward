"""Synthetic DMARC aggregate reports for the Saltmarsh Logistics training scenario (ADR 0012).

Two receivers report on example.com every day for the last 14 days. One writes RFC 9990 XML and
sends it gzip-compressed; the other writes the older RFC 7489 format inside a zip. The files go
through the same parser and limits as any upload. Every name is reserved for documentation
(RFC 2606) and every address comes from a documentation range (RFC 5737, RFC 3849).

The story matches the scenario's posture history, where the record went from p=reject to p=none
a week ago:

* the mail server (192.0.2.25) signs with the domain's key and passes;
* an invoicing server in the verified network 198.51.100.0/24 has no signature and is not in
  the SPF record: yours, but failing;
* a newsletter service signs as mailer.example.org (a training entry of the catalog of mail
  services): named, but only a person can say it is yours;
* a mailing list forwards the organization's mail and breaks its signature: forwarded;
* 203.0.113.200 and 2001:db8:66::25 send forged mail; the second was marked as not yours.

While the policy was p=reject, receivers refused the failing mail; since p=none they deliver it.
Each load fills in the days that are missing, so a local database stays current.
"""

from __future__ import annotations

import gzip
import io
import zipfile
from datetime import UTC, datetime, timedelta
from xml.sax.saxutils import escape

from django.utils import timezone

from .models import MailDomain, Report, ReportImport, SenderDecision
from .services import import_files, refresh

DOMAIN = "example.com"
DAYS = 14
RELAXED_DAYS_AGO = 7  # the record went from p=reject to p=none this many days ago
RFC9990 = "urn:ietf:params:xml:ns:dmarc-2.0"
RECEIVERS = (
    {
        "name": "Example Mail Receiver",
        "email": "noreply-dmarc@receiver.example.org",
        "slug": "receiver",
        "format": "rfc9990",
    },
    {
        "name": "Example Webmail",
        "email": "dmarc-reports@webmail.example.net",
        "slug": "webmail",
        "format": "rfc7489",
    },
)
# Daily messages per receiver, DKIM signatures (domain, selector, result), SPF (domain, result),
# whether DKIM and SPF align, and the reason a receiver gives for forwarded mail.
STREAMS = (
    {
        "ip": "192.0.2.25",
        "daily": (620, 410),
        "dkim": (("example.com", "selector1", "pass"),),
        "spf": ("example.com", "pass"),
        "aligned": (True, True),
    },
    {
        "ip": "198.51.100.21",
        "daily": (35, 20),
        "dkim": (),
        "spf": ("example.com", "fail"),
        "aligned": (False, False),
    },
    {
        "ip": "203.0.113.50",
        "daily": (60, 40),
        "dkim": (("mailer.example.org", "nl1", "pass"),),
        "spf": ("bounce.mailer.example.org", "pass"),
        "aligned": (False, False),
    },
    {
        "ip": "203.0.113.120",
        "daily": (12, 0),
        "dkim": (("example.com", "selector1", "fail"),),
        "spf": ("lists.example.org", "pass"),
        "aligned": (False, False),
        "reason": "mailing_list",
    },
    {
        "ip": "203.0.113.200",
        "daily": (45, 30),
        "dkim": (),
        "spf": ("example.com", "fail"),
        "aligned": (False, False),
    },
    {
        "ip": "2001:db8:66::25",
        "daily": (0, 8),
        "dkim": (),
        "spf": ("example.com", "softfail"),
        "aligned": (False, False),
    },
)
DECISIONS = {
    "ip:2001:db8:66::25": ("not_ours", "We send no mail over IPv6. (Training data)"),
}


def _count(base: int, day: int) -> int:
    """A daily count that varies a little from day to day, the same on every load."""
    return max(round(base * (1 + ((day * 7) % 5 - 2) / 20)), 0) if base else 0


def _row(stream: dict, receiver: int, day: int, policy: str) -> str:
    count = _count(stream["daily"][receiver], day)
    if not count:
        return ""
    dkim_ok, spf_ok = stream["aligned"]
    passed = dkim_ok or spf_ok
    reason = stream.get("reason", "")
    disposition = "none" if passed or policy == "none" or reason else policy
    reason_xml = (
        f"<reason><type>{reason}</type><comment>Mailing list (training)</comment></reason>"
        if reason
        else ""
    )
    signatures = "".join(
        f"<dkim><domain>{domain}</domain><selector>{selector}</selector>"
        f"<result>{result}</result></dkim>"
        for domain, selector, result in stream["dkim"]
    )
    spf_domain, spf_result = stream["spf"]
    return (
        "<record><row>"
        f"<source_ip>{stream['ip']}</source_ip><count>{count}</count>"
        f"<policy_evaluated><disposition>{disposition}</disposition>"
        f"<dkim>{'pass' if dkim_ok else 'fail'}</dkim><spf>{'pass' if spf_ok else 'fail'}</spf>"
        f"{reason_xml}</policy_evaluated></row>"
        f"<identifiers><header_from>{DOMAIN}</header_from>"
        f"<envelope_from>{spf_domain}</envelope_from></identifiers>"
        f"<auth_results>{signatures}<spf><domain>{spf_domain}</domain><scope>mfrom</scope>"
        f"<result>{spf_result}</result></spf></auth_results>"
        "</record>"
    )


def report_xml(receiver: int, day: int, begin: datetime) -> tuple[str, bytes]:
    """The report one receiver sends about ``day`` days ago, with its id."""
    info = RECEIVERS[receiver]
    policy = "none" if day <= RELAXED_DAYS_AGO else "reject"
    end = begin + timedelta(days=1)
    report_id = f"{info['slug']}-{begin:%Y%m%d}-{DOMAIN}"
    rows = "".join(_row(stream, receiver, day, policy) for stream in STREAMS)
    metadata = (
        f"<report_metadata><org_name>{escape(info['name'])}</org_name>"
        f"<email>{info['email']}</email><report_id>{report_id}</report_id>"
        f"<date_range><begin>{int(begin.timestamp())}</begin>"
        f"<end>{int(end.timestamp())}</end></date_range></report_metadata>"
    )
    if info["format"] == "rfc9990":
        published = (
            f"<policy_published><domain>{DOMAIN}</domain><p>{policy}</p><sp>{policy}</sp>"
            "<adkim>r</adkim><aspf>r</aspf><testing>n</testing>"
            "<discovery_method>treewalk</discovery_method></policy_published>"
        )
        xml = (
            f'<?xml version="1.0" encoding="UTF-8"?><feedback xmlns="{RFC9990}">'
            f"<version>1.0</version>{metadata}{published}{rows}</feedback>"
        )
    else:
        published = (
            f"<policy_published><domain>{DOMAIN}</domain><adkim>r</adkim><aspf>r</aspf>"
            f"<p>{policy}</p><sp>{policy}</sp><pct>100</pct></policy_published>"
        )
        xml = (
            f'<?xml version="1.0" encoding="UTF-8"?><feedback>{metadata}{published}{rows}'
            "</feedback>"
        )
    return report_id, xml.encode("utf-8")


def _packed(receiver: int, report_id: str, xml: bytes) -> tuple[str, bytes]:
    """The file a receiver sends: gzip for one, zip for the other."""
    name = f"{RECEIVERS[receiver]['slug']}!{DOMAIN}!{report_id}.xml"
    if RECEIVERS[receiver]["format"] == "rfc9990":
        return f"{name}.gz", gzip.compress(xml, mtime=0)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, xml)
    return name.removesuffix(".xml") + ".zip", buffer.getvalue()


def training_files(organization, *, now: datetime | None = None) -> list[tuple[str, bytes]]:
    """The report files of the last 14 days that the organization does not have yet."""
    now = now or timezone.now()
    today = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    known = set(
        Report.objects.filter(organization=organization, domain__name=DOMAIN).values_list(
            "report_id", flat=True
        )
    )
    files = []
    for day in range(DAYS, 0, -1):
        begin = today - timedelta(days=day)
        for receiver in range(len(RECEIVERS)):
            report_id, xml = report_xml(receiver, day, begin)
            if report_id not in known:
                files.append(_packed(receiver, report_id, xml))
    return files


def record_training_reports(organization, user=None, *, now: datetime | None = None) -> bool:
    """Import the training reports that are missing. Returns whether any was added."""
    files = training_files(organization, now=now)
    if not files:
        return False
    batch = import_files(organization, files, source=ReportImport.Source.TRAINING, user=user)
    domain = MailDomain.objects.filter(organization=organization, name=DOMAIN).first()
    if domain is not None:
        when = now or timezone.now()
        for sender, (verdict, note) in DECISIONS.items():
            SenderDecision.objects.get_or_create(
                domain=domain,
                sender=sender,
                defaults={"verdict": verdict, "note": note, "decided_by": user, "decided_at": when},
            )
        refresh(organization, MailDomain.objects.filter(pk=domain.pk), now=now)
    return batch.reports > 0
