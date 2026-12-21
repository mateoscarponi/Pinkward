"""The vendor access register of the Saltmarsh Logistics training scenario (ADR 0018).

Five made-up vendors on the scenario's documentation addresses (RFC 5737), with dates counted from
the day the scenario is loaded, so each state is always on show:

* an IT provider's VPN account on the SSL VPN gateway, past its end date;
* a help desk's remote support tool on the Remote Desktop server, its review late, with nobody in
  charge of it, next to the IT provider's old support tool, ended months ago;
* a payments company's API key on the web shop, in order, with a SOC 2 report and an agreement on
  file: two small PDF files made here that say they are training files;
* a refrigeration contractor's shared account on the warehouse gateway that speaks Modbus, which
  the recorded cloud account reports, ending in nine days;
* an AI assistant that answers the shared mailbox alone, and reaches no system of the inventory.

Nothing is sent: a training organization's reminders are recorded, never e-mailed.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta

from django.utils import timezone

from inventory.models import Asset

from . import services
from .models import AccessReview, Vendor, VendorAccess, VendorEvidence, today
from .uploads import Checked

SERVICE = Asset.Kind.SERVICE


def _pdf(title: str) -> bytes:
    """A one-page PDF that says it is a training file."""
    text = f"Training file: not a real report. {title}"
    text = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        xref,
    )
    return bytes(out)


def _file(name: str, title: str) -> Checked:
    content = _pdf(title)
    return Checked(
        content=content,
        file_name=name,
        content_type="application/pdf",
        sha256=hashlib.sha256(content).hexdigest(),
    )


def _assets(organization, *wanted) -> list[Asset]:
    found = []
    for kind, value in wanted:
        if kind == SERVICE:
            ip, port = value
            asset = Asset.objects.filter(
                organization=organization, kind=SERVICE, ip=ip, port=port
            ).first()
        else:
            asset = Asset.objects.filter(
                organization=organization, kind=kind, identifier=value
            ).first()
        if asset is not None:
            found.append(asset)
    return found


def record_training_vendors(organization, user=None) -> bool:
    """Fill the register once. Returns False if the organization already has a vendor."""
    if Vendor.objects.filter(organization=organization).exists():
        return False
    on = today()

    def days(number: int):
        return on + timedelta(days=number)

    def vendor(name: str, service: str, contact: str = "") -> Vendor:
        return services.create_vendor(
            organization, user=user, data={"name": name, "service": service, "contact": contact}
        )

    def access(vendor_, assets, **data) -> VendorAccess | None:
        if not assets:  # its system is not in this database
            return None
        return services.create_access(vendor_, user=user, data=data, assets=assets)

    harborlight = vendor(
        "Harborlight IT Services",
        "Looks after the office servers and the network.",
        "Service desk, +1 555 0100 (a reserved, made-up number)",
    )
    access(
        harborlight,
        _assets(organization, (SERVICE, ("192.0.2.10", 443))),
        method=VendorAccess.Method.VPN,
        purpose="Monthly patching of the office servers",
        account="svc-harborlight",
        owner=user,
        starts_on=days(-420),
        ends_on=days(-12),
        review_every=VendorAccess.Every.QUARTER,
        last_reviewed_on=days(-70),
    )
    old = _assets(organization, (SERVICE, ("192.0.2.30", 3389)))
    if old:
        ended = VendorAccess.objects.create(
            organization=organization,
            vendor=harborlight,
            method=VendorAccess.Method.REMOTE_SUPPORT,
            purpose="Remote fixes before the VPN account existed",
            account="Support tool on the file server",
            owner=user,
            starts_on=days(-720),
            ends_on=days(-95),
            review_every=VendorAccess.Every.HALF_YEAR,
            last_reviewed_on=days(-200),
            status=VendorAccess.Status.ENDED,
            ended_on=days(-95),
            ended_by=user,
            end_note="Replaced by the VPN account; the tool was removed from the server.",
            created_by=user,
        )
        ended.assets.set(old)

    kestrel = vendor("Kestrel Help Desk", "Answers the warehouse staff's computer problems.")
    access(
        kestrel,
        _assets(organization, (SERVICE, ("192.0.2.30", 3389))),
        method=VendorAccess.Method.REMOTE_SUPPORT,
        purpose="Help desk for the warehouse computers",
        account="Remote support tool, device ID 418 220 731",
        owner=None,
        starts_on=days(-300),
        ends_on=days(245),
        review_every=VendorAccess.Every.QUARTER,
        last_reviewed_on=days(-131),
    )

    ledgerline = vendor(
        "Ledgerline Payments",
        "Takes the card payments of the web shop.",
        "security@ledgerline.example.net",
    )
    paid = access(
        ledgerline,
        _assets(
            organization,
            (Asset.Kind.HOSTNAME, "shop.example.com"),
            (SERVICE, ("198.51.100.7", 443)),
        ),
        method=VendorAccess.Method.API_KEY,
        purpose="Card payments on the web shop",
        account="shop-payments-key",
        owner=user,
        starts_on=days(-200),
        ends_on=days(165),
        review_every=VendorAccess.Every.HALF_YEAR,
        last_reviewed_on=days(-35),
    )
    if paid is not None:
        AccessReview.objects.create(
            access=paid,
            reviewed_on=days(-35),
            reviewer=user,
            decision=AccessReview.Decision.KEEP,
            confirmed=["permissions", "replaced", "kept-secret", "source-limited"],
            checks=5,
            ends_on=paid.ends_on,
            note="The key can only create payments. Logs of its calls are not kept yet.",
        )
    services.upload_evidence(
        ledgerline,
        user=user,
        kind=VendorEvidence.Kind.SOC2,
        title="SOC 2 Type II report, last twelve months",
        covers_until=days(120),
        checked=_file("ledgerline-soc2-training.pdf", "SOC 2 Type II report"),
    )
    services.upload_evidence(
        ledgerline,
        user=user,
        kind=VendorEvidence.Kind.AGREEMENT,
        title="Payment services agreement with security terms",
        covers_until=None,
        checked=_file("ledgerline-agreement-training.pdf", "Payment services agreement"),
    )

    coldchain = vendor(
        "Coldchain Refrigeration",
        "Maintains the cold rooms of the warehouse and their controllers.",
    )
    access(
        coldchain,
        # The recorded cloud account reports the gateway's address, with Modbus (502) open to all.
        _assets(organization, (Asset.Kind.IP, "203.0.113.20")),
        method=VendorAccess.Method.SHARED_ACCOUNT,
        purpose="Remote checks of the cold-room controllers",
        account="coldchain-maint",
        owner=user,
        starts_on=days(-150),
        ends_on=days(9),
        review_every=VendorAccess.Every.MONTH,
        last_reviewed_on=days(-12),
    )
    quillmate = vendor("Quillmate Assistant", "Drafts and sends answers to customers.")
    services.create_access(
        quillmate,
        user=user,
        data={
            "method": VendorAccess.Method.AI_AGENT,
            "purpose": "Answers delivery questions from the shared mailbox",
            "account": "quillmate-mailbox",
            "other_systems": "Shared mailbox, customer list",
            "can": [VendorAccess.Can.READ, VendorAccess.Can.SEND],
            "acts_alone": True,
            "owner": user,
            "starts_on": days(-60),
            "ends_on": days(300),
            "review_every": VendorAccess.Every.QUARTER,
            "last_reviewed_on": days(-60),
        },
        assets=[],
    )
    services.refresh(organization)
    now = timezone.now()
    for item in VendorAccess.objects.filter(
        organization=organization, status=VendorAccess.Status.ACTIVE
    ).select_related("vendor", "owner", "organization"):
        services.remind(item, on=on, now=now)
    return True
