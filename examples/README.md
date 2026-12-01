# Examples

Everything here is **synthetic**. Addresses come from the documentation ranges reserved by
RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), the AS number from the
documentation range of RFC 5398 (`64496`), and host names use the reserved `.example` top-level
domain. None of it describes a real system.

| File | Purpose |
|------|---------|
| `inventory-template.csv` | Column layout for importing your own inventory |
| `training/day-1-shadowserver.csv` | First snapshot of a fictional water utility, in the Shadowserver report format. It includes one row outside the utility's scopes and one invalid row, to show the scope lock at work. |
| `training/day-2-shadowserver.csv` | Two weeks later: some services were fixed, one new exposure appeared |
| `training/exposure-chains.csv` | Two hosts for Saltmarsh Logistics, in the inventory format: an SSL VPN with a known exploited flaw next to an administration panel, and remote access next to a building controller. Import it to see exposure chains raise priorities. |

Load a training scenario into a development instance:

```bash
python manage.py load_training_data --username <your-user>                    # Saltmarsh Logistics
python manage.py load_training_data --username <your-user> --scenario water   # water utility
```

* `logistics` (the default) is the fictional company of the landing page, built into the command:
  verified scopes `192.0.2.0/24`, `198.51.100.0/24` and `example.com`, five discovered host names, six
  exposed services (an SSL VPN with a flaw in CISA's Known Exploited Vulnerabilities catalog, Redis,
  Remote Desktop, a published `.git` folder, POP3 and a directory listing) and rules of engagement
  signed at level 2. A recorded discovery run means the training domain never queries the internet.
* `water` imports the two snapshots above, one after the other.

The command refuses to run unless documentation ranges are allowed, which is never the case in
production.
