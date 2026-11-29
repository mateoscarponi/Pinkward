# Guide: detection rules and decoys

Removing internet exposure is always the fix. This guide is for the time in between, and for
catching what removal does not cover. Research references (`R…`) point to
[`../research.md`](../research.md).

## 1. Detection bundle

The **Detection rules** page of an organization offers a zip file generated for the services found
in its verified scopes:

| File | Use |
|------|-----|
| `suricata/exposure.rules` | Rules from the knowledge base for the services you expose. Add the file to `rule-files` in `suricata.yaml`. |
| `suricata/address-groups.yaml` | `PROTECTED_ASSETS` (your exposed assets) and `ADMIN_NETWORKS`. Merge it into `vars.address-groups`. |
| `sigma/*.yml` | Firewall-log rules for organizations without a network sensor. Convert them for your SIEM with a Sigma converter. |

Notes:

- **Replace `ADMIN_NETWORKS`** with the engineering workstations, HMIs and historians that are
  allowed to talk to the assets. Until you do, every write from any host alerts. That is on purpose:
  it fails safe.
- Rules that start with `alert modbus`, `alert dnp3` or `alert enip` use Suricata's
  application-layer keywords (R7.1). Enable the matching parsers in `suricata.yaml`.
- For deeper visibility of industrial protocols, run Zeek with CISA's ICSNPP parsers, or the Malcolm
  suite, which bundles Zeek and Suricata (R7.2, R7.3).

## 2. Decoys inside your network

A decoy is a fake controller with no legitimate users, so any interaction is a strong signal. NIST
lists deception as a cyber-resiliency technique: mislead, confuse or hide critical assets from the
adversary (R6.1).

**Placement.** Put decoys inside OT zones, next to real controllers, where only an intruder or a
misconfigured host would reach them. Do not expose them to the internet: internet-facing honeypots
are fingerprinted at scale (R6.4, R6.5), and they add noise to the public exposure data that CERTs
rely on (R3.5).

**Customisation.** Default deployments are easy to recognise (R6.6). Before you deploy:

- change the device identity: vendor, model, serial and firmware strings;
- give it a plausible register or point map;
- set realistic response timing;
- use an address and host name that fit the zone.

**Templates.** The Decoys page suggests a Conpot template for each service the knowledge base
covers (R6.2), for example `plc_modbus`, `IEC104`, `dnp3`, `enip`, `opcua` and `guardian_ast`.
GasPot also emulates tank gauges, but its licence (CC BY-NC-SA 4.0) forbids commercial use (R6.3).

**Register the decoy.** Mark the decoy's address and port as a decoy on its asset page. Decoys
produce no findings, no notices and no metrics, so your own trap is never reported as an exposure.

**Legal and privacy notes.** A decoy records the addresses that touch it. Keep only what you need
(this platform stores metadata, never payloads, and purges events after
`DECOY_EVENT_RETENTION_DAYS`). Make sure the decoy cannot be used to attack anyone else: no outbound
access beyond logging.

## 3. Importing decoy logs and sharing indicators

Upload decoy logs as JSON Lines on the Decoys page. Conpot's JSON log fields are recognised. Any
other source can use the generic schema:

```json
{"timestamp": "2026-11-20T10:00:00Z", "src_ip": "203.0.113.5", "src_port": 51515, "dst_port": 502, "protocol": "modbus", "event_type": "NEW_CONNECTION", "sensor": "plant-1"}
```

**Share indicators** exports a STIX 2.1 bundle:

- one indicator per **public** source address that touched your decoys;
- marked with the TLP label you choose, using the official STIX TLP markings (R7.5).

Internal addresses (your own hosts) and your exposure data are never exported.

## Detection drills: check that the alarms ring

Rules that never fire in a test may never fire in an attack. On the *Detection drills* page:

1. Pick a service and launch a drill. A **synthetic log event** sends no traffic: copy the JSON
   line into the log source your Sigma rule reads (for example with `logger` or your forwarder's
   test input). A **benign connection** needs level 1 rules of engagement: the platform opens one
   connection to the service and sends `BREAKWATER-DRILL <token>`.
2. Watch your SIEM or Suricata `eve.json` for the alert.
3. Confirm it on the page, or let your SIEM confirm it: post the alert to the webhook shown on
   the page with an `X-Signature-256: sha256=<HMAC-SHA256 of the body>` header. Raw syslog lines
   that contain the token work too, so rsyslog `omhttp` or Fluent Bit can forward them.
   Or point the SIEM's syslog output at the drill receiver: run `python manage.py drill_syslog`
   (or `docker compose --profile drills up`), which listens on UDP and TCP port 5514, and list
   the forwarder's address in `DRILL_SYSLOG_SOURCES`. For rsyslog, for example:
   `if $msg contains "BREAKWATER-DRILL" then @@breakwater.internal:5514`.

The page shows coverage by ATT&CK technique and the median time to detect. A drill that is not
confirmed within 24 hours counts as missed: fix the rule, the sensor placement or the log
pipeline, and drill again.
