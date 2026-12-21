# Research foundation

This document records the research behind Pinkward's design. Each design decision in
[`design.md`](design.md) and [`impact.md`](impact.md) is traceable to a source here by its ID
(for example `R2.3`).

**Method.** Every source was opened and read before it was used. "Verified" means the
document was retrieved from the publisher (or, for PDFs, downloaded and text-extracted) and the
cited facts were checked against its text. Where a publisher refused automated access, the
table says so, and the source is used only for context, never as the sole basis for a
decision. Facts are paraphrased. Retrieval date for all sources: **2026-11-27**.

Status legend: **V** verified from the primary source · **V2** verified from a reputable
secondary source (named) because the primary refused automated access · **NV** not verified,
listed for completeness and not used for decisions.

---

## 1. Operational technology (OT) security fundamentals

**What we learned.** Industrial protocols such as Modbus, DNP3, BACnet and S7 were designed for
closed networks and largely lack authentication. Guidance from NIST, ISA and CISA converges on
the same first steps: know what you have, remove direct internet exposure, eliminate default
credentials, secure any remote access that is truly needed, and segment OT from IT. MITRE ATT&CK
for ICS gives a shared vocabulary for what an exposed device enables an adversary to do.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R1.1 | [SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security*](https://csrc.nist.gov/pubs/sp/800/82/r3/final) | NIST | Sep 2023 | V | Reference guidance on OT topologies, threats and countermeasures that balances performance, reliability and safety. A Rev. 4 public draft is open for comment until 2026-11-30. |
| R1.2 | [ISA/IEC 62443 series](https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards) | ISA / IEC | 2013–2025 parts | V | Parts include 2-1 (asset-owner security programme, 2024), TR 2-3 (patch management, 2015), 3-2 (risk assessment, 2020), 3-3 (system requirements and security levels, 2013), 4-1 (secure development lifecycle, 2018) and 4-2 (component requirements, 2018). |
| R1.3 | [ATT&CK for ICS: techniques](https://attack.mitre.org/techniques/ics/) and [mitigations](https://attack.mitre.org/mitigations/ics/) | MITRE | v20.1 | V | 78 techniques and 53 mitigations. T0883 *Internet Accessible Device* (Initial Access) lists recent water-sector campaigns among its procedure examples. Two legacy IDs have changed: *Default Credentials* is now **T1694.001** and *Command Message* is now **T1692.001**. |
| R1.4 | [Primary Mitigations to Reduce Cyber Threats to Operational Technology](https://www.cisa.gov/resources-tools/resources/primary-mitigations-reduce-cyber-threats-operational-technology) | CISA, FBI, EPA, DOE | 2025-05-06 | V | Ordered mitigations: (1) remove OT connections to the public internet; (2) change default passwords; (3) secure remote access (VPN, phishing-resistant MFA, least privilege); (4) segment IT and OT; (5) practise manual operations. |
| R1.5 | [Foundations for OT Cybersecurity: Asset Inventory Guidance](https://www.cisa.gov/resources-tools/resources/foundations-ot-cybersecurity-asset-inventory-guidance-owners-and-operators) | CISA and 8 partner agencies | 2025-08-13 | V | Defines 14 high-priority inventory attributes, including protocols, criticality, role, hostname, IP address, manufacturer, model and ports/services. Also defines *zones* and *conduits*. |
| R1.6 | [Internet-Exposed HMIs Pose Cybersecurity Risks to Water and Wastewater Systems](https://www.epa.gov/system/files/documents/2024-12/joint-factsheet-epa-cisa-internet-exposed-human-machine-interfaces-508c.pdf) | EPA, CISA | 2024-12-13 | V | In 2024, hacktivists manipulated internet-exposed HMIs at water utilities: they maxed out set points, disabled alarms and locked out operators, forcing manual operations. Recommendations: inventory internet-exposed devices, disconnect HMIs, change default passwords, use MFA, and add a DMZ or bastion host. |
| R1.7 | [Evolving towards secure Modbus](https://www.incibe.es/en/incibe-cert/blog/evolving-towards-secure-modbus) | INCIBE-CERT | 2020-02-20 | V2 | Modbus/TCP Security runs over TLS on port 802 with X.509v3 certificates and roles carried in certificate extensions. The Modbus Organization's specification site refused automated access. |
| R1.8 | [OPC Foundation security](https://opcfoundation.org/security/) and [OPC UA overview](https://opcfoundation.org/about/opc-technologies/opc-ua/) | OPC Foundation | 2025–2026 | V | OPC UA supports message signing and encryption, X.509 application authentication, user authentication and auditing. Advisories are published on GitHub. |
| R1.9 | [Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml) | IANA | updated 2026-11-24 | V | Registered: 502 `mbap`, 802 `mbap-s`, 102 `iso-tsap`, 47808 `bacnet`, 20000 `dnp`, 44818/2222 EtherNet/IP, 2404 `iec-104`, 4840 `opcua-tcp`, 1883/8883 MQTT, 5900 `rfb`, 3389 `ms-wbt-server`, 104/11112 DICOM, 554 `rtsp`, 23 `telnet`. Vendor defaults that are **not** registered for that use: 20256 (Unitronics PCOM), 1911 (Niagara Fox, registered to another service), 10001 (tank gauges, registered to another service), 1740 (CODESYS, registered to another service). |
| R1.10 | Mirian et al., [*An Internet-Wide View of ICS Devices*](https://jhalderm.com/pub/papers/ics-pst16.pdf) | PST 2016 | 2016 | V | Full IPv4 scans of Modbus (TCP/502), S7 (TCP/102), BACnet (UDP/47808), Tridium Fox (TCP/1911) and DNP3 (TCP/UDP 20000) found more than 60,000 exposed systems, including over 38,000 building-automation devices. More than 98% of scanning traffic for these protocols came from a small number of organisations. |

**Design decisions.**
- `D1.1` Remediation steps follow the R1.4 order: removing internet exposure always comes first, credentials second (R1.4, R1.6).
- `D1.2` Every knowledge-base fingerprint maps to current ATT&CK for ICS technique and mitigation IDs. A test validates the ID format, and the legacy IDs `T0812` and `T0855` are rejected (R1.3).
- `D1.3` The asset model stores the R1.5 attributes that a passive, outside-in view can know: IP, ports and services, protocol, manufacturer, model, hostname and owner-assigned criticality. MAC addresses and user accounts cannot be known from outside, so they are not stored.
- `D1.4` Classification never trusts a port number alone with high confidence. Several OT vendor defaults are unregistered or registered to unrelated services (R1.9).
- `D1.5` Where a protocol has a secure variant (Modbus/TCP Security, OPC UA signing and encryption), remediation recommends it as the long-term fix after exposure is removed (R1.7, R1.8).

---

## 2. Real-world attacks that start with an exposed device

**What we learned.** Recent OT incidents rarely need novel exploits. They reuse internet-reachable
controllers, HMIs and gauges with default or missing passwords. Attackers find these devices with
internet search engines. The consequences are physical: lost heating, manipulated water
treatment, and fuel-tank readings that can hide leaks.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R2.1 | [AA23-335A: IRGC-affiliated actors exploit PLCs](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-335a) | FBI, CISA, NSA, EPA, INCD, CCCS, NCSC | 2023-12-01, rev. 2024-12-18 | V | Internet-exposed Unitronics PLCs were accessed with default or missing passwords on TCP 20256. At least 75 devices were compromised, at least 34 of them in US water and wastewater. |
| R2.2 | [Exploitation of Unitronics PLCs used in water and wastewater systems](https://www.cisa.gov/news-events/alerts/2023/11/28/exploitation-unitronics-plcs-used-water-and-wastewater-systems) | CISA | 2023-11-28 | V | A municipal water authority moved to manual operations. CISA's immediate actions: never use the default password `1111`, require MFA, disconnect from the internet or put a firewall or VPN in front, and move off the default port. |
| R2.3 | [AA20-205A: Reduce exposure across OT](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-205a) | NSA, CISA | 2020-07-23, rev. 2020-10-24 | V | Observed tactics include connecting to internet-accessible PLCs that require no authentication. Recommendations include removing unneeded internet connectivity, asset owners **using internet search engines to find their own exposure**, VPN with MFA, and no default passwords. |
| R2.4 | [AA24-038A: PRC state-sponsored actors pre-position in critical infrastructure](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a) | CISA, NSA, FBI and Five Eyes partners | 2024-02-07 | V | The actors used Shodan, Censys and FOFA to find exposed infrastructure, and pre-positioned for possible disruption of OT functions. |
| R2.5 | [AA22-103A: APT cyber tools targeting ICS/SCADA devices](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-103a) | DOE, CISA, NSA, FBI | 2022-04-13 | V | Tooling targets Schneider Electric and OMRON PLCs and OPC UA servers over Modbus TCP/502, CODESYS UDP/1740 and FINS. Mitigations: isolate ICS from the internet, use MFA, replace default passwords, and require OPC UA application authentication. |
| R2.6 | [FrostyGoop's Zoom-In](https://unit42.paloaltonetworks.com/frostygoop-malware-analysis/) | Palo Alto Networks Unit 42 | 2024-11-19 | V | ICS malware that sends Modbus TCP commands. An early-2024 incident in Ukraine left more than 600 apartment buildings without heating for two days in sub-zero temperatures. Researchers found internet-exposed controllers of the targeted type and about 1.09 million Modbus TCP endpoints exposed. |
| R2.7 | [What's the Scoop on FrostyGoop](https://www.sans.org/blog/whats-the-scoop-on-frostygoop-the-latest-ics-malware-and-ics-controls-considerations/) | SANS Institute | 2024-08-09 | V | Entry came through an external-facing router, followed by weak segmentation. SANS recommends its five ICS critical controls: incident response, defensible architecture, network visibility, secure remote access and risk-based vulnerability management. |
| R2.8 | [CISA and Partners Urge Hardening Automatic Tank Gauge Systems](https://www.ic3.gov/CSA/2026/260602.pdf) | CISA and partner agencies incl. USDA | 2026-06-02 | V | Attackers are compromising internet-exposed tank gauges. Possible effects: denial of view of tank levels and disabled alerts, which raise the risk of leaks and other environmental hazards. Mitigations: no exposure of TCP 8001, 9001 or 10001, change default codes, patch, and monitor alarm-threshold changes. |
| R2.9 | [Critical Vulnerabilities Discovered in Automated Tank Gauge Systems](https://www.bitsight.com/blog/critical-vulnerabilities-discovered-automated-tank-gauge-systems) | Bitsight TRACE | 2024-09-24 | V | 10 new CVEs (CVSS 7.5–10) across six gauge systems from five vendors. 6,542 gauges were reachable without a security code. Altering tank geometry could hide leaks or allow overfills. Coordinated with CISA. |
| R2.10 | [The Internet of Gas Station Tank Gauges](https://www.rapid7.com/blog/post/2015/01/22/the-internet-of-gas-station-tank-gauges/) | Rapid7 | 2015-01-22 | V | About 5,800 tank gauges were exposed on TCP/10001 with no password. The same problem has persisted for a decade. |
| R2.11 | [TA17-163A: CrashOverride malware](https://www.cisa.gov/news-events/alerts/2017/06/12/crashoverride-malware) | US-CERT / CISA | 2017-06-12 | V | Grid-attack modules spoke IEC 101, IEC 104 and IEC 61850 and toggled breakers. |
| R2.12 | [MAR-17-352-01 HatMan: Safety System Targeted Malware](https://www.cisa.gov/sites/default/files/documents/MAR-17-352-01%20HatMan%E2%80%94Safety%20System%20Targeted%20Malware_S508C.pdf) | CISA | 2017-12-18 | V | Malware that modified Triconex safety-controller firmware in memory. Safety systems are the last line of defence for human life. |
| R2.13 | [2026 OT Cybersecurity Year in Review](https://www.dragos.com/ot-cybersecurity-year-in-review/) | Dragos | 2026 (covers 2025) | V | Dragos tracks 26 OT threat groups, three of them new in 2025. Ransomware keeps hitting industrial organisations. Visibility below the IT/OT boundary remains rare. |

**Design decisions.**
- `D2.1` A fingerprint's *exploitation evidence* is `active` only when a cited public advisory or report documents in-the-wild abuse of that exposure (R2.1, R2.2, R2.6, R2.8). Otherwise it is `public` (a well-known method) or `none`.
- `D2.2` Tank gauges, water-sector PLCs and HMIs, and safety-related controllers start at the highest human-impact levels, because the documented consequences are physical and environmental (R2.6, R2.8, R2.9, R2.12).
- `D2.3` Detection guidance covers what defenders can see in these attacks: inbound sessions to OT ports, Modbus writes, DNP3 control functions, alarm-threshold changes (R2.5, R2.6, R2.8).
- `D2.4` R2.3 tells owners to use search engines to find their own exposure, while R2.4 shows attackers doing the same. Pinkward makes the owner's search safe, easy and actionable, and denies the attacker's use case (see section 5 and `impact.md`).

---

## 3. Measuring exposure at Internet scale, and the ethics of doing so

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R3.1 | Durumeric, Wustrow, Halderman, [*ZMap: Fast Internet-wide Scanning and Its Security Applications*](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/durumeric) | USENIX Security | 2013 | V | Seven good-citizenship practices: coordinate with local admins, avoid overwhelming networks, signal benign intent (web page, reverse DNS), explain purpose, offer a simple opt-out, scan no more than needed, and spread traffic. |
| R3.2 | Antonakakis et al., [*Understanding the Mirai Botnet*](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) | USENIX Security | 2017 | V | The botnet peaked at about 600,000 infections. It scanned for Telnet and SSH and logged in with a hardcoded dictionary of 62 default credential pairs. |
| R3.3 | [The Menlo Report](https://www.dhs.gov/sites/default/files/publications/CSD-MenloPrinciplesCORE-20120803_1.pdf) | DHS S&T | 2012 | V | Four principles for ICT research: Respect for Persons, Beneficence, Justice, and Respect for Law and Public Interest. |
| R3.4 | [Subscribe to Reports](https://www.shadowserver.org/what-we-do/network-reporting/get-reports/) | Shadowserver Foundation | 2026 | V | Free daily reports for network owners and national CSIRTs. Ownership is validated through WHOIS references. Delivered as CSV by email or API. |
| R3.5 | [Accessible ICS Report](https://www.shadowserver.org/what-we-do/network-reporting/accessible-ics-report/) | Shadowserver Foundation | updated 2026-08-12 | V | Daily IPv4 scan of about 20 ICS protocols, including ATG, BACnet, CODESYS, DNP3, Modbus, S7 and EtherNet/IP. CSV columns: `timestamp, severity, ip, protocol, port, hostname, tag, asn, geo, region, city, naics, hostname_source, sector, device_vendor, device_type, device_model, device_version, device_id, response_size, raw_response`. Advises firewalling exposed services unless they are honeypots. |
| R3.6 | [Dashboard](https://dashboard.shadowserver.org/) | Shadowserver Foundation | 2026 | V | Public aggregate statistics by country, including an ICS/OT category. |
| R3.7 | [Shodan API reference](https://developer.shodan.io/api) | Shodan | 2026 | V | `GET /shodan/host/{ip}` (options `history` and `minify`), `GET /shodan/host/search` and the credit-free `GET /shodan/host/count`. A search with a filter such as `net:` or `hostname:` consumes a query credit, plus one per 100 results after the first page; the host lookup's cost and any rate limit are not documented. Errors come as a non-200 status with an `error` field. Re-checked on 2026-12-01. The terms-of-service page could not be retrieved, so operators must follow the terms of their own plan. |
| R3.8 | [IP to ASN Mapping Service](https://www.team-cymru.com/ip-asn-mapping) | Team Cymru | checked 2026-12-05 | V | Free and without an account. Maps an address to its BGP origin AS and routed prefix, from more than 50 BGP peers refreshed every 4 hours. DNS zones `origin.asn.cymru.com` (IPv4), `origin6.asn.cymru.com` (IPv6) and `AS<n>.asn.cymru.com` (the AS description) answer with TXT records; DNS is the recommended interface for individual and recurring lookups, and addresses that send many single WHOIS queries are null-routed. Country and registry fields are registry data, not locations. |
| R3.9 | RIPEstat: [About the Data API](https://stat.ripe.net/docs/data-api/ripestat-data-api), [Announced Prefixes](https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes), [Service Terms and Conditions](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions) | RIPE NCC | checked 2026-12-05 | V | No account and no request limit, but users who regularly send more than 1000 requests a day should register a `sourceapp` identifier, and one address may have at most 8 requests running at the same time. `announced-prefixes` returns every prefix an AS announced over the last two weeks by default, seen by at least 10 RIS peers. Terms, article 3.3: no re-packaging or re-distribution of the data, and no commercial use (paid services or products based on the service) without the RIPE NCC's written permission. |
| R3.10 | [RFC 1912](https://www.rfc-editor.org/rfc/rfc1912) §2.1, *Common DNS Operational and Configuration Errors* | IETF | 1996-02 | V | PTR and A records should match: every address should have a PTR record, and a PTR record must point back to a valid A record. Reverse zones are run by the address holder (see also the reverse-DNS proof of ADR 0001). |
| R3.11 | Documentation resources: [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) (IPv4), [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849) (IPv6), [RFC 5398](https://www.rfc-editor.org/rfc/rfc5398) (AS numbers) | IETF | 2010; 2004; 2008 | V | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32` are reserved for documentation, and so are AS numbers 64496–64511 and 65536–65551. Training data use only these, so a recording can never describe a real network. |

**Design decisions.**
- `D3.1` Pinkward **does not scan**. It consumes data that ethical, opt-out-respecting scanners already publish to network owners (R3.1, R3.4), plus the owner's own inventory. Its importers parse R3.5 natively.
- `D3.2` The four Menlo principles are the ethics checklist in [`ETHICS.md`](../ETHICS.md) (R3.3).
- `D3.3` Default and missing credentials are first-class findings, because they are the entry point in R2.1, R2.2 and R3.2.
- `D3.4` No outside search engine is asked: Pinkward finds exposed services with its own check of verified networks ([ADR 0020](adr/0020-no-outside-search-engine.md)). R3.7 is kept as the record of the connector it replaced.
- `D3.5` An organization's networks are found from public routing and registry records that need no account (R3.8, R3.9), starting only from its own addresses. A block is added only when the registry names the organization and reverse names of its addresses lead back to its verified domains and nowhere else (R3.10). The organization's own level-1 check then walks the parts nobody listed, inside its signed rules, in place of a search engine. RIPEstat can be turned off for commercial operators (R3.9). See [ADR 0011](adr/0011-network-discovery.md).

---

## 4. Vulnerability prioritisation

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R4.1 | [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [JSON feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | CISA | catalog 2026.11.27 | V | 1,808 entries, referenced by BOD 26-04 *Prioritizing Security Updates Based on Risk*. Feed keys: `title, catalogVersion, dateReleased, count, vulnerabilities`. Entry fields: `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, forensicTriage, notes, cwes`. |
| R4.2 | [EPSS](https://www.first.org/epss/), [API](https://api.first.org/epss/) and [data](https://www.first.org/epss/data) | FIRST | model v5 (2026-06-15) | V | Probability that a CVE is exploited in the next 30 days. The API (`/data/v1/epss?cve=…`) returns `cve, epss, percentile, date` and is meant for small lookups. Bulk use should go to the daily CSV. |
| R4.3 | [CVSS v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document) | FIRST | doc v1.2 | V | Metric groups: Base, Threat, Environmental and Supplemental. Scores must be labelled CVSS-B, BT, BE or BTE. NVD usually publishes CVSS-B only. |
| R4.4 | [SSVC deployer decision model](https://certcc.github.io/SSVC/howto/deployer_tree/) | CERT/CC | 2026 | V | Decision points: Exploitation (None, Public PoC, Active), System Exposure (Small, Controlled, Open), Automatable, and Human Impact (Low to Very High). Outcomes: Defer, Scheduled, Out-of-Cycle, Immediate. The reference also documents the remediation timelines of CISA's BOD 26-04 (3, 14 and 60 days, or fix on upgrade). The content is licensed **CC BY-NC 4.0**. |
| R4.5 | [SSVC at CISA](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc) | CISA | 2026 | V | CISA's tree: Exploitation, Technical Impact, Automatable, Mission Prevalence, Public Well-being. Outcomes: Track, Track*, Attend, Act. |
| R4.6 | [CISA CSAF advisories](https://github.com/cisagov/CSAF) | CISA | 2026 | V | CISA's IT and OT advisories in machine-readable CSAF 2.0. |
| R4.7 | NVD API records for [CVE-2017-7921](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-7921) and [CVE-2021-36260](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-36260) | NIST NVD | 2026-11-27 | V | Two Hikvision camera flaws, both CVSS 3.1 9.8 (CVSS-B). Improper authentication was added to KEV on 2026-03-05; command injection was added on 2022-01-10. EPSS on 2026-11-27: 0.99998 and 0.99869. |

**Design decisions.**
- `D4.1` Pinkward uses its own transparent prioritisation model, informed by the SSVC decision points: exploitation evidence, exposure, automatability and human impact. Because SSVC's published tables are licensed for non-commercial use (R4.4), we did not copy them. The model and its rationale are documented in [ADR 0003](adr/0003-prioritization-model.md).
- `D4.2` A CVE listed in KEV raises exploitation evidence to `active` (R4.1). EPSS is shown for context and used to order findings within the same priority, not to change the priority itself (R4.2).
- `D4.3` CVSS scores are always labelled with their nomenclature, for example *CVSS-B 9.8* (R4.3).
- `D4.4` KEV and EPSS are synchronised in bulk: the KEV JSON feed and the EPSS daily CSV, never per-finding API calls (R4.1, R4.2).

---

## 5. Coordinated disclosure, owner contacts and notifications

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R5.1 | [The CERT Guide to Coordinated Vulnerability Disclosure](https://certcc.github.io/CERT-Guide-to-CVD/) | CERT/CC | living edition | V | Principles: reduce harm, presume benevolence, avoid surprise, incentivise desired behaviour, ethical considerations, process improvement. Roles: finder, reporter, vendor, **deployer**, coordinator. |
| R5.2 | [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) security.txt | IETF | 2022-04 | V | `Contact` and `Expires` are required. The file lives at `/.well-known/security.txt`, must be served over HTTPS as `text/plain`, and applies only to the exact host. |
| R5.3 | [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083) and the [RDAP JSON values registry](https://www.iana.org/assignments/rdap-json-values/rdap-json-values.xhtml) | IETF, IANA | 2021-06; registry 2025-06-04 | V | Entities carry `roles`. **`abuse`** is a registered role meaning the entity handles network abuse for the registrant. Emails are `email` properties inside the jCard `vcardArray`. |
| R5.4 | [RFC 9224](https://www.rfc-editor.org/rfc/rfc9224) and [IANA IPv4 bootstrap file](https://data.iana.org/rdap/ipv4.json) | IETF, IANA | 2022-03 | V | Clients find the authoritative RDAP server by longest-prefix match on `services` entries, each a pair of a prefix list and a base-URL list. Clients should cache the file. |
| R5.5 | [RFC 2142](https://www.rfc-editor.org/rfc/rfc2142) | IETF | 1997-05 | V | Defines the `ABUSE`, `NOC` and `SECURITY` role mailboxes. |
| R5.6 | [Traffic Light Protocol 2.0](https://www.first.org/tlp/) | FIRST | 2022-08 | V | Labels: TLP:CLEAR, GREEN, AMBER (with the AMBER+STRICT variant) and RED, each with its sharing limits. |
| R5.7 | [FIRST Teams directory](https://www.first.org/members/teams/) | FIRST | 2026 | V | Incident-response contacts with country codes. Use for incident response only; never for solicitation. |
| R5.8 | [NIS2 Directive](https://digital-strategy.ec.europa.eu/en/policies/nis2-directive) | European Commission | updated 2026-11-23 | V2 | Transposition deadline 2024-10-17. Establishes the CSIRTs network. The official EUR-Lex text refused automated access. |
| R5.9 | ISO/IEC 29147 (vulnerability disclosure) and ISO/IEC 30111 (vulnerability handling) | ISO/IEC | 2018 / 2019 | NV | Catalog pages returned HTTP 403. Referenced through R5.1. |

**Design decisions.**
- `D5.1` Contacts come only from authoritative channels: `security.txt` on the owner's own domain (R5.2), the RDAP `abuse` role for the IP block (R5.3, R5.4), the RFC 2142 mailboxes as a fallback (R5.5), or a CERT from the FIRST directory for incident response (R5.7). Contacts are never scraped from web pages.
- `D5.2` Every notice carries a TLP label, TLP:AMBER+STRICT by default because it describes one organisation's exposure (R5.6).
- `D5.3` The notice workflow reflects the CVD principles: *avoid surprise* (clear sender identity and purpose), *reduce harm* (no exploit details, only the fix), and *process improvement* (outcomes are measured) (R5.1).

---

## 6. Deception and honeypots

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R6.1 | [SP 800-160 Vol. 2 Rev. 1, *Developing Cyber-Resilient Systems*](https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final) | NIST | 2021-12 | V | Lists *Deception* as a cyber-resiliency technique: mislead, confuse or hide critical assets from the adversary. Approaches: obfuscation, disinformation, misdirection and tainting. |
| R6.2 | [Conpot](https://github.com/mushorg/conpot) | Honeynet community | v1.0.0; commit 2026-11-09 | V | Maintained ICS honeypot (GPL-2.0, Python ≥ 3.14). Templates include `plc_modbus`, `IEC104`, `dnp3`, `enip`, `opcua` and `guardian_ast`. Logs are JSON events. |
| R6.3 | [GasPot](https://github.com/sjhilt/GasPot) | Wilhoit, Hilt | updated 2026 | V | Emulates Veeder-Root TLS-350/450 tank gauges on TCP 10001. Licence CC BY-NC-SA 4.0. |
| R6.4 | Srinivasa, Pedersen, Vasilomanolakis, [*Gotta catch 'em all*](https://arxiv.org/abs/2109.10652) | arXiv preprint | 2021 | V | Identified 21,855 honeypot instances across 2.9 billion IPv4 addresses. |
| R6.5 | Vetterl, Clayton, [*Bitter Harvest*](https://www.usenix.org/conference/woot18/presentation/vetterl) | USENIX WOOT | 2018 | V | Fingerprinted 7,605 low- and medium-interaction honeypots with a single packet. |
| R6.6 | Maesschalck, Giotsas, Race, [*World Wide ICS Honeypots*](https://eprints.lancs.ac.uk/id/eprint/161485) | ICSS workshop | 2021 | V | Default Conpot deployments are easy to recognise. Small configuration changes increase realistic interaction. |

**Design decisions.**
- `D6.1` Decoys are recommended **inside** the owner's network as tripwires: any interaction is a high-signal alert. Internet-facing bait is not the goal (R6.1).
- `D6.2` Decoy guidance insists on customisation, because default honeypots are trivially fingerprinted (R6.4–R6.6).
- `D6.3` Assets marked as decoys are excluded from findings, notices and public metrics. Shadowserver flags honeypots as a source of false positives (R3.5).
- `D6.4` GasPot's non-commercial licence is surfaced to users (R6.3).

---

## 7. Detection engineering and information sharing

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R7.1 | Suricata rule keywords: [Modbus](https://docs.suricata.io/en/latest/rules/modbus-keyword.html), [DNP3](https://docs.suricata.io/en/latest/rules/dnp3-keywords.html), [ENIP/CIP](https://docs.suricata.io/en/latest/rules/enip-keyword.html) | OISF | latest | V | `modbus: access write`, `modbus: function <n>, subfunction <n>`, `dnp3_func:<name>`, `enip_command:list_identity`. |
| R7.2 | [ICSNPP](https://github.com/cisagov/ICSNPP) | CISA / INL | 2023– | V | Zeek parsers for BACnet, EtherNet/IP and CIP, OPC UA Binary, S7comm, HART-IP, Omron FINS and more, plus DNP3 and Modbus extensions. BSD-3-Clause. |
| R7.3 | [Malcolm](https://github.com/cisagov/Malcolm) | CISA / INL | 2026 | V | Traffic-analysis suite that ingests PCAP, Zeek logs and Suricata alerts. Apache-2.0. |
| R7.4 | [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification) | SigmaHQ | v2.1.0 (2025-08-02) | V | Required fields are `title`, `logsource` and `detection` (with `condition`). `id`, `status`, `level` and `tags` are optional. |
| R7.5 | [STIX 2.1 TLP marking definitions](https://raw.githubusercontent.com/oasis-open/cti-python-stix2/master/stix2/v21/common.py) | OASIS CTI TC | 2017 IDs | V | Fixed IDs for the TLP WHITE, GREEN, AMBER and RED markings. TLP 2.0 CLEAR maps to WHITE. |

**Design decisions.**
- `D7.1` Each fingerprint ships detection templates that use only documented keywords (R7.1). Templates are rendered for the owner's own address ranges.
- `D7.2` Zeek/ICSNPP and Malcolm are recommended rather than re-implemented (R7.2, R7.3).
- `D7.3` Generated Sigma rules always include the required fields and are validated by tests (R7.4).
- `D7.4` STIX exports use the official TLP marking IDs (R7.5). Exports contain attacker indicators observed by the owner's decoys, **never** lists of exposed devices.

---

## 8. Application security and software supply chain

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R8.1 | [OWASP Top 10:2025](https://top10.owasp.org/2025/) | OWASP | 2025 | V | A01 Broken Access Control, A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Security Logging and Alerting Failures, A10 Mishandling of Exceptional Conditions. |
| R8.2 | [ASVS](https://asvs.owasp.org/) | OWASP | 5.0.0 (2025-05-30) | V | Current verification standard. Requirement IDs are version-prefixed. |
| R8.3 | [Django deployment checklist](https://docs.djangoproject.com/en/5.2/howto/deployment/checklist/) and [supported versions](https://www.djangoproject.com/download/) | Django | 5.2 | V | Run `check --deploy`; never enable `DEBUG`; set an explicit `ALLOWED_HOSTS`; use secure cookies. 5.2 LTS (5.2.20) is supported until April 2028. Django 6.0 adds built-in CSP. |
| R8.4 | [SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | OWASP | current | V | Use allowlists; disable redirects; validate every resolved address; connect to the validated IP while keeping the Host header and SNI, to defeat DNS rebinding. |
| R8.5 | [SP 800-218 SSDF v1.1](https://csrc.nist.gov/pubs/sp/800/218/final) | NIST | 2022-02 | V | Practice groups: Prepare the Organization (PO), Protect the Software (PS), Produce Well-Secured Software (PW), Respond to Vulnerabilities (RV). |
| R8.6 | [SLSA v1.2](https://slsa.dev/spec/v1.2/build-track-basics) | OpenSSF | 2026 | V | Build track L0–L3: provenance exists, hosted and signed, hardened. v1.2 adds a Source track. |
| R8.7 | [OpenSSF Scorecard](https://github.com/ossf/scorecard) and [scorecard-action](https://github.com/ossf/scorecard-action) | OpenSSF | v5 / v2.6.0 | V | Checks include Pinned-Dependencies, Token-Permissions, Branch-Protection, Dangerous-Workflow, SAST and Security-Policy. The Action needs GitHub Advanced Security on private repositories. |
| R8.8 | [CycloneDX](https://cyclonedx.org/specification/overview/) | OWASP / Ecma TC54 | 1.7 (2025-10-21) | V | SBOM standard, published as ECMA-424. |
| R8.9 | [Celery security](https://docs.celeryq.dev/en/stable/userguide/security.html) | Celery | 5.7 | V | Pickle is inherently insecure. Restrict `accept_content` to JSON. The broker belongs behind a firewall. |
| R8.10 | [Redis security](https://redis.io/docs/latest/operate/oss_and_stack/management/security/) | Redis | current | V | Protected mode, ACLs or `requirepass`, bind to private interfaces, optional TLS. |
| R8.11 | [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/) | PyPA | pip 26 | V | Hash-checking mode: every requirement pinned with `==` and hashed. |

**Design decisions.**
- `D8.1` Tenant isolation is enforced in one place (`orgs.access`) and tested. Non-members get 404 (R8.1 A01).
- `D8.2` Settings are secure by default: production refuses to start without a secret key or explicit hosts, refuses debug mode, and passes `check --deploy` in CI (R8.3, R8.1 A02).
- `D8.3` Every outbound HTTP request to a user-supplied host goes through one SSRF-safe client: resolve, reject non-global addresses, pin the IP, verify TLS for the original host name, no redirects, size and time limits (R8.4).
- `D8.4` Dependencies are pinned with hashes. GitHub Actions are pinned by commit SHA. CI produces a CycloneDX SBOM and runs `pip-audit`. Dependabot keeps pins fresh (R8.1 A03, R8.5, R8.7, R8.8, R8.11).
- `D8.5` Celery accepts JSON only. Redis/Valkey requires a password and is never published on the host network (R8.9, R8.10).
- `D8.6` A strict CSP, no inline scripts, and a test that fails if any template disables auto-escaping. Device banners are attacker-controlled input (R8.1 A05).
- `D8.7` Django 5.2 LTS for the longest support window. The custom CSP middleware will be replaced by Django's built-in CSP after the move to 6.2 LTS (R8.3).

---

## 9. Law and ethics

This section is research, not legal advice. Operators must check the law where they operate.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R9.1 | [Ley 26.388](https://servicios.infoleg.gob.ar/infolegInternet/anexos/140000-144999/141790/norma.htm) (computer crime) | Congress of Argentina | 2008 | V | Art. 153 bis penalises knowingly accessing a restricted system without authorisation, more severely for public bodies and public-service providers. Arts. 183–184 cover damage to data and systems, aggravated for health, energy, transport and other public services. |
| R9.2 | [Ley 25.326](https://servicios.infoleg.gob.ar/infolegInternet/anexos/60000-64999/64790/norma.htm) (personal data) | Congress of Argentina | 2000 | V | Personal data are information about identifiable persons. Principles: purpose limitation, accurate and non-excessive data, deletion when no longer needed, and security measures (art. 9). |
| R9.3 | [Ley 27.411](https://www.argentina.gob.ar/normativa/nacional/ley-27411-304798/texto) (Budapest Convention) | Congress of Argentina | 2017 | V | Approves the Council of Europe Convention on Cybercrime with reservations, including on art. 6.1.b (devices and preparatory acts). |
| R9.4 | GDPR arts. [5](https://gdpr-info.eu/art-5-gdpr/), [6](https://gdpr-info.eu/art-6-gdpr/), [25](https://gdpr-info.eu/art-25-gdpr/), [32](https://gdpr-info.eu/art-32-gdpr/) | EU (via gdpr-info.eu) | 2016 | V2 | Principles (minimisation, storage limitation, integrity and confidentiality); legitimate interests (6(1)(f)); data protection by design and by default; security of processing. EUR-Lex refused automated access. |
| R9.5 | [CJEU press release 112/16, *Breyer* (C-582/14)](https://curia.europa.eu/jcms/upload/docs/application/pdf/2016-10/cp160112en.pdf) | Court of Justice of the EU | 2016-10-19 | V | A dynamic IP address can be personal data for a website operator. The operator may have a legitimate interest in storing such data to protect against cyberattacks. |
| R9.6 | [Cyber Resilience Act](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act) | European Commission | updated 2026-11-23 | V2 | In force since 2024-12-10. Reporting obligations apply from 2026-09-11 and main obligations from 2027-12-11. Annex I covers product security properties and vulnerability handling. |
| R9.7 | [ETSI EN 303 645 V3.1.3](https://www.etsi.org/deliver/etsi_en/303600_303699/303645/) | ETSI | 2024-09 | V | Provisions 5.1 *No universal default passwords*, 5.2 *Implement a means to manage reports of vulnerabilities*, 5.3 *Keep software updated*. |
| R9.8 | [Justice Manual 9-48.000](https://www.justice.gov/jm/jm-9-48000-computer-fraud) | US DOJ | 2022-05 | V | Prosecutors should decline to charge good-faith security research. Research for extortion is excluded. |
| R9.9 | [*Cybersecurity in Medical Devices* guidance](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket) | US FDA | 2026-02-03 | V | Expects threat modelling and an SBOM for medical devices. |
| R9.10 | [Unprotected Medical Systems Expose Data on Millions of Patients](https://www.securityweek.com/unprotected-medical-systems-expose-data-millions-patients) (reporting on Greenbone research) | SecurityWeek | 2020-01-16 | V2 | Of 2,300 PACS imaging servers analysed in 2019, 590 were reachable from the internet with no protection. They held more than 24.5 million patient records from 52 countries, and more than 460 were still online in early 2020. |

**Design decisions.**
- `D9.1` No feature may access, change or query a third-party device. That keeps the platform far from the conduct penalised in R9.1 and R9.3, and from the grey zone R9.8 tries to handle.
- `D9.2` IP addresses are treated as personal data (R9.5, R9.2). Detailed data are visible only to verified owners and expire with retention limits; public statistics are aggregated with a minimum group size (R9.4).
- `D9.3` Medical-device findings never store or display images or patient metadata (R9.9, R9.10).
- `D9.4` Aggregate, model-level insights can support vendors' CRA and ETSI obligations; this is on the roadmap (R9.6, R9.7).

---

## 10. Impact: do notifications and exposure management actually work?

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R10.1 | Li et al., [*You've Got Vulnerability: Exploring Effective Vulnerability Notifications*](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/li) | USENIX Security | 2016 | V | Direct, detailed notifications to WHOIS abuse contacts worked best. For ICS, direct notices led 6.8% of contacts to patch, versus 1.7% through national CERTs and 1.0% through US-CERT. The best regimen reached about 18% remediation: significant, but modest. |
| R10.2 | Stock et al., [*Hey, You Have a Problem*](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/stock) | USENIX Security | 2016 | V | Only 5.8% of 35,832 reports were confirmed received, but about 40% of those that were read led to a fix. Reaching the owner is the bottleneck. |
| R10.3 | Durumeric et al., [*The Matter of Heartbleed*](https://jhalderm.com/pub/papers/heartbleed-imc14.pdf) | ACM IMC | 2014 | V | A notification experiment covering about 150,000 hosts produced a 47% increase in patching by notified operators. |
| R10.4 | Kührer et al., [*Exit from Hell?*](https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/kuhrer) | USENIX Security | 2014 | V | A coordinated notification campaign cut vulnerable NTP amplifiers by more than 92%. |
| R10.5 | [Thousands of Exposed Fuel Gauges Just Left the Internet](https://www.bitsight.com/blog/thousands-exposed-fuel-gauges-just-left-internet) | Bitsight | 2026-08-06 | V | After the April 2026 advisories, US internet-exposed tank-gauge IPs fell 56% from the March peak (port 10001 −65%), while port 8001 barely moved (−4%). Exposure can be removed quickly, but it must be measured per service. |
| R10.6 | [IntelMQ](https://github.com/certtools/intelmq) | CERT community (certtools) | 2026 | V | Open-source (AGPL-3.0) pipeline for CSIRTs to collect and process security feeds, including automated notifications. |
| R10.7 | [CSET](https://github.com/cisagov/cset) | CISA / INL | 2026 | V | Free self-assessment tool for ICS/OT and IT against standards. It does not monitor exposure. |
| R10.8 | [Cyber Hygiene Services](https://www.cisa.gov/cyber-hygiene-services) | CISA | 2026 | V | Free vulnerability scanning, but only for US-based governments and critical-infrastructure organisations. |
| R10.9 | [Digital Public Goods Standard](https://digitalpublicgoods.net/standard/) | DPGA | 2026 | V | Indicators include open licensing, clear ownership, documentation, data extraction, privacy and applicable laws, standards and best practices, and do-no-harm. |
| R10.10 | [Cybersecurity for the Water Sector](https://www.epa.gov/waterriskassessment/epa-cybersecurity-water-sector) | US EPA | updated 2026-09-22 | V | Attacks on public water systems are increasing. Basic cyber hygiene measurably helps. |

**Design decisions.**
- `D10.1` Notices are **direct, specific and actionable**: one asset, one problem, three steps, and a link to verify (R10.1). CERT-mediated delivery is supported but not assumed to be better.
- `D10.2` Reaching the right person is the bottleneck (R10.2), so the platform invests in contact discovery (`security.txt`, RDAP `abuse`) and lets owners self-serve, which removes the notification hop entirely.
- `D10.3` Success is measured as **time to remediation per exposed service**, not as the number of notices sent (R10.3–R10.5).
- `D10.4` Pinkward complements IntelMQ, CSET, Cyber Hygiene and Shadowserver rather than duplicating them. It consumes Shadowserver data and leaves CERT feed plumbing to IntelMQ (R10.6–R10.8).
- `D10.5` The project aims to meet the Digital Public Goods indicators: open licence, documentation, privacy by design, do-no-harm (R10.9).

---

## 11. Exposure beyond industrial systems

Checked on 2026-11-28 against the KEV JSON feed (catalog 2026.11.27) and the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R11.1 | [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) entries CVE-2024-21762, CVE-2024-3400, CVE-2023-4966, CVE-2025-0282 and CVE-2019-0708 | CISA | added 2021-11-03 to 2025-01-08 | V | Fortinet FortiOS, Palo Alto Networks PAN-OS, Citrix NetScaler ADC and Gateway, Ivanti Connect Secure, and Microsoft Remote Desktop Services. All five are marked `knownRansomwareCampaignUse: Known`. Internet-facing remote-access gateways are a recurring entry point. |
| R11.2 | [BOD 23-02: Mitigating the Risk from Internet-Exposed Management Interfaces](https://www.cisa.gov/news-events/directives/binding-operational-directive-23-02) | CISA | 2023-06-13 | V | Within 14 days of discovering a networked management interface on the internet, US federal agencies must remove it from the internet or put it behind a zero-trust access control. |
| R11.3 | Vendor hardening guides: [MongoDB security checklist](https://www.mongodb.com/docs/manual/administration/security-checklist/), [Elasticsearch minimal security](https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html), [Redis security](https://redis.io/docs/latest/operate/oss_and_stack/management/security/), [Docker daemon socket protection](https://docs.docker.com/engine/security/protect-access/), [SMB secure traffic](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-secure-traffic) | MongoDB, Elastic, Redis, Docker, Microsoft | current | V | Bind data stores to private interfaces, enable authentication and TLS, protect the Docker API with SSH or mutual TLS, block SMB at the perimeter and disable SMBv1. |
| R11.4 | [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314) | IETF | 2018-01 | V | Cleartext mail access is obsolete; clients and servers should use implicit TLS (993 for IMAP, 995 for POP3). |

| R11.5 | Mail and web standards: [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) (SPF), [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) (DMARC, obsoleted in 2026 by R11.14), [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) (DKIM), [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) (MTA-STS), [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) (TLS 1.0 and 1.1 deprecated), [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325) (BCP 195: implementations MUST NOT negotiate NULL, RC4 or cipher suites under 112 bits such as export; SHOULD NOT negotiate static RSA or 3DES; MUST prefer forward secrecy), [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797) (HSTS), [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033) (DNSSEC), [BIMI Group](https://bimigroup.org/), [OWASP Secure Headers](https://owasp.org/www-project-secure-headers/) | IETF, BIMI Group, OWASP | 2011–2021 | V | The pass and fail conditions of the posture checks. |
| R11.6 | [Prevent dangling DNS entries and avoid subdomain takeover](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover) | Microsoft | current | V | A CNAME that points to a deprovisioned cloud resource lets anyone who re-creates that resource serve content on the subdomain. Fix: remove the record or re-create the resource. |

| R11.7 | [The NIST Cybersecurity Framework (CSF) 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) (CSWP 29) | NIST | 2024-02-26 | V | Six functions: Govern, Identify, Protect, Detect, Respond, Recover. Subcategories used: GV.RR-02, ID.AM-01, ID.AM-02, ID.RA-01, ID.RA-03, ID.RA-08, PR.AA-05, PR.DS-02, PR.PS-01, PR.PS-02, PR.IR-01, DE.CM-01, RS.MI-02 (wording checked against the PDF). |
| R11.8 | [CIS Critical Security Controls v8](https://www.cisecurity.org/controls/v8) | Center for Internet Security | 2021 | V | 18 controls, including 1 (asset inventory), 4 (secure configuration), 7 (continuous vulnerability management), 9 (email and web browser protections), 12 (network infrastructure), 13 (network monitoring) and 18 (penetration testing). |
| R11.9 | [ED 19-01: Mitigate DNS Infrastructure Tampering](https://www.cisa.gov/news-events/directives/ed-19-01-mitigate-dns-infrastructure-tampering) | CISA | 2019-01-22 (closed 2026-01-08) | V | Attackers who obtained the credentials of DNS accounts changed A, MX and NS records to redirect and intercept web and mail traffic, and obtained valid certificates for the redirected names. Required actions: audit public DNS records, change the passwords of DNS accounts, add multi-factor authentication, and monitor certificate transparency logs for certificates nobody requested. CISA closed the directive in January 2026, its purposes met; the technique stays documented. Checked on 2026-11-30. |
| R11.10 | MITRE ATT&CK Enterprise: [T1566 Phishing](https://attack.mitre.org/techniques/T1566/), [T1584.001 Compromise Infrastructure: Domains](https://attack.mitre.org/techniques/T1584/001/), [T1596.003 Search Open Technical Databases: Digital Certificates](https://attack.mitre.org/techniques/T1596/003/) | MITRE | current | V | Sender spoofing is a documented technique, and mitigation M1054 recommends SPF, DKIM and DMARC against it. Subdomain hijacking through DNS entries that point to deprovisioned resources is part of T1584.001. Adversaries search public certificate data for information about victims (T1596.003). Checked on 2026-11-30. |
| R11.11 | MITRE ATT&CK Enterprise: [T1583.001 Acquire Infrastructure: Domains](https://attack.mitre.org/techniques/T1583/001/), [T1588.004 Obtain Capabilities: Digital Certificates](https://attack.mitre.org/techniques/T1588/004/) | MITRE | T1583.001 v1.4 (2026-09-18) | V | Adversaries register domains that look like legitimate ones (homoglyphs, another top-level domain, typosquatting, internationalized names written with Cyrillic or Greek letters) for phishing and drive-by compromise, and several tracked groups registered look-alikes of the organizations they targeted. The detection advice is to watch for domains created with a structure similar to your own, including under other top-level domains, and to track newly issued certificates. Mitigation M1056: an organization may register similar domains itself to deter typosquatting. Checked on 2026-12-05. |
| R11.12 | [UTS #39: Unicode Security Mechanisms](https://www.unicode.org/reports/tr39/) (confusable detection), [RFC 3492](https://www.rfc-editor.org/rfc/rfc3492) (Punycode), [RFC 5890](https://www.rfc-editor.org/rfc/rfc5890) (IDNA definitions) | Unicode Consortium, IETF | 18.0.0 (2026-08-27); 2003; 2010 | V | Characters of different scripts can be confusable (mixed-script and whole-script confusables). An internationalized label travels in DNS as an ASCII-compatible "xn--" label encoded with Punycode. Pinkward uses a short, reviewed list of Cyrillic and Greek letters that look like Latin ones; it does not claim to implement the confusable-detection functions of UTS #39. Checked on 2026-12-05. |
| R11.13 | Evidence and contacts for look-alike domains: [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) (Certificate Transparency) as indexed by [crt.sh](https://crt.sh/), [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505) (null MX), [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083) and [RFC 9224](https://www.rfc-editor.org/rfc/rfc9224) (RDAP responses and bootstrap), [2013 Registrar Accreditation Agreement](https://www.icann.org/resources/pages/approved-with-specs-2013-09-17-en), section 3.18 | IETF, Sectigo (crt.sh), ICANN | 2013–2022 | V | Publicly trusted certificates are logged, and crt.sh answers name searches in JSON, with `%` as wildcard and `exclude=expired` for valid certificates only. A domain that accepts no mail can say so with a null MX record ("MX 0 ."). RDAP finds a domain's registry server through IANA's `dns.json` bootstrap file and returns the registrar with its abuse contact. ICANN-accredited registrars must keep an abuse contact and take reasonable and prompt steps to investigate reports of abuse. Checked on 2026-12-05. |
| R11.14 | DMARC: [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989) (the protocol) and [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990) (aggregate reporting) | IETF | 2026-05 | V | Together they obsolete RFC 7489. A domain owner starts at `p=none`, reads the aggregate reports, makes every legitimate stream of mail pass, and only then asks receivers to quarantine and to reject, which can take months (RFC 9989, sections 5.1.5 to 5.1.7). The `pct` tag is gone; `t=y` (testing mode) asks receivers to apply less than the policy names. An aggregate report is an XML document, sent compressed, with the reporter, a report id, the date range, the policy the receiver saw, and one row per sending address with its count, its SPF and DKIM results and the receiver's disposition. Report consumers must expect XML and decompression attacks, and forged reports (RFC 9990, section 8). Checked on 2026-12-05. |
| R11.15 | [XML security in the Python documentation](https://docs.python.org/3/library/xml.html#xml-vulnerabilities), [defusedxml](https://pypi.org/project/defusedxml/) | Python Software Foundation; C. Heimes | Python 3 (current); defusedxml 0.7.1 (2021-03-08) | V | Parsing XML from an attacker exposes entity expansion ("billion laughs", quadratic blowup) and decompression bombs; the Python documentation sends anyone who parses untrusted data to its XML security section. defusedxml wraps the standard parsers and can refuse document type declarations (`forbid_dtd`, off by default), entity declarations (`forbid_entities`) and external references (`forbid_external`). Its parsers do not limit decompression, so Pinkward caps every size itself. Checked on 2026-12-05. |

**Design decisions.**
- `D11.1` Remote-access gateways, management interfaces, data stores and container APIs get their own knowledge packs (R11.1–R11.3).
- `D11.2` Shared web ports never classify a service on their own: a product or protocol must identify it (`port_only: false`), because port 443 is every web site.
- `D11.3` Known-exploited gateway flaws are vendor-scoped and labelled "possible" until the version is confirmed, as for cameras (R4.7).
- `D11.4` Surface monitoring compares dated photos of the surface. New name or mail servers open Urgent findings, because changing those records is how stolen DNS accounts were used to intercept traffic (R11.9); new host names are watched because adversaries search certificate data too (R11.10). See [ADR 0007](adr/0007-surface-monitoring.md).
- `D11.5` Look-alike domains are searched for only from verified domains, in certificate logs and public DNS records, as the detection advice of R11.11 suggests. One with a web address or mail servers becomes a Planned finding; mail servers, or a web address with a certificate younger than 30 days, raise it to Urgent, and both to Immediate (R11.10, R11.11). Takedown requests go to the registrar and the host found in RDAP (R11.13), never to the look-alike. See [ADR 0010](adr/0010-lookalike-domains.md).
- `D11.6` DMARC aggregate reports are stored only for verified domains, parsed with defusedxml with document types, entities and external references refused, and capped at every stage of decompression (R11.14, R11.15). The guided path follows RFC 9989: `p=none`, then reports from at least two receivers over 14 days, every sender of the organization passing and every large unknown sender decided, then quarantine, then reject (R11.14). Forged mail delivered while the policy is not enforced is Urgent (R11.10). See [ADR 0012](adr/0012-dmarc-reports.md).

## 12. Assisted remediation with language models

Checked on 2026-12-05 against the publishers' pages; NIST AI 600-1 was read as its PDF.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R12.1 | [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/): [LLM01 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/), [LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/), [LLM05 Improper Output Handling](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/), [LLM09 Misinformation](https://genai.owasp.org/llmrisk/llm092025-misinformation/), [LLM10 Unbounded Consumption](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/) | OWASP Gen AI Security Project | 2025 | V | Content a model reads from outside sources can carry instructions that change its behaviour (indirect prompt injection), and no method is known to prevent it fully: constrain the model to its task, ask for source citations, check the output format with deterministic code, keep untrusted content apart, give the model the least privilege and have a person approve high-risk actions (LLM01). Sensitive values can be found by pattern matching and redacted before processing, and limiting what the model sees limits what it can leak; restrictions written only in the system prompt may not be honoured (LLM02). A model's output is untrusted input: validate it, encode it for where it is shown, and never pass it to a shell or `eval` (LLM05). Models write credible but fabricated content (hallucination) and people over-rely on it; the mitigations are retrieval from verified sources, automatic validation of key outputs, human oversight, and labelling generated content with its limits (LLM09). Input size limits, rate limits, quotas, timeouts and throttling bound the cost of inference (LLM10). |
| R12.2 | [Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile](https://doi.org/10.6028/NIST.AI.600-1) (NIST AI 600-1) | NIST | 2024-07-26 | V | A cross-sectoral profile of the AI RMF 1.0 for generative AI. *Confabulation* is the production of confidently stated but erroneous or false content, and outputs may include confabulated logic or citations that make a wrong answer look justified. *Human-AI configuration* covers automation bias and over-reliance; *data privacy* covers the leakage and unauthorized disclosure of personal or sensitive data. Suggested action MS-2.5-003: review and verify the sources and citations in generated outputs, before deployment and while monitoring. |
| R12.3 | [Ollama API](https://github.com/ollama/ollama/blob/main/docs/api.md) (also published at docs.ollama.com/api), [Modelfile reference](https://docs.ollama.com/modelfile) | Ollama | current | V | A server on the same computer, at `http://localhost:11434` in the examples. `POST /api/chat` takes the model, the messages with their roles (system, user), `"stream": false` for one answer, `format` as a JSON schema for structured outputs, and `options` such as `temperature` and `num_predict`, the most tokens to generate (-1 by default: no limit). `GET /api/tags` lists the models available locally; a name without a tag means `latest`. |

**Design decisions.**
- `D12.1` The remediation assistant writes only from numbered sources the platform assembles: the finding's knowledge entry and its plan, what the inventory detected, and the explanation of the priority. Banners, text typed by people and other findings are never sources, and the default provider uses no model at all (R12.1: LLM01, LLM09). See [ADR 0013](adr/0013-remediation-assistant.md).
- `D12.2` Every answer, from any provider, is checked by deterministic code before it is shown: its shape, its citations, the knowledge base's primary fix, and no command, weakness or link that is not in a source (R12.1: LLM01, LLM05, LLM09). The checks prove that a cited source exists, not that a sentence follows from it; that stays with the person who reviews the draft, who sees every source beside it (R12.2, MS-2.5-003).
- `D12.3` Answers are labelled *Draft* until a person reviews them, never change a finding, its plan or its priority, and nothing they propose is run (R12.1: LLM05, LLM09; R12.2: automation bias).
- `D12.4` Before anything leaves the platform, the organization's name, its addresses, host names and e-mail addresses become placeholders, and the draft's page shows exactly what was sent (R12.1: LLM02; R12.2: data privacy). A model on the same computer is reached on loopback only (R12.3).
- `D12.5` Model drafts are limited per organization and hour, one at a time per finding, with bounded tokens, size and time (R12.1: LLM10).

## 13. Cloud accounts: what they expose, read with the owner's permission

Checked on 2026-12-05 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R13.1 | Amazon S3 User Guide: [Blocking public access to your Amazon S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) (with "The meaning of public"), [Controlling ownership of objects and disabling ACLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html); API reference: [ListBuckets](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html), [GetBucketPolicyStatus](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html) | Amazon Web Services | current | V | Four Block Public Access settings (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets) exist for the account and for each bucket, and S3 applies the most restrictive combination. An access control list is public when it grants a permission to the AllUsers or AuthenticatedUsers groups. With IgnorePublicAcls, S3 ignores public access control lists; with RestrictPublicBuckets, a bucket with a public policy lets in only AWS services and the owner's own account. Bucket owner enforced, the default for new buckets, turns access control lists off. GetBucketPolicyStatus says whether a bucket's policy is public without returning the policy. ListBuckets returns each bucket's region and pages with `max-buckets` and a continuation token. |
| R13.2 | AWS Security Hub controls: [Amazon S3](https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html), [Amazon EC2](https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html), [Amazon RDS](https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html) | Amazon Web Services | current | V | S3.1 asks for the four account-level Block Public Access settings (Medium) and S3.8 for the bucket-level ones (High); S3.2 and S3.3 flag public read and public write (Critical). EC2.13 and EC2.14 flag security groups that allow 0.0.0.0/0 or ::/0 to port 22 or 3389 (High). EC2.19 flags unrestricted access to high-risk ports (Critical): 20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432, 5500, 5601, 8080, 8088, 8888, 9200 and 9300, from 0.0.0.0/0 or ::/0. RDS.2 flags database instances whose PubliclyAccessible setting is on (Critical). |
| R13.3 | IAM User Guide: [The confused deputy problem](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html), [Access to AWS accounts owned by third parties](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html), [Session policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session); STS API: [AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html), [GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) | Amazon Web Services | current | V | A third party that assumes roles in its customers' accounts should give each customer an external ID it generates, which the role's trust policy requires with a `StringEquals` condition on `sts:ExternalId`; it is not a secret, and it stops one customer from making the third party act on another's account. AssumeRole takes a session of 900 to 43,200 seconds (3,600 by default) and a session name of 2 to 64 characters; a session policy passed with it limits the session to the intersection of the role's permissions and the policy, and can never add any. GetCallerIdentity needs no permission. |
| R13.4 | [Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html): actions of Amazon S3, Amazon EC2, Elastic Load Balancing and Amazon RDS | Amazon Web Services | current | V | The read actions the connector needs exist with these names: `s3:ListAllMyBuckets` (List), `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketOwnershipControls`, `s3:GetAccountPublicAccessBlock` (Read, no resource), `ec2:DescribeRegions`, `ec2:DescribeInstances`, `ec2:DescribeSecurityGroups`, `ec2:DescribeAddresses`, `elasticloadbalancing:DescribeLoadBalancers` (both generations of load balancer) and `rds:DescribeDBInstances`. None of them reads an object, a row or a secret. |
| R13.5 | MITRE ATT&CK Enterprise: [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/), [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) | MITRE | T1530 v2.2 (2026-11-03); T1133 v2.5 (2026-05-12) | V | Adversaries read data from cloud storage left open to the public; ShinyHunters collected data from insecure cloud buckets. Mitigations include auditing (M1047), encryption (M1041) and restricting permissions (M1022). Adversaries use remote services such as RDP, SSH and VPNs as their way in; Play used RDP and VPN connections for initial access. Mitigations include limiting access over the network (M1035), segmentation (M1030) and multi-factor authentication (M1032). |

**Design decisions.**
- `D13.1` The connector reads an account only through a role the owner creates, which requires the platform's external ID; before the first check, AWS must refuse the platform without it. Each session lasts 15 minutes and carries a session policy with the 13 reads and nothing else, so a role with more rights still reads only this (R13.3, R13.4). The platform's own keys come from the environment only. See [ADR 0014](adr/0014-cloud-connector.md).
- `D13.2` What counts as exposed is what AWS itself says: S3's meaning of public with the four Block Public Access settings (R13.1), firewall rules open to 0.0.0.0/0 or ::/0 on the ports of EC2.19 and on those the knowledge base identifies, judged per address family, and databases with PubliclyAccessible on (R13.2).
- `D13.3` A public bucket is Urgent, Immediate when anyone can also write to it (R13.2: S3.2, S3.3; R13.5: T1530). A sensitive port open to everyone is Planned, Urgent for remote administration, databases and industrial protocols (R13.2: EC2.13, EC2.14, EC2.19; R13.5: T1133). A public database is Planned, Urgent when a firewall rule lets everyone reach it (R13.2: RDS.2).
- `D13.4` What an account reports is confirmed by the account, shown while it stays connected, and never tested or looked up. A finding closes only after a complete read of the same place no longer sees it.

## 14. Ticket and chat integrations

Checked on 2026-12-05 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R14.1 | GitHub REST API: [Issues](https://docs.github.com/en/rest/issues/issues), [Issue comments](https://docs.github.com/en/rest/issues/comments), [API versions](https://docs.github.com/en/rest/about-the-rest-api/api-versions), [Breaking changes](https://docs.github.com/en/rest/about-the-rest-api/breaking-changes), [Rate limits for the REST API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) | GitHub | API version 2026-03-10 | V | Issues are created with `POST /repos/{owner}/{repo}/issues` (title, body, labels; 201) and changed with `PATCH .../issues/{issue_number}`, whose `state_reason` is `completed`, `not_planned` or `reopened`; comments are added with `POST .../issues/{issue_number}/comments` (201). A fine-grained token needs the *Issues* repository permission (write). The `X-GitHub-Api-Version` header picks a dated version: 2026-03-10 and 2022-11-28 are supported, requests without the header get 2022-11-28, and an unsupported version answers 410. A primary rate limit answers 403 or 429 with `x-ratelimit-remaining` at 0: wait until `x-ratelimit-reset` (UTC epoch seconds). A secondary limit answers 403 or 429: honour `retry-after`, otherwise wait at least a minute, longer each time, and give up after some tries; requests made while limited may get an integration banned. At most 80 requests that create content a minute and 500 an hour, counting the web interface. |
| R14.2 | GitHub Docs: [Validating webhook deliveries](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries), [Webhook events and payloads: issues](https://docs.github.com/en/webhooks/webhook-events-and-payloads#issues) | GitHub | current | V | With a secret, each delivery carries `X-Hub-Signature-256`: `sha256=` and the hexadecimal HMAC-SHA256 of the body, to be compared in constant time; the documented test (secret `It's a Secret to Everybody`, body `Hello, World!`) gives `757107ea…b043e17`. Deliveries carry `X-GitHub-Event` and a unique `X-GitHub-Delivery`. The `issues` event has the actions `closed` and `reopened`, with the issue's `state_reason`, `updated_at`, the repository and the sender's login. |
| R14.3 | Atlassian developer docs, Jira Cloud: [Webhooks](https://developer.atlassian.com/cloud/jira/platform/webhooks/), [REST API v3: Issues](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/), [Issue search](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/), [Basic auth for REST APIs](https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/) | Atlassian | current | V | A webhook with a secret carries `X-Hub-Signature` as `method=signature` (WebSub), an HMAC of the body; the documented test (secret `It's a Secret to Everybody`, body `Hello World!`, sha256) gives `a4771c39…3263c9`. `jira:issue_updated` webhooks accept a JQL filter; failed deliveries (408, 409, 425, 429, 5xx, timeouts) are retried, so one webhook can arrive twice, with the same `X-Atlassian-Webhook-Identifier`. Issues are created with `POST /rest/api/3/issue`, moved by the transitions their workflow offers (`GET` and `POST .../transitions`, each with its target status and category), commented with `POST .../comment` in the Atlassian Document Format, and found with `GET /rest/api/3/search/jql`. Basic authentication uses an account's e-mail address and an API token, recommended for scripts and manual calls; apps that collect customers' API tokens break Atlassian's security requirements and should be one distributable OAuth 2.0 (3LO) app. |
| R14.4 | Slack Developer Docs: [Sending messages using incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) | Slack | current | V | An incoming webhook is a unique `https://hooks.slack.com/services/…` address for one channel, which contains a secret and should be kept out of public places. It takes a JSON body with `text` and optional layout blocks, cannot change its channel, and answers 200 with the text `ok`. Errors come with a status (such as 400, 403 or 404) and a word such as `invalid_payload`, `action_prohibited`, `channel_not_found` or `no_service`, and should not be retried without a correction. |
| R14.5 | Microsoft Learn: [Create Incoming Webhooks](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook), [Microsoft Teams connector](https://learn.microsoft.com/en-us/connectors/teams/), [Troubleshoot Power Automate triggers](https://learn.microsoft.com/en-us/troubleshoot/power-platform/power-automate/flow-run-issues/triggers-troubleshoot); Microsoft Q&A: [Your flow has a new trigger URL](https://learn.microsoft.com/en-us/answers/questions/5606972/your-flow-has-a-new-trigger-url) | Microsoft | current | V | Office 365 connectors in Teams, connector-based incoming webhooks included, were retired in May 2026: workflows with the *When a Teams webhook request is received* trigger replace them and take Adaptive Cards (`type: message` with an attachment of `application/vnd.microsoft.card.adaptive`) by POST only. More than four requests a second are throttled (429). From November 30, 2025, trigger addresses on `logic.azure.com` moved to new addresses, which can be longer than 255 characters; the new ones are on hosts under `environment.api.powerplatform.com` (seen on Microsoft Q&A). |
| R14.6 | [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md) | Standard Webhooks | current | V | Each message carries `webhook-id` (the same on every try, an idempotency key), `webhook-timestamp` (Unix seconds) and `webhook-signature`: `v1,` and the base64 HMAC-SHA256 of `id.timestamp.body`, keyed with the base64-decoded part of a `whsec_` secret of 24 to 64 random bytes. Receivers check the timestamp against a tolerance. Success is any 2xx; redirects count as failures; 410 means stop sending; 429, 502 and 504 mean slow down, and a `retry-after` should be honoured. Retries follow an exponential schedule with jitter; a request should time out after 15 to 30 seconds. |

**Design decisions.**
- `D14.1` Each finding becomes one task per integration, kept in step by desired state: one message at a time per ticket, written when it is sent and skipped if no longer needed. A ticket closes only when a retest verifies the fix or two people accept the risk. See [ADR 0015](adr/0015-ticket-and-chat-integrations.md).
- `D14.2` A tracker can report a fix, never confirm one: closing an issue as done schedules a retest, closing it without a fix changes nothing, and messages back are refused without the integration's signature (R14.2, R14.3, R14.6).
- `D14.3` Tokens, chat addresses and secrets live only in the environment, under names that carry the integration's reference; requests go through the outbound guard to fixed hosts per kind, a Teams workflow host or a host inside a verified domain, never following redirects (R14.4, R14.5, R14.6).
- `D14.4` Busy or silent services are tried again after growing waits with jitter, at most ten times; a service that asks to slow down gets nothing at all until the time it gives; each integration stays under 20 messages a minute and 200 an hour, within GitHub's limits on new content (R14.1, R14.6).
- `D14.5` Creating twice is avoided by a marker in every ticket, looked up before a create is tried again, and by the same `webhook-id` on every try of a signed webhook (R14.1, R14.3, R14.6).

---

## 15. Compliance frameworks

Checked on 2026-12-05 against the publishers' pages. Only identifiers and facts about the frameworks are used; their text is not copied.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R15.1 | [eCFR: 45 CFR Part 164, Subpart C](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C) | Office of the Federal Register; rule by the U.S. Department of Health and Human Services (HHS) | up to date as of 2026-12-03 | V | The Security Rule applies to covered entities and business associates and their electronic protected health information. Its standards are in 164.308 (administrative), 164.310 (physical), 164.312 (technical), 164.314 (organizational) and 164.316 (policies and documentation), and go down to implementation specifications such as 164.308(a)(1)(ii)(A) and (B), each required or addressable. 164.306 lets an entity weigh its size, capabilities and costs when choosing measures, so compliance rests on its own risk analysis. |
| R15.2 | [Federal Register: HIPAA Security Rule To Strengthen the Cybersecurity of Electronic Protected Health Information](https://www.federalregister.gov/documents/2025/01/06/2024-30983/hipaa-security-rule-to-strengthen-the-cybersecurity-of-electronic-protected-health-information) | HHS Office for Civil Rights | 2025-01-06 (90 FR 898) | V | A proposed rule, not a final one: among other changes it would end the difference between required and addressable specifications and ask for an asset inventory, regular vulnerability scans and penetration tests. Secondary sources (V2) report that HHS's regulatory agenda lists its final action as a long-term action, so the rule in force is what applies today. |
| R15.3 | PCI SSC: [PCI DSS](https://www.pcisecuritystandards.org/standards/pci-dss/), [Just published: PCI DSS v4.0.1](https://blog.pcisecuritystandards.org/just-published-pci-dss-v4-0-1) | PCI Security Standards Council | June 2024 | V (edition), V2 (requirement numbers) | v4.0.1 is a limited revision of v4.0: corrections and clarifications, no requirements added or deleted. The standard itself comes from the Council's document library after accepting a licence agreement, which was not done; requirement numbers were checked against the Council's self-assessment questionnaire material and secondary sources. It applies to the cardholder data environment and the systems connected to it; compliance is validated by a Qualified Security Assessor or a self-assessment, and the external vulnerability scans of 11.3.2 must come from an Approved Scanning Vendor. |
| R15.4 | AICPA & CIMA: [2017 Trust Services Criteria (With Revised Points of Focus – 2022)](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) | AICPA | 2017, points of focus 2022 | V2 ([Vanta](https://www.vanta.com/resources/soc-2s-trust-service-criteria), [Secureframe](https://secureframe.com/hub/soc-2/common-criteria)) | The criteria are published as a download, which was not made; their identifiers were checked against two secondary sources. The criteria (TSP section 100) have five categories: security, availability, processing integrity, confidentiality and privacy. Security is the common criteria, CC1 to CC9 (33 criteria), which every SOC 2 examination includes. Only a CPA firm's examination leads to a SOC 2 report. |
| R15.5 | ISO: [ISO/IEC 27001:2022](https://www.iso.org/standard/27001), [Amendment 1:2024](https://www.iso.org/standard/88435.html); ANSI: [ISO/IEC 27001 2013 and 2022 compared](https://blog.ansi.org/anab/iso-iec-27001-2013-2022-comparison/) | ISO and IEC | 2022, amended 2024 | V | The third edition (2022) is current; Amendment 1:2024 adds climate-action changes. Annex A lists 93 controls in four themes: organizational (5.1 to 5.37), people (6.1 to 6.8), physical (7.1 to 7.14) and technological (8.1 to 8.34), down from 114 in the 2013 edition. An organization chooses its controls through risk treatment and its statement of applicability; certification comes from an accredited body's audit of the whole management system. |

**Design decisions.**
- `D15.1` Each framework is one reviewed data file with identifiers, titles in our own words and the kinds of evidence that count; every kind of evidence is mapped or listed as unmapped with a reason. See [ADR 0016](adr/0016-compliance-mapping.md).
- `D15.2` Identifiers only: no framework text is copied, and a test compares every title with the official short titles (R15.3, R15.4, R15.5).
- `D15.3` The platform never says a control is met: a control has open problems, an accepted risk, support or no evidence yet, and notes say where the evidence is narrower than the control, such as the approved scanning vendor of PCI DSS 11.3.2 (R15.3) and the entity's own risk analysis under HIPAA (R15.1).
- `D15.4` The mapping follows the editions in force: the HIPAA Security Rule without the 2025 proposal (R15.1, R15.2), PCI DSS v4.0.1 (R15.3), the SOC 2 common criteria only (R15.4) and ISO/IEC 27001:2022 Annex A (R15.5).

---

## 16. Drawing the attack path map

Checked on 2026-12-06 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R16.1 | [Subresource Integrity](https://www.w3.org/TR/SRI/) | W3C Web Application Security Working Group | Level 2 Working Draft, 2026-03-20 | V | A `script` element's `integrity` attribute holds a hash algorithm and the base64 digest of the expected bytes, such as `sha384-…`. Browsers must support SHA-256, SHA-384 and SHA-512 and use the strongest one given. If the bytes do not match, the fetch is treated as a network error: the script does not run and the element fires an `error` event. A resource from another origin must also be fetched with CORS for the check to apply; a script from the page's own origin needs nothing more. |
| R16.2 | WAI-ARIA Authoring Practices Guide: [Developing a Keyboard Interface](https://www.w3.org/WAI/ARIA/apg/practices/keyboard-interface/) | W3C Web Accessibility Initiative | current | V | A composite widget should be one stop in the tab order; the arrow keys move focus inside it. With a roving `tabindex`, the element that has focus has `tabindex="0"` and every other one `-1`; a key press moves `0` to the next element and calls `focus()` on it. `aria-activedescendant` is the alternative, where the container keeps focus. A positive `tabindex` is discouraged. |
| R16.3 | [WAI-ARIA Graphics Module 1.0](https://www.w3.org/TR/graphics-aria-1.0/) | W3C | Recommendation, 2018-10-02 | V | `graphics-document` is the role of a whole graphical document, such as a chart, map or diagram, whose parts carry meaning; `graphics-object` groups parts, and `graphics-symbol` is a graphic that stands for one item. |
| R16.4 | [Web Content Accessibility Guidelines (WCAG) 2.2](https://www.w3.org/TR/WCAG22/) | W3C | Recommendation, 2024-12-12 | V | 1.4.1 Use of Color (A): colour is not the only visual means of conveying information. 1.4.11 Non-text Contrast (AA): parts of graphics needed to understand the content and the states of controls have a contrast of at least 3:1 with what is next to them. 2.1.1 Keyboard (A): everything works from a keyboard. 2.4.7 Focus Visible (AA): the keyboard focus can be seen. |
| R16.5 | Wikipedia: [Layered graph drawing](https://en.wikipedia.org/wiki/Layered_graph_drawing), after K. Sugiyama, S. Tagawa and M. Toda, "Methods for visual understanding of hierarchical system structures", *IEEE Transactions on Systems, Man, and Cybernetics* SMC-11(2):109–125, 1981 | Wikipedia (revision of 2026-02-26) | 1981; 2026 | V2 | A layered (Sugiyama-style) drawing puts nodes on layers and draws edges between neighbouring layers. Its steps: make the graph acyclic, assign layers, add dummy nodes for long edges, order the nodes of each layer to reduce crossings, then assign coordinates. Minimising crossings is NP-hard, and stays NP-complete even when only one layer is reordered (Eades and Whitesides, 1994), so drawings use heuristics such as placing each node at the average (barycentre) or median position of its neighbours; coordinates can be assigned in linear time (Brandes and Köpf). |
| R16.6 | [Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) | W3C Web Application Security Working Group | Working Draft, 2026-10-27 | V | `script-src 'self'` allows scripts from the page's own origin. Without `'unsafe-inline'`, a nonce or a hash in the policy, inline `script` elements and event-handler attributes do not run. |

**Design decisions.**
- `D16.1` The map is drawn on the server from the findings' stored decisions: it adds no decision and collects nothing, and every node is a link the server answers, so it works without JavaScript. See [ADR 0017](adr/0017-attack-path-map.md).
- `D16.2` One script, the platform's own, served from the platform and pinned by its SHA-384 as Subresource Integrity, computed from the file; no third-party code, no CDN, no inline code, and the Content Security Policy unchanged (R16.1, R16.6).
- `D16.3` Four columns in a layered drawing: hosts, services and problems form a forest whose edges never cross, and each chain sits at the barycentre of its problems; linear apart from sorting, 600 problems at most per page (R16.5).
- `D16.4` The map is one tab stop with a roving `tabindex`; the arrow keys follow the columns and the links between them; the drawing has the `graphics-document` role, and each node's name says its kind, name, priority and links (R16.2, R16.3, R16.4).
- `D16.5` Priority by word and colour: each node names its priority on its second line, in the tones of `docs/colors.md`; the focus ring is 3 px, and the chains are also a table (R16.4).

## 17. Vendor remote access

Checked on 2026-12-06 against the publishers' pages; where a standard is sold or licensed, against
reputable secondary sources, marked V2.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R17.1 | [CISA and Partners Release Joint Guide to Securing Remote Access Software](https://www.cisa.gov/news-events/alerts/2023/06/06/cisa-and-partners-release-joint-guide-securing-remote-access-software) | CISA, NSA, FBI, MS-ISAC and the Israel National Cyber Directorate | 2023-06-06 | V | Remote access software, including the remote monitoring and management (RMM) tools that IT providers use, gives an attacker who gets hold of it the same reach as the provider, and its legitimate use makes the abuse hard to tell apart. The guide asks organizations to keep an inventory of the tools in use, allow only approved ones, review who can use them and read their logs. |
| R17.2 | [Protecting Against Malicious Use of Remote Monitoring and Management Software](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a) (AA23-025A) | CISA, NSA and MS-ISAC | 2023-01-25 | V | Attackers sent federal staff links that installed legitimate, portable remote support tools and used them to reach the victims' accounts. Such tools run with the user's rights and without administrator approval, and a provider's tool, once compromised, is a way into every customer it serves. Mitigations: audit the remote access tools in use, allow only the approved ones, and log and watch their use. |
| R17.3 | PCI DSS v4.0.1 through WithPCI: [7.2.4](https://withpci.pages.dev/requirements/7/7.2/7.2.4), [8.2.7](https://withpci.pages.dev/requirements/8/8.2/8.2.7), [12.8.1](https://withpci.pages.dev/requirements/12/12.8/12.8.1), [12.8.2](https://withpci.pages.dev/requirements/12/12.8/12.8.2), [12.8.4](https://withpci.pages.dev/requirements/12/12.8/12.8.4) | PCI Security Standards Council (requirements as published by WithPCI, paraphrased here) | June 2024 | V2 | 7.2.4: all user accounts, third parties' and vendors' included, and their access rights are reviewed at least once every six months. 8.2.7: accounts third parties use to reach, support or maintain system components remotely are enabled only during the time needed and disabled otherwise, and their use is monitored. 12.8.1: a list of third-party service providers (TPSPs) is kept, with a description of the services each one provides. 12.8.2: written agreements with them include their acknowledgment that they are responsible for the account data they handle; an attestation of compliance (AOC) is not such an acknowledgment. 12.8.4: each provider's PCI DSS compliance status is monitored at least once every twelve months. |
| R17.4 | NIST CSF 2.0 Supply Chain Risk Management (GV.SC), as listed by [Cloudaware](https://ce.prod.cloudaware.com/frameworks/nist-csf-v2.0/gv-sc/) | NIST (text as reproduced by Cloudaware) | CSF 2.0, 2024-02-26 | V2 | GV.SC-04: suppliers are known and prioritized by criticality. GV.SC-05: requirements to address cybersecurity risks in supply chains are established, prioritized and integrated into contracts and other agreements with suppliers. GV.SC-07: the risks posed by a supplier, its products and services are understood, recorded, prioritized, assessed, responded to and monitored over the course of the relationship. NIST's own reference tool did not finish loading. |
| R17.5 | [CIS Control 15: Service Provider Management](https://www.cisecurity.org/controls/service-provider-management) | Center for Internet Security | Controls v8.1 | V | Develop a process to evaluate service providers who hold sensitive data or are responsible for critical IT platforms or processes: keep an inventory of them, classify them, put security requirements in their contracts, assess and monitor them, and decommission them safely. |
| R17.6 | [ISO/IEC 27001:2013 and 2022 comparison](https://blog.ansi.org/anab/iso-iec-27001-2013-2022-comparison/) | ANSI National Accreditation Board (ANAB) | 2022 | V2 | Annex A of the 2022 edition: 5.18 Access rights, 5.19 Information security in supplier relationships, 5.20 Addressing information security within supplier agreements, 5.21 Managing information security in the ICT supply chain, 5.22 Monitoring, review and change management of supplier services. The standard itself is sold by ISO and was not read. |
| R17.7 | SOC 2 common criteria CC6.2 and CC9.2, as explained by [ISMS.online](https://www.isms.online/soc-2/controls/risk-mitigation-cc9-2-explained/) and [KirkpatrickPrice](https://kirkpatrickprice.com/video/soc-2-academy-registering-internal-external-users) | AICPA (criteria as described by an audit firm and a compliance vendor) | 2017 criteria, points of focus revised 2022 | V2 | CC6.2: before giving system credentials, the entity registers and authorizes new internal and external users, and removes credentials when access is no longer authorized. CC9.2: the entity assesses and manages the risks associated with vendors and business partners, with points of focus such as written requirements, periodic assessment and ending the relationship. |
| R17.8 | [eCFR: 45 CFR 164.308](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.308) | Office of the Federal Register; rule by HHS | up to date as of 2026-12-03 | V | 164.308(a)(4)(ii)(C), access establishment and modification (addressable): establish, document, review and modify a user's right of access. 164.308(b)(1): a covered entity may let a business associate handle electronic protected health information only with satisfactory written assurances, documented in a contract or other arrangement (164.314(a)). |
| R17.9 | [File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) | OWASP | current | V | Allow only the extensions the business needs; validate the `Content-Type`, which can be spoofed, and the file's signature, neither on its own; let the application name the file, limit the name's length and restrict its characters; set a file size limit; let only authorized users upload; store files on another server or outside the web root (a database is another option); serve them through a handler that maps an id to the file; and run them through an antivirus or a sandbox where one is available. |
| R17.10 | [Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | OWASP | current | V | Least privilege for every secret, with access scoped to the operations each workload needs; secrets rotated and revoked when no longer needed, automatically where possible; and audit logs of who reads, creates, rotates and revokes them. |

**Design decisions.**
- `D17.1` The register holds what people record: vendors, their ways in, the systems each one reaches among the organization's verified assets, who answers for it, its dates and its reviews. Nothing of a vendor's is scanned, tested or looked up (ADR 0001). See [ADR 0018](adr/0018-vendor-remote-access.md).
- `D17.2` An access past its end date or its review opens a finding, prioritised by the model of ADR 0003; a combination rule raises it with the problem of the remote access or industrial service it lands on, because a forgotten vendor account is how such tools are abused (R17.1, R17.2).
- `D17.3` Each review goes through checks written per method in a data file: named accounts, a second factor, the systems reached, sign-ins read, keys with least privilege that are replaced (R17.1, R17.2, R17.10).
- `D17.4` Reminders before and after each review and end date, and a register that counts as evidence for the controls that ask for a list of providers, reviewed access and providers' reports (R17.3 to R17.8).
- `D17.5` Evidence files are checked by extension, signature, size and quota, named by the platform from safe characters, kept in the database with their SHA-256 and served by id to analysts only (R17.9). No antivirus is run: the platform never opens a file, and it serves each one only as an attachment, with a sandboxing Content Security Policy, so the browser never displays it (R16.6).

## 18. Consultants across organizations

Checked on 2026-12-06 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R18.1 | [Protecting Against Cyber Threats to Managed Service Providers and their Customers](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-131a) (AA22-131A) | Cybersecurity authorities of the United Kingdom, Australia, Canada, New Zealand and the United States (CISA, NSA, FBI) | 2022-05-11 | V | Attackers compromise a managed service provider (MSP) to reach many of its customers at once. Customers should require multi-factor authentication on the accounts the provider uses to reach them, give the provider the least privilege for the time needed, make sure they can see and audit the provider's presence and activity in their systems, and disable its accounts when the contract ends; providers should keep their customers' data apart and disable accounts nobody uses. |
| R18.2 | [Multi-Tenant Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html) | OWASP | current | V | A tenant identifier in a request only selects: the tenant context must come from the person's membership or an explicit authorization. Test the authorization matrix across tenants, including the exact sharing path that is allowed; derive the routes and tables to test from the code and the schema, so that a new one cannot be missed; remove residual access when someone leaves; keep logs per tenant. |
| R18.3 | [Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) | OWASP | current | V | Enforce least privilege and deny by default; validate permissions on every request, on the server; log authorization events; create unit and integration tests for the authorization logic. |

**Design decisions.**
- `D18.1` A consultant reaches an organization only through a grant that one of its administrators gives, for a purpose and until a date, as a viewer or an analyst, never an administrator (R18.1, R18.3). See [ADR 0019](adr/0019-consultant-mode.md).
- `D18.2` The grant goes through the same resolution path as a membership, for the organization it names only; the slug in the address only selects (R18.2).
- `D18.3` Every grant, change and end, and everything a consultant changes, is in the organization's own audit chain, so the organization sees its provider's presence and activity (R18.1, R18.2).
- `D18.4` Access ends at its date, and at once when it is taken back or the account is closed (R18.1, R18.2).
- `D18.5` Isolation is tested from the URL configuration and the models themselves, with real data of two organizations, by GET and POST (R18.2, R18.3).
- `D18.6` Integrations a consultant would run for many organizations stay out: they would need each customer's API token, which Atlassian forbids for apps that serve many customers (R14.3).

## 19. Products attackers go through, and AI services

Checked on 2026-12-20 against the publishers' pages and the live feed.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R19.1 | [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), version 2026.12.18, and [CL0P Ransomware Gang Exploits MOVEit Vulnerability](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a) (AA23-158A) | CISA; CISA and FBI | 2026-12-18; 2023-06-07 | V | 1,861 entries. File transfer products appear again and again (Accellion FTA, MOVEit, GoAnywhere, Cleo, CrushFTP, Wing FTP, Gladinet), most marked as used by ransomware groups. The catalogue writes one product in many ways: Cisco's ASA has seven spellings, and Cleo appears only as "Multiple Products". |
| R19.2 | [Threat Actors Actively Targeting LLMs](https://www.greynoise.io/blog/threat-actors-actively-targeting-llms) | GreyNoise | 2026-01-08 | V | Its decoys recorded 91,403 attack sessions on AI servers from October 2025 to January 2026, among them two addresses that listed more than 73 model endpoints in 11 days. |
| R19.3 | [Vulnrichment](https://github.com/cisagov/vulnrichment) | CISA | read 2026-12-20 | V | CVE records with CISA's SSVC values (exploitation, automatable, technical impact) and affected versions, in the public domain (CC0). |
| R19.4 | [Model Context Protocol: Authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) | Model Context Protocol | 2025-11-25 | V | Authorization is optional. A protected server answers a request without a token with 401 and says where its authorization server is. |

**Design decisions.**
- `D19.1` One catalogue (`knowledge/products.yaml`) knows every name a product goes by, and links the entries of KEV to the products an organization runs. An entry spelled in a way no product knows is not matched, so the spellings are reviewed with each update of the catalogue (R19.1).
- `D19.2` A version is compared only when it can be: the answer is *affected*, *fixed* or *unknown*, and unknown is said. A flaw of a product whose version is unknown counts as a public method, not as proof that the service is being attacked (R19.1, R19.3).
- `D19.3` CVE records are fetched for the whole catalogue of products, never for what one organization runs, so that no request says what is installed there (R19.3).
- `D19.4` AI services are recognised with GET requests only. No prompt is sent, no model or tool is run or listed by name, and what is kept is the product, its version and whether it asked for a login (R19.2, R19.4).

## 20. Proving that a domain is yours

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R20.1 | [Bamboozling Certificate Authorities with BGP](https://www.usenix.org/conference/usenixsecurity18/presentation/birge-lee) and [Experiences Deploying Multi-Vantage-Point Domain Validation at Let's Encrypt](https://www.usenix.org/node/272233) | USENIX Security | 2018, 2021 | V | A domain check made from one place can be fooled by whoever controls the path to it. Checking from several places at once is the defence certificate authorities adopted. |
| R20.2 | [Domain Control Validation using DNS](https://datatracker.ietf.org/doc/html/draft-ietf-dnsop-domain-verification-techniques) (draft 14) | IETF | 2026-12-15 | V | How a service should verify a domain with a DNS record: random values, a dedicated name, expiry, and checking again. |
| R20.3 | [Alias Equals Zone?](https://www.usenix.org/node/320548) | USENIX Security | 2026 | V | Services that follow an alias at the name of the challenge can be led to accept a record that the domain's owner never wrote. |

**Design decisions.**
- `D20.1` A DNS proof needs two or more resolvers that agree, and no alias to another zone (R20.1, R20.3).
- `D20.2` A proof is a fact about today: it is checked again every day and closes within days when it is gone (R20.2).

## 21. Files left on a web site

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R21.1 | [Leaked Environment Variables Allow Large-Scale Extortion Operation in Cloud Environments](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/) | Palo Alto Networks, Unit 42 | 2024-08-15 | V | Attackers asked web sites for `/.env`, took cloud keys from the answers, and copied and held the owners' data to ransom. |
| R21.2 | [EmeraldWhale](https://www.sysdig.com/blog/emeraldwhale) | Sysdig | 2024-10-30 | V | A campaign that collected published `.git` folders to steal the passwords and tokens inside. |
| R21.3 | [4,500 of the Top 1 Million Websites Leaked Source Code, Secrets](https://trufflesecurity.com/blog/4500-of-the-top-1-million-websites-leaked-source-code-secrets) | Truffle Security | 2023 | V | A server may refuse the `.git` folder and still give the files in it, so a check asks for a file. |

**Design decisions.**
- `D21.1` The list of paths is short and fixed. There are no word lists, no names derived from the host, and nothing is followed further (R21.3).
- `D21.2` A file is recognised by its first bytes, which are never stored or shown; a secret found is never tried.

## 22. What AI assistants tell your customers

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R22.1 | [Large Language Models Are Falling for Phishing Scams](https://www.netcraft.com/blog/large-language-models-are-falling-for-phishing-scams) | Netcraft | 2025-07-01 | V | Asked where to sign in to 50 brands, one family of models gave 97 domains: 64 were the brand's, 28 had no owner or no content, 5 belonged to unrelated businesses. |
| R22.2 | [Non-Determinism of "Deterministic" LLM Settings](https://arxiv.org/abs/2408.04667) | Atil et al. | 2024 | V | The same question gives different answers, even with settings meant to prevent it, so one answer proves little. |

**Design decisions.**
- `D22.1` People ask and paste; the platform calls no AI service. The advice is to ask more than once, and the page marks what repeats (R22.2).
- `D22.2` An address in an answer is not evidence of abuse. It becomes a finding only through the look-alike rules, from public DNS facts.

## 23. Stolen cloud keys used to run AI models

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R23.1 | [LLMjacking: stolen cloud credentials used in new AI attack](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/) | Sysdig | 2024-05-06 | V | Thieves check stolen keys against ten AI services and sell the access; the publisher projects up to 46,080 dollars a day for one account. |
| R23.2 | [Monetizing compromised cloud models](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models) | Google Threat Intelligence | 2026-11-02 | V | In several 2026 incidents the charges of one day passed 100,000 dollars; in some, the owner had never turned the AI service on. |
| R23.3 | [Amazon Bedrock API keys](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html), [model invocation logging](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html), [Service Authorization Reference: Amazon Bedrock](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonbedrock.html) | AWS | n/a | V | Long-term keys are IAM service-specific credentials, meant for exploration only; logging keeps the text of prompts and answers; the action names. |
| R23.4 | [AWS Budgets: managing your costs](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html), [pricing](https://aws.amazon.com/aws-cost-management/aws-budgets/pricing/) | AWS | n/a | V | Budgets that only alert are free. A budget is visible to the account that created it. |

**Design decisions.**
- `D23.1` The reads are off until an administrator turns them on for an account, because they need six more permissions, among them the list of users and policies. Policies are judged in memory and never stored; key ids are never stored.
- `D23.2` Only calls that AWS does not bill are made. The Cost Explorer API (0.01 dollars per request, and the only way to list cost anomaly alerts) and CloudWatch metrics stay out, and the page says so.
- `D23.3` One finding per account, when keys that do not expire may run models: Planned, Urgent when the budgets were read and none alerts. It closes only after a complete read of IAM. What an AWS organization forbids from above is not visible, and the page says so.
- `D23.4` Logging the calls is advice, not a finding: the log keeps the text of the questions, which may hold personal or health data.

## 24. Who says a flaw is being used, and how long you have

Checked on 2026-12-20 against the publishers' pages and the live files.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R24.1 | [BOD 26-04: Prioritizing Security Updates Based on Risk](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk) and its [implementation guidance](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk) | CISA | 2026-06-10 | V | Table 1: 16 combinations of exposure, KEV, automation and technical impact, each with 3, 14 or 60 calendar days or "on system upgrade"; three of them add a forensic triage. Without data, a flaw outside KEV counts as not automatable and as total impact. |
| R24.2 | [EUVD API documentation](https://github.com/enisaeu/euvd-docs-public/blob/main/apidoc.md) | ENISA | read 2026-12-20 | V | A daily file joins CISA's KEV with the EU's own list. On that day the EU list had 162 flaws, 32 of them not in CISA's. |

**Design decisions.**
- `D24.1` Exploitation is a level, not a sum: CISA's KEV, ENISA's EU KEV and the SSVC values CISA publishes with each CVE can each raise it, and sources that agree add nothing. The page lists who says what (R19.3, R24.2).
- `D24.2` ENISA's file is fetched whole, so nobody learns what an organization runs. Only ids and dates are kept, because the page states no licence.
- `D24.3` The table is data (`knowledge/deadlines.yaml`) and optional. It applies to a finding's own flaws only, and facts nobody published are shown as assumed (R24.1).
- `D24.4` The clock starts when the finding was first seen, or on the day CISA lists the flaw if that comes later: a new listing must not make a finding late on arrival. The order counts from whichever comes first, and the page says which clock it used.
- `D24.5` When CISA's catalogue asks for a forensic triage, or the table does, the page puts it before the patch and keeps what people found. The platform does not look inside any device.

## 25. Products their maker no longer fixes

Checked on 2026-12-20 against the publishers' pages and the live catalogue.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R25.1 | [BOD 26-02: Mitigating Risk From End-of-Support Edge Devices](https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices) | CISA | 2026-02-05 | V | US federal agencies must update devices that can run a supported version at once, and replace the ones that cannot. CISA keeps a list of such devices, which that page does not publish. |
| R25.2 | [endoflife.date](https://endoflife.date/docs/api/v1/) | endoflife.date | read 2026-12-20 | V | A free catalogue of 490 products with the end date of each release line, under the MIT licence. It has FortiOS, PAN-OS, BIG-IP and IOS XE; it does not have Cisco ASA, NetScaler, SonicWall, Check Point or hardware models. |
| R25.3 | [The state of network edge devices](https://www.vulncheck.com/blog/network-edge-device-report-2026) | VulnCheck | 2026-03-23 | V | 42.5 % of the edge-device flaws first exploited in 2025 were in products past, or likely past, their end of support. The post does not define "likely". |

**Design decisions.**
- `D25.1` The whole catalogue is fetched, at most once a day and only when it changed, so nobody learns what an organization runs. A copy ships with the platform (R25.2).
- `D25.2` Dates for makers the catalogue lacks are read by hand on their own pages (`knowledge/support_dates.yaml`), each with its page and the day it was read. What could not be read there is left out.
- `D25.3` A version belongs to a line only when its first numbers are the same. Without a version, or without a date, the answer is *not known*, which opens nothing and closes nothing.
- `D25.4` The plan asks first whether the device can run a supported version, because an upgrade and a replacement are different purchases (R25.1).
- `D25.5` What an owner writes about a device is kept when an import says otherwise, and an end date from their own contract wins over ours.

## 26. The doors ransomware groups use

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R26.1 | [#StopRansomware: Akira Ransomware](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a) (AA24-109A) | CISA and partners | revised 2025-11-13 | V | The group gets in through VPNs without a second step, their flaws, Remote Desktop, and unpatched Veeam backup servers. |
| R26.2 | [#StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide) | CISA and partners | 2023 | V | Advice to block file sharing (SMB) from outside, to limit Remote Desktop, and to prepare for groups that only steal data. |
| R26.3 | [Cyber Claims Report](https://www.helpnetsecurity.com/2026/03/06/cyber-claims-report-ransomware-gangs-data-theft/), as reported by Help Net Security | Coalition | 2026-03-06 | V | Among more than 100,000 insured organizations, those with a VPN sign-in page or Remote Desktop open to the internet had several times more incidents or claims. |
| R26.4 | [State of Ransomware 2026](https://www.sophos.com/en-us/blog/sophos-state-of-ransomware-2026) | Sophos | 2026 | V | In a survey of 2,158 victims, malicious e-mail and phishing came before exploited flaws. Other studies put exploited flaws or remote access first. |

**Design decisions.**
- `D26.1` One page lists the open problems that are such a door. It is computed from what is already known: nothing new is tested.
- `D26.2` The page always says what it cannot see, starting with e-mail, because the studies disagree on which way in comes first (R26.4). It gives no probability of an attack.
- `D26.3` A flaw that CISA marks as used in ransomware campaigns, on a service the whole internet reaches, is Immediate. File sharing open to the internet is at least Urgent (R19.1, R26.1, R26.2).

## 27. Web sites made with WordPress and similar software

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R27.1 | [Artemis](https://github.com/CERT-Polska/Artemis) and [its results for 2023](https://cert.pl/en/posts/2024/01/artemis-security-scanner/) | CERT Polska | 2024-01-04 | V | Old versions of Joomla, WordPress and WordPress plugins were the largest group of problems it reported, about 78,700 of 184,800. Its source shows which marks of a page name the software and its version. |
| R27.2 | [State of WordPress Security in 2026](https://patchstack.com/whitepaper/state-of-wordpress-security-in-2026/) | Patchstack | 2026-02-25 | V | Of 11,334 new flaws in 2025, 91 % were in plugins and 6 flaws in WordPress itself; 46 % had no fix when they were published. |

**Design decisions.**
- `D27.1` The software is read from the home page the posture checks already download. No list of plugins is tried, no other file is requested and no one signs in.
- `D27.2` A site is compared with the newest release of its own line, two weeks after it came out, because these projects fix several lines at once. A page that hides its version is *not known*, never up to date.
- `D27.3` The plugins a page uses are listed for the owner and are not looked up anywhere: asking about them one by one would tell others what a site runs. The fix comes first in plain words: fewer plugins, updated by themselves (R27.2).

## 28. More about mail, certificates and the domain itself

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R28.1 | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208), section 4.6.4 | IETF | 2014-04 | V | At most 10 terms that need DNS, and two empty answers; past that the result is a permanent error. |
| R28.2 | [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990), section 4 | IETF | 2026-05 | V | An address in another domain gets reports only if that domain says it accepts them. |
| R28.3 | [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460) and [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) | IETF | 2018-09 | V | Where TLS reports are asked for; how a policy names each mail server, with one wildcard label. |
| R28.4 | [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659) | IETF | 2019-11 | V | CAA is read from the name up to its parents; it binds certificate companies, not browsers. |
| R28.5 | [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083) | IETF | 2021-06 | V | A domain's record carries its registration and expiration events. |

**Design decisions.**
- `D28.1` No CAA record is information, not a problem: a wrong one stops renewals, so the text says to ask first (R28.4).
- `D28.2` The date is the registry's, not the shop's: it does not say whether automatic renewal is on, and registries that publish no date give *not known*.
- `D28.3` An unknown answer is an error of the check, never a missing record. Only the owner's proven domains are asked about.

## 29. People who report a problem

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R29.1 | [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) | IETF | 2022-04 | V | Fields of `security.txt`; an expiry less than a year ahead is recommended; redirects are allowed but one can lead to somebody else's file. |
| R29.2 | [Vulnerability Disclosure Policy Template](https://www.cisa.gov/vulnerability-disclosure-policy-template) | CISA | current | V | What a policy says: scope, allowed methods, how to report, what the organization promises, and the authorization for research in good faith. |

**Design decisions.**
- `D29.1` The policy covers only confirmed names inside a domain proven today, and its promise not to sue appears only when an administrator says they can make it. The words are our own and no legal advice.
- `D29.2` The record is written by hand. There is no public form, no attachment, no link is opened and the assistant never reads a report: its words are chosen by a stranger.
- `D29.3` A report never makes a problem *verified fixed*. Only a new test does.

## 30. Names of software packages

Checked on 2026-12-20 against the publishers' pages; the lists were downloaded and measured.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R30.1 | [We Have a Package for You!](https://arxiv.org/abs/2406.10279) (abstract) | Spracklen et al. | 2024 | V | In 576,000 samples of code from 16 models, at least 5.2 % of the packages named by commercial models and 21.7 % of those named by open ones did not exist. |
| R30.2 | [Index API](https://docs.pypi.org/api/index-api/) | PyPI | read 2026-12-20 | V | `GET /simple/` returns every project, also as JSON. Measured: 973,248 names, 47.8 MB, 10.6 MB compressed. |
| R30.3 | [all-the-package-names](https://github.com/nice-registry/all-the-package-names) | jsDelivr | version 2.0.2661, 2026-12-21 | V | Every public name of npm, published daily as an npm package under the MIT licence, with a SHA-512. Measured: 4,832,781 names, 29.2 MB, 126 MB decompressed. |
| R30.4 | [npm-high-impact](https://www.npmjs.com/package/npm-high-impact) and [top-pypi-packages](https://github.com/hugovk/top-pypi-packages) | Their maintainers | 1.14.0, 2026-12-07; 2026-12-01 | V | The most downloaded packages, in order: 21,637 of npm (MIT) and 15,000 of PyPI, monthly. The second one states no licence, so it is fetched and never shipped. |
| R30.5 | [pip install](https://pip.pypa.io/en/stable/cli/pip_install/) | PyPA | read 2026-12-20 | V | Using `--extra-index-url` for private packages is unsafe: the one from the public index may be chosen. |
| R30.6 | [Package indexes](https://docs.astral.sh/uv/concepts/indexes/) | Astral | read 2026-12-20 | V | uv stops at the first index that has a package and asks PyPI last; `explicit` keeps an index for the packages tied to it; the `unsafe-` strategies mix them. |
| R30.7 | [Repositories](https://python-poetry.org/docs/repositories/) | Poetry | read 2026-12-20 | V | A primary source turns the implicit PyPI off; tying a package to its source is what it advises against dependency confusion. |
| R30.8 | [About scopes](https://docs.npmjs.com/about-scopes), [scope](https://docs.npmjs.com/cli/v11/using-npm/scope), [npm ci](https://docs.npmjs.com/cli/v11/commands/npm-ci) and [package name disputes](https://docs.npmjs.com/policies/disputes) | npm | read 2026-12-20 | V | A scope belongs to the user or organization of that name and can be sent to one registry (`@myco:registry`). `npm ci` follows the lock file and fails if it does not match. Registering a name only to reserve it is against the rules. |
| R30.9 | [PEP 708](https://peps.python.org/pep-0708/) | Python | read 2026-12-20 | V | The proposal that would have let indexes guard against dependency confusion was rejected. |

**Design decisions.**
- `D30.1` Whole lists only. One request per name would tell a registry what an organization uses, private names included, so that check does not exist, not even as an option.
- `D30.2` Six bytes of a hash per name, sorted, in 256 database rows per registry: 29 MB for both instead of millions of rows, one row read per question, and a wrong *it exists* once in tens of millions. In the database and not in a file, because the web server and the worker share no disk. Reading npm's list takes about 12 seconds and 31 MB of memory.
- `D30.3` The lists are fetched only once somebody uploads a file for that registry, then daily. A list that lost a tenth of its names, or does not match its hash, is refused and the old one stays.
- `D30.4` Neither whole list says when a name was first published. Its age comes from comparing one day with the next, so it is known only for names that appeared after the first reading, and the page says so.
- `D30.5` Only the 1,000 most downloaded packages are compared for typing slips. On 60,000 random names of each registry, 0.27 % (PyPI) and 0.04 % (npm) resembled one; with 5,000 it was 0.85 % and 0.12 %. A person can say that a name is the right one; for a name that does not exist they cannot.
- `D30.6` The results are not findings: a finding needs an asset with an address, and a name in a file has none. They stay on their own page, which says so.
- `D30.7` The advice is scopes, one explicit index for each private package, and lock files with hashes. Never to register a name only to hold it (R30.8).
- `D30.8` We did not verify any real attack that began with a name an AI model made up, so the page claims none: it says that a stranger *may be able to* publish the name.

## 31. A second step at sign-in, and single sign-on

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R31.1 | [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), sections 3.1.2 to 3.2.5 | NIST | 2025 | V | A one-time code is accepted once. Recovery codes work once and are stored hashed. At most 100 wrong tries in a row. E-mail is not a second step. Typed codes do not resist phishing; WebAuthn does. |
| R31.2 | [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), sections 5.1 and 5.2 | IETF | 2011-05 | V | Codes every 30 seconds; the second use of a code is refused; at most one step of tolerance is recommended for delay; the keys should be stored encrypted. |
| R31.3 | [django-allauth release notes](https://codeberg.org/allauth/django-allauth/src/branch/main/ChangeLog.rst) | django-allauth | 2026-12-17 | V | Fixes from 65.19.4 to 65.23.2 for reused codes, sign-ins mixed in one session, confirmation skipped for accounts without a password, and the text "false" read as a verified e-mail. |
| R31.4 | [Web Authentication, Level 3](https://www.w3.org/TR/webauthn-3/), introduction | W3C | 2026-08-25 | V | The browser and the key only let the site that made a passkey use it. |
| R31.5 | [parseCreationOptionsFromJSON](https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredential/parseCreationOptionsFromJSON_static) | MDN | opened 2026-12-20 | V | Works in all current browsers since March 2025, and only over HTTPS. |
| R31.6 | [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 3.1.2.1, 3.1.3.7, 5.1 and 5.7 | OpenID Foundation | 2023-12-15 | V | Only the issuer and `sub` together identify a person; an e-mail address must not. What to check in an ID token, and that TLS can replace its signature when it comes straight from the provider. `max_age` makes the provider say when it last asked the person. |
| R31.7 | [OpenID Connect in django-allauth](https://docs.allauth.org/en/latest/socialaccount/providers/openid_connect.html) | django-allauth | opened 2026-12-20 | V | The settings of a provider, PKCE among them, which is off unless asked for. |

**Design decisions.**
- `D31.1` A maintained library checks the codes, and its lowest accepted version holds every published security fix (R31.3).
- `D31.2` No session exists until the second step is given, and a session that never gave it is closed wherever it came from.
- `D31.3` Each code works once (R31.1, R31.2), and five wrong ones in fifteen minutes stop the page, far below NIST's limit.
- `D31.4` An organization that asks for a second step gives days to get ready and then sends people to set it up, so nobody is locked out.
- `D31.5` No e-mail, text message or security question ever replaces the second step (R31.1).
- `D31.6` A passkey is offered before a code, because it resists fake pages (R31.1, R31.4), and always after the password.
- `D31.7` Single sign-on links by issuer and `sub` (R31.6). A verified e-mail address links once, to one existing account that is not an operator's; it creates no accounts.
- `D31.8` Single sign-on never counts as the second step, and its calls go through the guard for outside connections.

## 32. Fixes that last

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R32.1 | [A Large-Scale Empirical Study of Security Patches](https://faculty.cc.gatech.edu/~frankli/papers/li-ccs2017.pdf) | Li and Paxson, ACM CCS | 2017 | V | In open-source code, about 7 % of security fixes were incomplete and about 5 % broke something. They are code patches, not an owner's repairs. |
| R32.2 | [ED 25-03](https://www.cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices) | CISA | note of 2025-11-12 | V | Some agencies reported devices as patched that still ran a vulnerable version. |
| R32.3 | [Why your MTTR is probably bogus](https://www.cyentia.com/why-your-mttr-is-probably-bogus/) | Cyentia Institute | 2023-06-05 | V | An average of the closed problems hides the open ones; survival analysis counts both. |

**Design decisions.**
- `D32.1` A fix proven by a retest is tested once more after 30 days, under the same signed rules, hours and limits. Without a clear answer it is tried for a week and then left as *not tested again*, never as *still fixed*. Monitoring and cloud checks already look every day.
- `D32.2` Each fix keeps its own row, so a second one does not erase the first. Fixes made before this change have no earlier history to recover.
- `D32.3` *Came back within 90 days* counts only proven fixes that are at least 90 days old. The figures are about problems and organizations, never about people.

## 33. When attackers use a flaw of your VPN or firewall

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R33.1 | [ED 24-01](https://www.cisa.gov/news-events/directives/ed-24-01-mitigate-ivanti-connect-secure-and-ivanti-policy-secure-vulnerabilities) (Ivanti) | CISA | 2024 | V | Factory reset and rebuild, new certificates, keys and passwords; attackers have limited what the external integrity checker sees. |
| R33.2 | [ED 25-03](https://www.cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices) (Cisco) | CISA | revised 2026-04 | V | Memory copy and hunt first; if compromised, disconnect and keep it powered on; a restart does not remove the malware, unplugging does. |
| R33.3 | [Analysis of threat actor activity](https://www.fortinet.com/blog/psirt-blogs/analysis-of-threat-actor-activity) | Fortinet | 2025-04-10 | V | Attackers kept read access after the patch through a symbolic link; which releases remove it. |
| R33.4 | [CitrixBleed: invalidate sessions](https://www.tenable.com/blog/cve-2023-4966-citrixbleed-invalidate-sessions-to-prevent-compromise) | Tenable, quoting Citrix | 2023-12 | V | Sessions stolen before the patch keep working; the commands that end them. |
| R33.5 | [Incident and Vulnerability Response Playbooks](https://www.cisa.gov/sites/default/files/2024-03/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf) | CISA | 2021-11 | V | For an exploited flaw: fix it, and also find out whether it was used. |

**Design decisions.**
- `D33.1` The steps are reviewed data (`knowledge/playbooks.yaml`): each cites its page, commands are copied word for word, and after 120 days without a review the page says so.
- `D33.2` A gateway with a flaw attackers use is not *verified fixed* until a person writes down that they looked for an intrusion and found no sign. The words are *no sign*, never *clean* or *safe*.
- `D33.3` The platform never signs in to a device, runs a maker's tool or looks for traces from outside.

## 34. AI tools and connected apps with access

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R34.1 | [LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) | OWASP | 2025 | V | Three causes: too many functions, too many permissions, too much autonomy; ask a person to approve actions of high impact. |
| R34.2 | [Non-Human Identities Top 10](https://owasp.github.io/www-project-non-human-identities-top-10/2025/top-10-2025) | OWASP | 2025 | V | Access that outlives its owner, long-lived keys, too many permissions, one login for several tools. |
| R34.3 | [Data theft through Salesloft Drift](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift) | Google Threat Intelligence | 2025-08-26 | V | Stolen permissions of one connected app gave access to its customers' data. |

**Design decisions.**
- `D34.1` They are two more ways in of the vendor register, not a new register: the same owner, dates, reviews and reminders. The page says that it lists only what people wrote down.
- `D34.2` The platform never calls the tool, its maker or its key. No key is stored, not even its last letters.
- `D34.3` A warning appears when it can send, delete, run or spend and nobody approves it. It is not a finding: it is what someone declared, not something seen.

## 35. Measuring the assistant

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R35.1 | [We Have a Package for You!](https://arxiv.org/abs/2406.10279) (abstract) | Spracklen et al. | 2024 | V | Models name packages that do not exist, some more than others: a figure belongs to one model, not to all. |

**Design decisions.**
- `D35.1` Every knowledge entry becomes one made-up finding, the same for every model, and no organization's data is read. The result is a count with a 95 % interval; no answer is counted apart from a refused one.
- `D35.2` Only the built-in rules and a model on the same computer can be measured. No provider that charges can be connected.
- `D35.3` The checks find what is invented, not what reads badly. The command says so next to the number.

## 36. The control ports of Kubernetes

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R36.1 | [Kubelet authentication and authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/) | Kubernetes | read 2026-12-20 | V | Anonymous requests to a node are on by default and, unless the cluster changes it, everything is allowed. |

**Design decisions.**
- `D36.1` One GET, to `/version` or `/healthz`, which Kubernetes answers to anyone by design. The finding says that the port can be reached, not that anyone may give orders. No list of programs, settings or keys is ever asked for.

## 37. Passwords other companies lost

Checked on 2026-12-20 against the publisher's pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R37.1 | [API v3](https://haveibeenpwned.com/API/v3) | Have I Been Pwned | read 2026-12-20 | V | The list of breaches needs no key; its data is CC BY 4.0 and must be credited; the domain search answers with the first part of each address and its breaches, and never with a password. Measured: 1,063 breaches, 1.1 MB. |
| R37.2 | [Subscription](https://haveibeenpwned.com/subscription) | Have I Been Pwned | read 2026-12-20 | V | The owner of a domain with ten leaked addresses or fewer sees them for free on the web site; the key for programs is paid. |

**Design decisions.**
- `D37.1` No paid key and no connection to one: a person looks on the web site and writes the counts down. The platform fetches only the public list, whole, so nobody learns which domain asks.
- `D37.2` Counts only. An address in a pasted answer is counted and forgotten, and an error message never repeats it.
- `D37.3` No leaked password is searched, bought, kept or tried, not even to see if it still works. Nothing here feeds the login test of level 3.
- `D37.4` The page says how many breaches were published since the last look, because one look grows old.

## 38. What somebody may have changed in your web pages

Checked on 2026-12-20.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R38.1 | [Spam policies for Google web search](https://developers.google.com/search/docs/essentials/spam-policies) | Google | read 2026-12-20 | V | Hacked content includes hidden links or text added to existing pages and redirects that depend on the referrer, the user agent or the device. Hiding techniques: off-screen position, size or opacity 0, text of the background's colour. Not abuse: accordions, tabs, sliders, tooltips and text for screen readers. |
| R38.2 | [Fix the cloaked keywords and links hack](https://web.dev/articles/fix-the-cloaked-keywords-hack) | Google | read 2026-12-20 | V | A hacked page can look fixed, or give a 404, and still show its content to the search engine; the URL Inspection tool shows what it gets. It cites a study in which about 20 % of hacked sites were hacked again within a day. |
| R38.3 | [2023 Hacked Website & Malware Threat Report](https://sucuri.net/reports/2023-hacked-website-report/) | Sucuri | 2024 | V | Search spam on 20.30 % of the sites it cleaned; a backdoor in 49.21 % of the compromised ones. Its own customers, not the whole web. |
| R38.4 | [AI agent prompt injection seen in the wild](https://unit42.paloaltonetworks.com/ai-agent-prompt-injection/) | Palo Alto Networks, Unit 42 | 2026-03-03 | V | Orders for AI agents in real pages: 37.8 % in plain text, 19.8 % in HTML attributes, 16.9 % hidden with CSS. |
| R38.5 | [Hiding and finding text with Unicode tags](https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/) | Embrace The Red | 2024-01-14 | V | The tag characters copy ASCII, are usually not drawn, and language models still read them. |

**Design decisions.**
- `D38.1` Level 1 through the egress guard, ten pages at most, chosen by people. No crawling, no guessing of addresses.
- `D38.2` Every request gives our own name. The visit like a search engine's adds "reading like Googlebot" after it; we never pose as one. It finds code that looks for that word, not code that checks addresses.
- `D38.3` What is compared is where visits end, which outside hosts are linked and which words appear, not a hash of the page: a second ordinary visit absorbs what changes by itself. Different text means that more than half of the words are not in the ordinary visits.
- `D38.4` Hidden parts are normal in menus and tabs (R38.1), so a hidden link waits for a person. A link outside the screen, spam words in a hidden part or in outside links, and visits treated differently open a problem at once. Transparency is ignored: animations start that way.
- `D38.5` For AI assistants, only text that *speaks to* one ("if you are an AI", "ignore previous instructions"), and only where a visitor does not see it. A page that talks about AI is not a sign. Orders in plain sight (R38.4) are not looked for: the owner can read them.
- `D38.6` Fixed rules, never a model: the text is untrusted, stays on its own screen in pieces of 120 characters, and no finding repeats it.
- `D38.7` Two whole readings a day apart without a sign close its finding, and it is not called *verified fixed*, since spam can hide from this server.

## 39. The scripts of your web pages

Checked on 2026-12-20. We did not read the text of PCI DSS itself for this section: its two
requirements are described in our own words from the council's announcement.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R39.1 | [Payment page security and preventing e-skimming](https://blog.pcisecuritystandards.org/new-information-supplement-payment-page-security-and-preventing-e-skimming) | PCI Security Standards Council | 2025-03-10 | V | Guidance for PCI DSS 6.4.3 and 11.6.1: the scripts of payment pages are authorized, checked for integrity and watched for tampering, with the headers that affect security. |
| R39.2 | [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) | MDN | read 2026-12-20 | V | With a hash in `integrity`, the browser refuses a file whose content does not match. Files from another site also need `crossorigin`. |
| R39.3 | [Polyfill supply chain attack](https://sansec.io/research/polyfill-supply-chain-attack) | Sansec | 2024-06-25 | V | A script used by more than 100,000 sites began to send some phones to a betting site after its domain changed hands. It acted only at some hours, and avoided people with an administrator's cookie. |

**Design decisions.**
- `D39.1` Third-party hosts are never contacted. Only what the owner's own page says about a script is kept: host, path without its query, integrity hash. R39.3 would not be seen by us, before or after: the hash, or a copy on one's own site, is the protection, so the page says which scripts have one.
- `D39.2` Ordinary pages list only scripts from other sites. A page marked as taking payments also lists its own files and the code written in it, by a hash that ignores short codes and moments that change at each visit.
- `D39.3` Approval needs who answers for it and why. A script that appears after the first answer, or whose integrity hash changes, opens a problem.
- `D39.4` Left out: running the page in a browser, fetching third-party scripts, frames, forms and security headers of payment pages.

## 40. Signatures and receipts of a fix

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R40.1 | [DSSE protocol](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) | Secure Systems Lab | v1 | V | The signature covers the type, the lengths and the exact bytes, so no canonical form is needed to check it. The key id is only a hint. The bytes checked must be the bytes read, and an unknown type is refused. |
| R40.2 | [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) | in-toto | v1 | V | Every subject must have a digest, and subjects are matched by it alone. |
| R40.3 | [Ed25519 in `cryptography`](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/) | Python Cryptographic Authority | 2026 | V | Keys as 32 raw bytes, signatures of 64; a wrong one raises `InvalidSignature`. |
| R40.4 | [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) | IETF | 2020-02 | V | Attacks on signed tokens that name their own algorithm. Each key goes with one algorithm, and kinds of token are told apart by an explicit type. |

**Design decisions.**
- `D40.1` One algorithm, Ed25519, and no field that chooses it: a file with an `alg` is refused (R40.3, R40.4). Keys come only from the platform's list, never from the file.
- `D40.2` The DSSE envelope without its library: three lines of encoding (R40.1). The in-toto statement is left out, because a closed port has no digest to be its subject (R40.2).
- `D40.3` Rules of engagement are rows, not files, so their content is written in one canonical form (sorted keys, UTF-8, whole numbers and text only) each time they are checked.
- `D40.4` No outside clock, transparency log or blockchain: a receipt's date is the platform's word, and the receipt says to look at it.

See [ADR 0025](adr/0025-signed-rules-and-receipts.md).

---

## 41. Files of scanners

Checked on 2026-12-20 against the source code and the documentation of each tool.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R41.1 | [nuclei 3.11.1: `output.go`](https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/output/output.go), [`model.go`](https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/model/model.go) and [README](https://github.com/projectdiscovery/nuclei) | ProjectDiscovery | 2026-08-08 | V | The fields of a result and their names; one JSON object per line with `-jsonl`; requests and answers are written unless `-omit-raw` is given. |
| R41.2 | [nmap XML output](https://nmap.org/book/output-formats-xml-output.html) and [`nmap.dtd`](https://github.com/nmap/nmap/blob/master/docs/nmap.dtd) | Nmap | read 2026-12-20 | V | Hosts, addresses, names (`user` when somebody asked for it, `PTR` when it is a reverse name), ports with their state, and a service that is `probed` or only looked up in a table. |
| R41.3 | [Prowler reporting](https://github.com/prowler-cloud/prowler/blob/5.55.0/docs/user-guide/cli/tutorials/reporting.mdx) and [`ocsf.py`](https://github.com/prowler-cloud/prowler/blob/master/prowler/lib/outputs/ocsf/ocsf.py) | Prowler | 2026-12-11 (5.55.0) | V | JSON-OCSF fields; `status_code` is PASS or FAIL, a muted result has the status Suppressed; the documentation's own example holds a database password inside `resources`. |

**Design decisions.**
- `D41.1` nuclei, nmap and Prowler first: free, common, and with a documented format. The rules for all of them are in [ADR 0026](adr/0026-files-of-other-tools.md).
- `D41.2` From nuclei we keep the check, its name, severity, flaws and advice, and the path without what follows the question mark. Requests, answers, commands and extracted values are never read. Lines of severity *info* are counted and not kept.
- `D41.3` From nmap we keep open ports and what answers. A reverse name does not make an address yours, because whoever holds the address chooses it. What scripts wrote is not read.
- `D41.4` From Prowler we keep one line per check and account, with how many resources fail and in which regions. The names of the resources may be people's addresses, and their settings may hold passwords, so they stay in Prowler's report.

## 42. Keys left in code

Checked on 2026-12-20 against the source code of the tool and the pages of each provider.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R42.1 | gitleaks 8.30.1: [README](https://github.com/gitleaks/gitleaks), [`finding.go`](https://github.com/gitleaks/gitleaks/blob/v8.30.1/report/finding.go), [`sarif.go`](https://github.com/gitleaks/gitleaks/blob/v8.30.1/report/sarif.go) and [`utils.go`](https://github.com/gitleaks/gitleaks/blob/v8.30.1/detect/utils.go) | gitleaks | 2026-03-21 | V | `gitleaks git` and `gitleaks dir` replace the older commands; `--redact` hides the whole key in the report too, and without it the report holds the key, the text around it, and the author's name, address and message. The same data is in its SARIF. |
| R42.2 | [Remediating a leaked secret](https://docs.github.com/en/code-security/tutorials/remediate-leaked-secrets/remediating-a-leaked-secret) | GitHub | read 2026-12-20 | V | Removing the key from the code is not enough: revoking it is the most important step. |
| R42.3 | [Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository) | GitHub | read 2026-12-20 | V | Once a key was revoked, rewriting the history is generally not needed, and it has side effects. |
| R42.4 | How to change a key: [Amazon](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html), [Google](https://docs.cloud.google.com/docs/security/compromised-credentials), [Microsoft](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage), [GitLab](https://docs.gitlab.com/user/profile/personal_access_tokens/), [npm](https://docs.npmjs.com/revoking-access-tokens/), [Slack](https://docs.slack.dev/concepts/security/), [Stripe](https://docs.stripe.com/keys-best-practices), [Let's Encrypt](https://letsencrypt.org/docs/revoking/) | Each provider | read 2026-12-20 | V | The steps on the page, by kind of key. |

**Design decisions.**
- `D42.1` The owner runs the tool on their own computer and uploads its report ([ADR 0026](adr/0026-files-of-other-tools.md)). No access to a code host is asked for.
- `D42.2` We keep the rule, the path inside the repository, the line, ten characters of the commit and its date. Never the key, not even a part, nor the text around it, the author, the address or the message, also when the report was not redacted. A path that holds the key or an address is not kept.
- `D42.3` The same key is recognised by a keyed fingerprint of where it is, never of the key itself.
- `D42.4` No key is ever tried. "Changed" is what a person says, and the page says so.
- `D42.5` First changed at the provider, then cleaned from the code. One that a newer report no longer lists is not closed: deleting the line does not stop who copied it.
- `D42.6` It stays on its own page. A repository has no proof of ownership here, so it does not mix with the findings about verified assets.

## 43. Azure, Google Cloud and office suites, from files

Checked on 2026-12-20 against the documentation of each provider and tool.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R43.1 | Azure CLI: [public addresses](https://learn.microsoft.com/en-us/cli/azure/network/public-ip), [network cards](https://learn.microsoft.com/en-us/cli/azure/network/nic), [firewalls](https://learn.microsoft.com/en-us/cli/azure/network/nsg), [storage accounts](https://learn.microsoft.com/en-us/cli/azure/storage/account) | Microsoft | read 2026-12-20 | V | The four `list` commands, and `--subscription` and `--output json`. |
| R43.2 | [Network security groups](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview) | Microsoft | read 2026-12-20 | V | The lowest priority number decides and the reading stops there; what no rule allows is blocked; the group of the subnet and the one of the network card must both allow. |
| R43.3 | [Public IP addresses](https://learn.microsoft.com/en-us/azure/virtual-network/ip-services/public-ip-addresses) | Microsoft | read 2026-12-20 | V | A Standard address is closed until a group allows traffic; Basic addresses were retired on 2025-09-30. |
| R43.4 | [Prevent anonymous access to blobs](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent) | Microsoft | read 2026-12-20 | V | `allowBlobPublicAccess` true, or not set, lets a container be public; it does not say that one is. |
| R43.5 | gcloud: [machines](https://docs.cloud.google.com/sdk/gcloud/reference/compute/instances/list), [firewall rules](https://docs.cloud.google.com/sdk/gcloud/reference/compute/firewall-rules/list), [addresses](https://docs.cloud.google.com/sdk/gcloud/reference/compute/addresses/list), [buckets](https://docs.cloud.google.com/sdk/gcloud/reference/storage/buckets/list), [permissions](https://docs.cloud.google.com/sdk/gcloud/reference/asset/search-all-iam-policies) | Google | read 2026-12-20 | V | The commands, `--format` to choose fields, and `--raw` for the API's own names of a bucket's fields. |
| R43.6 | [VPC firewall rules](https://docs.cloud.google.com/firewall/docs/firewalls) | Google | read 2026-12-20 | V | The lowest number decides, and at the same number a block wins; targets by tag or service account; policies of the organization are read apart. |
| R43.7 | [Public access prevention](https://docs.cloud.google.com/storage/docs/using-public-access-prevention) and [uniform access](https://docs.cloud.google.com/storage/docs/using-uniform-bucket-level-access) | Google | read 2026-12-20 | V | Prevention stops any public permission; without uniform access each file can have its own. |
| R43.8 | [ScubaGear 2.0.0](https://github.com/cisagov/ScubaGear/tree/v2.0.0) with its sample report, and the [output schema](https://github.com/cisagov/ScubaGoggles/blob/v1.1.0/docs/misc/tooloutputschema.md) of ScubaGoggles 1.1.0 | CISA | read 2026-12-20 | V | The documented fields of each rule and its result; the raw settings in the same file hold people's data; the domains of the tenant are listed there. |

**Design decisions.**
- `D43.1` The owner runs the provider's own read-only commands and uploads what they print ([ADR 0026](adr/0026-files-of-other-tools.md)). No application is registered and no key is kept.
- `D43.2` An administrator declares the account and says it belongs to the organization, and that is audited. Entries of another account are left out and counted, and then nothing closes.
- `D43.3` What is open is computed: the rules in the provider's order, the blocks, and in Azure the two groups in line. In doubt a rule opens and a block does not close.
- `D43.4` A list that was not uploaded, a network shared by another project, a load balancer or an Azure storage account that allows public containers is *not known*, never fine.
- `D43.5` The command for Google's machines picks its fields, because the whole answer holds start-up scripts, where keys are common.
- `D43.6` What a newer list no longer shows is closed, but not as verified: a list is somebody's word.
- `D43.7` From ScubaGear and ScubaGoggles we keep the rule and whether it is met, on a verified domain of the tenant. CISA's *Shall* and *Should* are not a severity, so none is shown.

---

## 44. Control of the domain and of its routes

Checked on 2026-12-20 against the publishers' pages; the list was downloaded and measured.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R44.1 | [EPP Status Codes](https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en) and [RFC 8056](https://www.rfc-editor.org/rfc/rfc8056) | ICANN; IETF | current; 2017-01 | V | What each state means (transfer prohibited, hold, redemption, pending delete or transfer) and how RDAP writes it. A state set by the registry may come from a lock service or from a dispute. |
| R44.2 | [RFC 2182](https://www.rfc-editor.org/rfc/rfc2182) | IETF | 1997-07 | V | Name servers belong in different places; three are recommended for most organizations. |
| R44.3 | [Who Knew? Domain Hijacking Is So Easy](https://www.infoblox.com/blog/threat-intelligence/who-knew-domain-hijacking-is-so-easy/) | Infoblox, Eclypsium | 2024-07-31 | V | Attackers take over domains whose name servers do not know them, without touching the owner's account: at least 35,000 since 2018. |
| R44.4 | [RFC 6811](https://www.rfc-editor.org/rfc/rfc6811) | IETF | 2013-01 | V | A route is valid if one authorization names its AS and allows its length, invalid if some cover it and none does, not found if none covers it. |
| R44.5 | [The RPKI Console](https://console.rpki-client.org/) | rpki-client maintainers | read 2026-12-20 | V | Every validated authorization as one CSV file, no key. Measured: 1,049,628 rows from five registries, 46 MB, 5.2 MB compressed. The page states no terms. |
| R44.6 | [Relying Party Agreement](https://www.arin.net/resources/manage/rpki/rpa.pdf) | ARIN | 2023-02-13 | V | Must be accepted before use. Allows sharing for informational purposes; forbids redistribution for routing. |

**Design decisions.**
- `D44.1` The lock comes from the answer of the registry already read for the end date. Many country domains have no lock, so silence or an unlocked state there is *not known*; elsewhere no lock is a warning.
- `D44.2` One provider for every name server is information: it is normal for a small organization, and names under several domains may still be one company. Nothing is sent to a name server; only whether its name exists is asked, to the usual resolver. So a server that exists but does not know the domain (R44.3) is not found.
- `D44.3` A change of name servers was already watched (ADR 0007); no second alert was added.
- `D44.4` No service is asked about one network: the whole list is fetched and compared here. A list that is short or lacks a registry is refused, because a missing row would read as "no authorization".
- `D44.5` The list is off by default: accepting ARIN's agreement is the operator's decision (R44.6).
- `D44.6` Every AS that announces a block is kept. If one of them is a shared provider, the block counts as shared, and if one is not authorized, the route is shown as against the authorization.
- `D44.7` The route is a daily look at the one that carries the first address of each verified network. It is no alarm for a hijack that lasts minutes, and opens no finding.

## 45. Certificates that last less, and who issues them

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R45.1 | [Baseline Requirements](https://raw.githubusercontent.com/cabforum/servercert/main/docs/BR.md), section 6.3.2, and [ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/) | CA/Browser Forum | read 2026-12-20; 2025-04-11 | V | Longest certificate by day of issue: 398 days, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15. |
| R45.2 | [How It Works](https://letsencrypt.org/how-it-works/) and [From 90 to 45](https://letsencrypt.org/2025/12/02/from-90-to-45) | Let's Encrypt | read 2026-12-20; 2025-12-02 | V | Certificates are made to be obtained by a program without human help; they last 90 days, 64 from 2027-02-10 and 45 from 2028-02-16. |
| R45.3 | [Managed certificate renewal](https://docs.aws.amazon.com/acm/latest/userguide/managed-renewal.html) and [Public CA](https://cloud.google.com/certificate-manager/docs/public-ca) | Amazon; Google | read 2026-12-20 | V | Both renew, or are made to be renewed, by themselves. |
| R45.4 | [ssl](https://docs.python.org/3/library/ssl.html) | Python | read 2026-12-20 | V | `SSLSocket.group()`, the key exchange a connection used, exists only from Python 3.15. |

**Design decisions.**
- `D45.1` The certificates come from the logs discovery already reads and from the TLS check. Nobody new is asked, and only names under a proven domain are kept.
- `D45.2` How a certificate is renewed is a guess, said as one: automatic for three companies whose certificates are made for it (R45.2, R45.3), by hand past 100 days, and *not known* otherwise. It is a page and not a check, so a guess never moves the score.
- `D45.3` The first certificates of a domain are a baseline. After that, a company never seen for a name is an alert, or for a new name only if it is new to the whole domain. The photos remember every company, also after its certificates ended.
- `D45.4` The logs are read once a week, so the alert is days late at worst. It is a reason to ask, not proof of an attack.
- `D45.5` Whether a server offers a key exchange that resists quantum computers is left out: the Python versions in use cannot tell (R45.4), and a hand-made probe nobody tested against real servers would guess.
- `D45.6` The TLS check stays with the other settings checks, outside the guard for tests: like them it runs only on confirmed names in a verified scope and connects only to the public address it checked. The guard needs signed rules of engagement and a test run, so moving it there would stop the daily check of every organization that signed none.

## 46. Letting programs and AI assistants read

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R46.1 | [MCP: versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) and [overview](https://modelcontextprotocol.io/specification/2026-07-28/basic/index) | Model Context Protocol | 2026-07-28 | V | The current revision has no handshake: each request says its version and the client's capabilities in `_meta`. Missing ones are error -32602, an unknown version is -32022. A server may also answer the older `initialize`. Over standard input the credentials come from the environment. |
| R46.2 | [MCP: stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) and [discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) | Model Context Protocol | 2026-07-28 | V | One JSON message a line, nothing else on the output, exit when the input closes. `server/discover` is mandatory. |
| R46.3 | [MCP: tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) | Model Context Protocol | 2026-07-28 | V | The shape of the list and of a call. Clients must not trust a tool's notes, such as "only reads", from a server they do not trust. Servers must check inputs, control access and limit the rate. |
| R46.4 | [The lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) | Simon Willison | 2025-06-16 | V | Private data, text a stranger controls and a way to send things out, together in one AI agent, let a stranger steal the data. The advice is to avoid the combination. |
| R46.5 | [Token formats](https://blog.github.com/engineering/platform-security/behind-githubs-new-authentication-token-formats/) | GitHub | 2021-04-05 | V | A fixed prefix lets a scan for leaked secrets recognise a token with few false alarms, and an underscore lets a double click select it whole. |

**Design decisions.**
- `D46.1` No framework and no MCP library: the answers existed, and the protocol is one JSON message a line (R46.2).
- `D46.2` "Only reads" is enforced by the pass on the platform, never by the note of a tool (R46.3).
- `D46.3` Pinkward gives the first part of R46.4 by nature. It labels the second and says that a label is not a cure. The third is up to whoever joins the tools, so the page says not to.
- `D46.4` The older revisions 2025-11-25 and 2025-06-18 are answered too (R46.1). It was tested against the text of the current specification, not against each AI program.
- `D46.5` Passes start with `pw_` (R46.5).

See [ADR 0029](adr/0029-read-only-api-and-mcp.md).

---

## 47. Other programs that ask before touching

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R47.1 | [LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) | OWASP | 2025 | V | Decide what is allowed in the systems behind the AI, not in the AI, and check every request. Give the least permission. Records and rate limits do not prevent the harm; they make it smaller. |
| R47.2 | [docker network create](https://docs.docker.com/reference/cli/docker/network/create/) | Docker | read 2026-12-20 | V | Containers in a network made with `--internal` reach each other and no other network. They still reach the gateway address, and with it services of the host that listen there. |

**Design decisions.**
- `D47.1` The platform decides by signed rules and the AI only gets the answer (R47.1).
- `D47.2` The answer alone enforces nothing. The page names what does: a container without internet or a firewall (R47.2).
- `D47.3` A program that touches systems has a pass that cannot read the weak points (R47.1).
- `D47.4` The scope file uses the same envelope and keys as the receipts (R40.1), with a type of its own.

See [ADR 0030](adr/0030-ask-before-touching.md).

---

## 48. Three more frameworks, and what insurers ask

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R48.1 | [Directive (EU) 2022/2555](https://eur-lex.europa.eu/eli/dir/2022/2555/oj), read in the [copy of the EU Publications Office](http://publications.europa.eu/resource/celex/32022L2555) | European Union | 2022-12-14 | V | The ten points (a) to (j) of Article 21(2), and that measures are proportionate. |
| R48.2 | [Goals](https://www.cisa.gov/cybersecurity-performance-goals-2-0-cpg-2-0) and [report](https://www.cisa.gov/sites/default/files/2025-12/CPG_Report_2.0_508c.pdf), version 2.0 | CISA | December 2025 | V | 34 goals, 1.A to 6.A, and what each one covers. Voluntary. Goal 2.C asks for outside experts; 3.S covers what faces the internet. |
| R48.3 | [Requirements for IT Infrastructure v3.3](https://www.ncsc.gov.uk/sites/default/files/2026-11/Cyber-Essentials-Requirements-for-IT-Infrastructure-v3-3.pdf) | NCSC (UK) | April 2026 | V | Section E numbers five themes, not each requirement. Serious fixes within 14 days of release. Backups are advised, not required. Crown copyright. |
| R48.4 | [Terms of use](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products) | CIS | read 2026-12-20 | V | The CIS Controls are under CC BY-NC-ND 4.0, and the terms refuse works derived from any of their components. |
| R48.5 | [Critical security findings](https://www.coalitioninc.com/blog/critical-security-findings) | Coalition | read 2026-12-20 | V | An insurer scans whoever applies. Management panels, Remote Desktop and its gateways, and Exchange servers must be dealt with before it covers them. |
| R48.6 | [Cyber questions](https://developers.at-bay.com/docs/cyber-questions) | At-Bay | read 2026-12-20 | V | The form asks about a second step for mail and remote access, backups and where they are, protection of computers, mail filtering and the VPN. |

**Design decisions.**
- `D48.1` Three new files with the rules of ADR 0016: identifiers, our own words, every kind of evidence mapped or refused with a reason.
- `D48.2` CIS Implementation Group 1 is left out: which safeguards belong to it is part of a work that does not allow derived ones.
- `D48.3` National laws that apply NIS2, and Regulation (EU) 2024/2690, are not mapped, and the report says so.
- `D48.4` The questions are in our own words, with no insurer's text or numbers, and in the order of R48.5: what a scan finds first, then what only people know.
- `D48.5` *Verified*, *Declared* and *Not checked* are never mixed in one answer, and a clean look counts only when everything proven was looked at lately (ADR 0027).
- `D48.6` No export in OSCAL for now: one page to print and one JSON file are enough to answer a questionnaire.

---

## 49. Tripwires: fake paths, files and keys

Checked on 2026-12-20.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R49.1 | [MCP configuration token](https://docs.canarytokens.org/guide/mcp-token) | Thinkst Canary | read 2026-12-20 | V | The idea of a fake list of tools, kept in a file such as `mcp.json`, that alerts when a client connects. Only the idea: no code or text was used. |
| R49.2 | [About secret scanning](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning) | GitHub | read 2026-12-20 | V | When a key with a partner's format is found, the partner is told so that it can cancel it. A fake key in such a format would send noise to a company that has nothing to do with it. |
| R49.3 | [Hacking Back the AI-Hacker](https://arxiv.org/abs/2410.20911) | Pasquini, Kornaropoulos, Ateniese | 2024-10-28 | V | Read the abstract. Decoys can answer an attacker's AI agent with orders that confuse it or open its computer. It works, and it is what Pinkward refuses to do. |
| R49.4 | [Credentials In Files (T1552.001)](https://attack.mitre.org/techniques/T1552/001/) | MITRE ATT&CK | read 2026-12-20 | V | Attackers who get in look for keys and passwords in files. Mitigations M1047 and M1022. |
| R49.5 | [Log module](https://nginx.org/en/docs/http/ngx_http_log_module.html), [syslog](https://nginx.org/en/docs/syslog.html) and [rewrite module](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html) | nginx | read 2026-12-20 | V | One page can write its own log line to a syslog server over UDP; `return 444` closes the connection with no answer. |

**Design decisions.**
- `D49.1` A tripwire leads only to the organization's own platform. The answer is one fixed refusal for every token, real or not (ADR 0031).
- `D49.2` The fake key is of a gateway that does not exist, in no company's format (R49.2).
- `D49.3` A touch of something public is background. A touch of something hidden is a problem that only a person closes.
- `D49.4` No answer ever carries orders for the visitor's AI agent (R49.3). It is now a hard limit in `ETHICS.md`.
- `D49.5` The web server sends only the token and an address, never the visitor's words (R49.5).

## 50. Chatbots on your own site

Checked on 2026-12-20.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R50.1 | [Study of 17 chatbot plugins](https://arxiv.org/abs/2511.05797) | arXiv, listed as accepted at IEEE S&P 2026 | 2025-11-08 | V | Read the abstract. Used by more than 10,000 public sites. Eight do not check the history that the browser sends, which makes tricking them 3 to 8 times easier. Fifteen read the site's content without setting apart what strangers wrote, such as reviews. |
| R50.2 | [Moffatt v. Air Canada](https://en.wikipedia.org/wiki/Moffatt_v._Air_Canada) | Wikipedia | 2024-02-14 | V | A tribunal of British Columbia held the airline responsible for what its chatbot told a customer. An encyclopedia's summary; the ruling itself was not read. |
| R50.3 | [Data theft through Salesloft Drift](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift) | Google Threat Intelligence | August 2025 | V | Keys stolen from the maker of a chat product opened its customers' other systems. |
| R50.4 | The page in `source` of each entry of [`chat_widgets.yaml`](../knowledge/chat_widgets.yaml) | Each maker | read 2026-12-20 | V | The address each widget's script loads from. Those of tawk.to and Chatbase list the domain that scripts may come from, not the whole script address. |

**Design decisions.**
- `D50.1` Only a list, from pages that were already read. Nobody writes to a chatbot: a message is stored in somebody's system, and most of them belong to another company.
- `D50.2` No finding: a new script in a page already opens one (ADR 0024), and having a chatbot is not a problem.
- `D50.3` The questions follow R50.1 (what it reads, whose data), R50.2 (it speaks for you) and R50.3 (the company behind it, with a link to the vendor access register). The answers are what a person said, shown as such.
- `D50.4` No search for keys or instructions inside the page, and no list of what a chatbot answers.

## 51. Checking a request by another way

Checked on 2026-12-20.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R51.1 | [Business e-mail compromise](https://www.ic3.gov/PSA/2024/PSA240911) | FBI IC3 | 2024-09-11 | V | $55.5 billion in reported exposed losses from October 2013 to December 2023. Check a change of account through a second way. |
| R51.2 | [Criminals use generative AI](https://www.ic3.gov/PSA/2024/PSA241203) | FBI IC3 | 2024-12-03 | V | Agree on a secret word. Hang up, find the number yourself and call. |
| R51.3 | [Scattered Spider, AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) | CISA and FBI | 2023-11-16, updated later | V | They pose as the help desk to get codes and to have remote tools installed, and as employees to have a sign-in reset. |
| R51.4 | [Phishing guidance](https://www.ncsc.gov.uk/guidance/phishing) | NCSC UK | read 2026-12-20 | V | Check important requests by a second kind of communication. Blaming people does not work and stops them from reporting; simulated attacks can bring legal trouble. |
| R51.5 | [Spearphishing Voice, T1566.004](https://attack.mitre.org/techniques/T1566/004/) | MITRE ATT&CK | read 2026-12-20 | V | The technique; its mitigation is training people. |

**Design decisions.**
- `D51.1` One rule for three situations, from R51.1 to R51.3: hang up, and call a number you already had. The organization fills in six blanks with roles and places; e-mail addresses, numbers and keys are refused.
- `D51.2` A drill in the room, announced, with a scene read aloud (R51.4). Nothing is sent to anybody and there is no setting that would.
- `D51.3` The word is random and is told only to whoever answers at the known number, so bringing it back shows that the call was made. It is erased with the result, never goes to the activity record and a viewer never sees it.
- `D51.4` Only the area, the result and the minutes are kept. There is no field for who took part, and the page says that with few people in an area everybody knows.
- `D51.5` No finding and no support for a compliance control: a drill is what a person wrote down, not something the platform saw.

---

## 52. Programs that help organizations that asked

Checked on 2026-12-20 against the publishers' pages.

| ID | Source | Publisher | Date | Status | Key facts used |
|----|--------|-----------|------|--------|----------------|
| R52.1 | [Do They Get With the Program?](https://www.usenix.org/conference/usenixsecurity26/presentation/angelova) (abstract) | Angelova and others, USENIX Security 2026 | 2026 | V | Companies that volunteered for notices from a government response team fixed 27% of the problems within a day, 40% within a week and 49% within a month, by survival analysis. |
| R52.2 | [Article 7](https://gdpr-info.eu/art-7-gdpr/) of Regulation (EU) 2016/679, unofficial copy | intersoft consulting | read 2026-12-20 | V | Consent can be shown, is told apart from other matters, and is as easy to withdraw as to give; the person knows that before giving it. |
| R52.3 | [Statistical disclosure control](https://docs.opensafely.org/outputs/sdc/) | OpenSAFELY | read 2026-12-20 | V | A hidden cell can be worked out from the totals, and a small count by subtracting one table or version from another. Rounding to the nearest 5 lowers the risk. |
| R52.4 | [Cyber Hygiene Services](https://www.cisa.gov/cyber-hygiene-services) | CISA | read 2026-12-20 | V | An organization enrolls by asking for the service itself. |

**Design decisions.**
- `D52.1` The organization asks, as in R52.1 and R52.4. A program has no way to add or contact one.
- `D52.2` R52.2 protects people, not companies, but it is a good rule for both: what will be seen is said first, apart from anything else, and leaving is as easy as joining.
- `D52.3` The estimate at 7, 30 and 90 days counts the open problems (R32.3), and starts at joining, so a program does not take credit for earlier fixes.
- `D52.4` Totals are frozen each month, rounded and held to the thresholds of the public statistics, and unnamed organizations that are too few are left out, because the named lines could be subtracted (R52.3).
- `D52.5` "Fixed" and "proven by a test" are shown apart: seen as gone is not the same as fixed.
- `D52.6` Whoever takes part chose to, so the page says that the figures do not prove the program's effect. A comparison with a waiting list is left out.

---

## Glossary

| Term | Meaning |
|------|---------|
| **OT / ICS / SCADA** | Operational technology, industrial control systems, supervisory control and data acquisition: computers that monitor and control physical processes. |
| **PLC / HMI / RTU** | Programmable logic controller; human-machine interface (operator screen); remote terminal unit. |
| **ATG** | Automatic tank gauge: measures fuel or liquid levels and detects leaks in storage tanks. |
| **Purdue model** | Reference architecture that layers OT networks from field devices up to enterprise IT. |
| **Zone / conduit** | A group of assets with common security requirements, and the controlled communication path between zones (IEC 62443). |
| **KEV** | CISA's catalogue of vulnerabilities known to be exploited in the wild. |
| **EPSS** | FIRST's estimated probability that a CVE will be exploited in the next 30 days. |
| **CVSS** | Common Vulnerability Scoring System; v4.0 scores carry a nomenclature (CVSS-B, BT, BE, BTE). |
| **SSVC** | Stakeholder-Specific Vulnerability Categorization: decision trees for prioritising vulnerabilities. |
| **CVD** | Coordinated vulnerability disclosure. |
| **RDAP** | Registration Data Access Protocol, the structured successor to WHOIS. |
| **security.txt** | A file at `/.well-known/security.txt` that tells researchers how to report security issues. |
| **TLP** | Traffic Light Protocol: labels that state how widely information may be shared. |
| **STIX** | Structured Threat Information Expression, a JSON format for threat intelligence. |
| **Honeypot / honeytoken** | A decoy system or piece of data whose only purpose is to be touched by an intruder. |
| **SBOM** | Software bill of materials. |
| **IoT** | "Internet of things": cameras, sensors, smart building devices and other embedded devices connected to a network. |
| **Attack surface** | Everything an organization exposes that an attacker could reach: domains, servers, services, mail, cloud storage, code repositories. |
| **Egress guard** | The check that every outbound test connection goes only to an address inside a verified scope. |
| **SSRF** | Server-side request forgery: tricking a server into making requests to internal resources. |
| **Look-alike domain / typosquatting** | A domain registered to look like someone else's: a letter swapped or missing, a "1" for an "l", another ending. Used for phishing and fake sign-in pages. |
| **IDN / punycode** | Internationalized domain name: a name with letters outside A–Z. DNS stores it as an ASCII label that starts with "xn--". |
| **SPF / DKIM / DMARC** | Three DNS records that protect a domain's mail. SPF lists the servers allowed to send it; DKIM signs each message with a key the domain publishes; DMARC asks receivers to check that one of the two matches the From line, says what to do with mail that fails, and where to send reports. |
| **DMARC aggregate report** | A daily XML file a receiver sends to the domain owner: every address that sent mail in the domain's name, how many messages, and whether they passed. |
| **Certificate transparency (CT)** | Public, append-only logs of the certificates that certificate authorities issue, searchable by name. |
| **Language model (LLM)** | A program trained on large amounts of text that writes text in answer to a prompt. It writes fluent explanations, and it can also invent facts. |
| **Confabulation (hallucination)** | Confident but false content written by a language model: a command, a version or a source that does not exist. |
| **Prompt injection** | Text inside the data a model reads (a web page, a banner, a document) that tries to give the model new instructions. |
| **Redaction** | Replacing sensitive values, such as addresses and names, with placeholders before a text leaves the platform. |
| **AWS** | Amazon Web Services, Amazon's cloud: machines, storage, databases and networks rented by the hour. |
| **Region** | One of the places where a cloud provider runs its data centers, such as eu-west-1 (Ireland). An account's resources live in its regions. |
| **IAM role / policy** | In AWS's access system (Identity and Access Management), a role is an identity someone may use for a while, and a policy is the list of what it may do. |
| **ARN** | Amazon Resource Name: AWS's full name for something, such as `arn:aws:iam::123456789012:role/PinkwardReadOnly`. |
| **External ID** | A code a third party gives each customer, which the customer's role requires, so the third party cannot be tricked into reading someone else's account (the confused deputy problem). |
| **S3 bucket / Block Public Access** | A bucket is a named container of files in Amazon S3; Block Public Access is a set of four switches that stop it from being opened to the public. |
| **ACL** | Access control list: an older way to say who may use a bucket, turned off by default on new buckets. |
| **Security group** | The firewall of a machine or database in AWS: rules that say which addresses may reach which ports. 0.0.0.0/0 and ::/0 mean everyone. |
| **EC2 / Elastic IP / RDS** | Amazon's rented machines, a public address an account keeps until it releases it, and Amazon's managed databases. |
| **Tracker / ticket** | A tool where a team keeps its work, such as GitHub Issues or Jira, and one item of work in it (an issue). |
| **Webhook** | A message one system sends another over HTTPS when something happens. An *incoming* webhook is an address that posts what it receives into a chat channel. |
| **HMAC** | A keyed hash: a short code computed from a message and a shared secret, which only holders of the secret can make. A signature on a webhook proves who sent it and that nobody changed it. |
| **Rate limit** | How many requests a service accepts in a given time; past it, the service answers "too many requests" and may say when to come back (`Retry-After`). |
| **JQL / Adaptive Card** | Jira Query Language, Jira's way to select issues; and the card format Microsoft Teams shows in a channel. |
| **HIPAA Security Rule** | The U.S. rule (45 CFR Part 164, Subpart C) on how health plans, health care providers, clearinghouses and their business associates protect health information they keep or send electronically. |
| **PCI DSS / QSA / ASV** | Payment Card Industry Data Security Standard: the card industry's rules for anyone who stores, processes or transmits payment card data. A Qualified Security Assessor checks compliance; an Approved Scanning Vendor runs the required external vulnerability scans. |
| **SOC 2 / Trust Services Criteria** | A report a CPA (certified public accountant) firm writes after examining a service organization's controls against the AICPA's Trust Services Criteria. The common criteria (CC) are its security part. |
| **ISO/IEC 27001 / Annex A** | The international standard for an information security management system. Its Annex A lists 93 reference controls; certification comes from an accredited body's audit. |
| **Control / requirement / criterion** | One item of a framework that an organization must have in place, named by the framework's identifier, such as PCI DSS 6.3.3 or ISO/IEC 27001 A.8.8. |
| **Attack path / exposure chain** | How problems that an attacker could use together connect: here, problems on one host, or facts of one problem, that make each other worse. |
| **Graph / node / edge** | A drawing of things and the links between them: each thing is a node (a host, a service, a problem, a chain) and each link an edge. |
| **CSP** | Content Security Policy: a header that tells the browser which scripts, styles and other files a page may load. Pinkward's allows only its own. |
| **Subresource Integrity (SRI)** | A hash of a script written in the page; the browser refuses to run the script if its bytes do not match. |
| **MSP / MSSP** | Managed service provider, managed security service provider: a company that runs, or watches over the security of, other organizations' systems. |
| **MFA** | Multi-factor authentication: signing in with a second proof besides the password, such as a code from an app or a security key. |
| **Least privilege** | Giving each person or program only the access it needs, for only as long as it needs it. |
| **Tenant** | One organization on a platform that serves many; its data must never reach another tenant. |
| **Roving tabindex** | A way to make a group of controls one stop for the Tab key: the arrow keys move between them. |
| **VPN** | Virtual private network: an encrypted tunnel through which someone outside reaches an internal network. |
| **RMM** | Remote monitoring and management: software IT providers use to watch and control their customers' computers from afar. |
| **TPSP** | Third-party service provider, in PCI DSS: a company that handles card data for the organization or could affect its security. |
| **AOC** | Attestation of compliance: the form that records a PCI DSS assessment's result. |
| **SOC 2 report** | System and Organization Controls 2: an independent auditor's report on how a service provider protects its customers' data, against the AICPA's Trust Services Criteria. |
| **Business associate** | In HIPAA, a company that handles electronic protected health information on behalf of a covered entity. |
