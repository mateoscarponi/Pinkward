"""Plain language: what the acronyms of the knowledge base stand for (ADR 0013).

Answers keep the words of their sources; the page explains each acronym where it first appears
in a sentence, as an abbreviation with its meaning.
"""

import re

ACRONYMS = {
    "ACL": "access control list: who may do what",
    "API": "application programming interface: how programs talk to a service",
    "CISA": "the US Cybersecurity and Infrastructure Security Agency",
    "CVE": "Common Vulnerabilities and Exposures: the public catalogue of known flaws",
    "DICOM": "the standard format and protocol for medical images",
    "DKIM": "DomainKeys Identified Mail: a signature that proves mail comes from your domain",
    "DMARC": "the policy that tells receivers what to do with mail that fails SPF and DKIM",
    "DMZ": "a separate network zone for systems that face the internet",
    "DNS": "Domain Name System: turns names into addresses",
    "EPSS": "Exploit Prediction Scoring System: the chance of an attack in the next 30 days",
    "HMI": "human-machine interface: the screen operators use to run a process",
    "HTTP": "the protocol of the web",
    "ICS": "industrial control systems",
    "IMAP": "the protocol for reading a mailbox",
    "IP": "Internet Protocol: the numbers that identify computers on a network",
    "KEV": "Known Exploited Vulnerabilities: CISA's list of flaws attackers already use",
    "MFA": "multi-factor authentication: a second proof besides the password",
    "MQTT": "a messaging protocol for devices and sensors",
    "MX": "the DNS record that names a domain's mail servers",
    "OT": "operational technology: the systems that run physical processes",
    "PACS": "the system that stores and shows medical images",
    "PLC": "programmable logic controller: the small computer that runs a machine",
    "RDP": "Remote Desktop Protocol: remote control of a Windows computer",
    "RTU": "remote terminal unit: a device that controls equipment far away",
    "SCADA": "the software that supervises and controls industrial processes",
    "SMB": "Server Message Block: Windows file and printer sharing",
    "SPF": "Sender Policy Framework: the servers allowed to send your mail",
    "SSH": "Secure Shell: an encrypted remote login",
    "TCP": "Transmission Control Protocol: the internet's main kind of connection",
    "TLS": "Transport Layer Security: the encryption that protects connections",
    "UDP": "User Datagram Protocol: messages sent without a connection",
    "VNC": "Virtual Network Computing: remote screen sharing",
    "VPN": "virtual private network: an encrypted tunnel into a network",
}
PATTERN = re.compile(r"\b(" + "|".join(sorted(ACRONYMS, key=len, reverse=True)) + r")(s?)\b(?!-)")
