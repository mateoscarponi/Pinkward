Evidence pack: {{ organization.name }}
Generated {{ generated|date:"Y-m-d H:i" }} UTC by {{ platform_name|default:"Breakwater" }}.

What is inside
--------------
report.html, report.json   The executive report: score and trend, key figures, the findings to
                           fix first, and the NIST CSF 2.0 and CIS Controls v8 view.
findings.csv               Every finding in the verified scopes, with its deadline and mapping.
posture-checks.csv         The latest result of every posture check.
evidence/nist-csf-2.0/     One file per CSF 2.0 subcategory: the evidence for ("met") and
                           against ("gaps") it, item by item.
evidence/cis-controls-v8/  The same, per CIS Controls v8 control.
audit/chain.json           The verification of this organization's audit log, a hash chain:
                           {% if chain.intact %}intact, {{ chain.events }} events, head {{ chain.head_hash }}.{% else %}BROKEN at event #{{ chain.broken_at }}: {{ chain.reason }}{% endif %}
manifest.json              The SHA-256 and size of every file above, and the audit chain's head.
SHA256SUMS                 The same hashes, including manifest.json.

How to check it
---------------
1. Unzip the pack and run:   sha256sum -c SHA256SUMS
   Every line must say OK. A changed or missing file fails.
2. Keep this pack. Its manifest records the head of the audit chain when it was made. If the
   log is ever rewritten, the chain's events no longer lead to this head.

The mapping to NIST CSF 2.0 and CIS Controls v8 says which outcome a piece of evidence supports;
it is not a full assessment.
