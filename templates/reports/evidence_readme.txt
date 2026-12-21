Evidence pack: {{ organization.name }}
Generated {{ generated|date:"Y-m-d H:i" }} UTC by {{ platform_name|default:"Pinkward" }}.

What is inside
--------------
report.html, report.json   The executive report: score and trend, key figures, the findings to
                           fix first, the NIST CSF 2.0 and CIS Controls v8 view, and the
                           controls of the other frameworks it speaks to.
findings.csv               Every finding in the verified scopes, with its deadline and mapping.
posture-checks.csv         The latest result of every posture check.
evidence/nist-csf-2.0/     One file per CSF 2.0 subcategory: the evidence for ("met") and
                           against ("gaps") it, item by item, and the findings whose risk
                           was accepted ("accepted"), which count on neither side.
evidence/cis-controls-v8/  The same, per CIS Controls v8 control.
evidence/hipaa/, evidence/pci-dss/, evidence/soc2/, evidence/iso-27001/, evidence/nis2/,
evidence/cisa-cpg/, evidence/cyber-essentials/
                           The same, per mapped control of each framework: the framework's
                           identifier, our own short description and every item.
insurance.json             The questions insurers and customers ask, in our own words. "verified": the
                           platform looked, at what the row says. "declared": a named person said
                           so and stands behind it. "not_checked": neither.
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
it is not a full assessment. The view of the other frameworks is guidance, not a
certification: it never says a control is met, and most of each framework is outside what the
platform can see.
