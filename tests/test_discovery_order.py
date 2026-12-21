"""With more names than the resolution limit, the important ones are resolved first, and the run
says that some were left out instead of dropping them silently by alphabetical order."""

from inventory import discovery


def _sources(ct_names, resolved):
    def lookup(name, rdtype):
        if rdtype == "MX" and name == "example.com":
            return ["mx.example.com."]
        if rdtype == "A":
            resolved.append(name)
            return []
        return []

    entries = [{"name_value": name} for name in ct_names]
    return {"ct": lambda _: entries, "lookup": lookup, "rdap": lambda _: {}}


def test_the_domain_its_dns_hosts_and_short_names_are_resolved_first(monkeypatch):
    monkeypatch.setattr(discovery, "MAX_RESOLVED", 4)
    deep = {f"a{n}.build.test.example.com" for n in range(30)}  # sort before www and vpn
    resolved = []

    found = discovery.collect(
        "example.com", **_sources(deep | {"www.example.com", "vpn.example.com"}, resolved)
    )

    assert resolved == ["example.com", "mx.example.com", "vpn.example.com", "www.example.com"]
    assert any("were not resolved in this run" in note for note in found.errors)


def test_no_note_when_every_name_is_resolved():
    resolved = []
    found = discovery.collect("example.com", **_sources({"www.example.com"}, resolved))
    assert set(resolved) == {"example.com", "mx.example.com", "www.example.com"}
    assert found.errors == []
