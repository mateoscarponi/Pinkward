"""What every cloud provider returns (ADR 0014, section 7).

A provider reads one account with read-only credentials and describes what it exposes in these
shapes. The exposure rules (``cloud.analysis``), the inventory and the findings use only them, so
another provider (Azure, Google Cloud) needs a reader and nothing else.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


class ProviderError(Exception):
    """The account could not be read at all. The message never contains a credential."""


@dataclass(frozen=True)
class OpenRule:
    """An inbound firewall rule whose source is anyone on the internet: 0.0.0.0/0 or ::/0."""

    group: str  # the firewall group's id
    group_name: str
    protocol: str  # "tcp", "udp" or "all"
    first_port: int  # 0 to 65535 for every port
    last_port: int
    source: str  # "0.0.0.0/0" or "::/0"

    @property
    def family(self) -> int:
        return 6 if ":" in self.source else 4


@dataclass(frozen=True)
class Storage:
    """A bucket (AWS), a container (Azure) or a bucket (Google Cloud)."""

    name: str
    region: str
    public: bool
    write: bool  # anyone can also write files or change permissions
    reasons: tuple[str, ...]  # how it is public, in plain words
    blocked: tuple[str, ...]  # public access that a guardrail stops, in plain words
    guardrails: tuple[str, ...]  # the Block Public Access settings in force
    acls_disabled: bool
    complete: bool  # every call about it answered


@dataclass(frozen=True)
class Machine:
    id: str
    name: str
    region: str
    state: str
    addresses: tuple[str, ...]  # public IPv4 and IPv6 addresses
    groups: tuple[str, ...]  # firewall group ids
    rules_known: bool = True  # False: something that decides what is open could not be read

    @property
    def may_answer(self) -> bool:
        """Running, or nobody told us."""
        return self.state in ("running", "unknown")


@dataclass(frozen=True)
class Address:
    """A public address the account holds (an Elastic IP), attached or not."""

    ip: str
    region: str
    attached_to: str  # an instance or a network interface, or ""


@dataclass(frozen=True)
class Balancer:
    name: str
    region: str
    kind: str  # application, network, gateway or classic
    dns_name: str
    ports: tuple[int, ...]  # listener ports, when the read call gives them
    groups: tuple[str, ...]


@dataclass(frozen=True)
class Database:
    id: str
    region: str
    engine: str
    host: str
    port: int | None
    public: bool
    groups: tuple[str, ...]


@dataclass(frozen=True)
class AiIdentity:
    """A user or a role that may run AI models on the account's bill."""

    kind: str  # "user" or "role"
    name: str
    limited: bool  # only some models, or only under a condition
    keys: int = 0  # active access keys, which work until someone deletes them
    oldest_key: str = ""  # the day it was created
    used_bedrock: str = ""  # the last day a key was used for AI models, if that was its last use
    api_keys: int = 0  # active Bedrock API keys
    endless_api_keys: int = 0  # those that never expire

    @property
    def long_lived(self) -> int:
        return self.keys + self.api_keys


@dataclass(frozen=True)
class Call:
    """One kind of read call in one region: how many requests, and the error if one failed."""

    service: str
    region: str
    operation: str
    count: int = 1
    error: str = ""  # the provider's error code
    permission: str = ""  # the permission that allows it


@dataclass
class Snapshot:
    """What one check read from one account."""

    provider: str
    account: str
    identity: str = ""
    regions: list[str] = field(default_factory=list)
    storage: list[Storage] = field(default_factory=list)
    machines: list[Machine] = field(default_factory=list)
    addresses: list[Address] = field(default_factory=list)
    balancers: list[Balancer] = field(default_factory=list)
    databases: list[Database] = field(default_factory=list)
    # Open rules per firewall group, keyed "<region>/<group id>"; group names by the same key.
    rules: dict[str, list[OpenRule]] = field(default_factory=dict)
    group_names: dict[str, str] = field(default_factory=dict)
    storage_guardrails: list[str] = field(default_factory=list)  # account-wide settings
    ai_checked: bool = False  # an administrator turned the AI spending reads on
    ai_identities: list[AiIdentity] = field(default_factory=list)
    ai_alerts: list[str] = field(default_factory=list)  # budgets that cover AI and send an alert
    ai_logging: dict[str, bool] = field(default_factory=dict)  # by region
    calls: list[Call] = field(default_factory=list)
    # (service, region) pairs read without an error; ("s3", "") is the list of buckets, and "*"
    # every region at once.
    complete: set[tuple[str, str]] = field(default_factory=set)
    truncated: list[str] = field(default_factory=list)

    @property
    def errors(self) -> list[Call]:
        return [call for call in self.calls if call.error]

    def read(self, service: str, region: str) -> bool:
        return not self.complete.isdisjoint({(service, region), (service, "*")})

    def storage_id(self, storage: Storage) -> str:
        """The bucket's address, which names its asset."""
        if self.provider == "azure":
            return f"https://{storage.name}.blob.core.windows.net"
        return f"{'gs' if self.provider == 'gcp' else 's3'}://{storage.name}"

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["complete"] = sorted([list(pair) for pair in self.complete])
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Snapshot:
        def many(kind, key):
            return [
                kind(**{k: tuple(v) if isinstance(v, list) else v for k, v in item.items()})
                for item in data.get(key) or []
            ]

        return cls(
            provider=data.get("provider", ""),
            account=data.get("account", ""),
            identity=data.get("identity", ""),
            regions=list(data.get("regions") or []),
            storage=many(Storage, "storage"),
            machines=many(Machine, "machines"),
            addresses=many(Address, "addresses"),
            balancers=many(Balancer, "balancers"),
            databases=many(Database, "databases"),
            rules={
                key: [OpenRule(**rule) for rule in rules]
                for key, rules in (data.get("rules") or {}).items()
            },
            group_names=dict(data.get("group_names") or {}),
            storage_guardrails=list(data.get("storage_guardrails") or []),
            ai_checked=bool(data.get("ai_checked")),
            ai_identities=many(AiIdentity, "ai_identities"),
            ai_alerts=list(data.get("ai_alerts") or []),
            ai_logging=dict(data.get("ai_logging") or {}),
            calls=[Call(**call) for call in data.get("calls") or []],
            complete={tuple(pair) for pair in data.get("complete") or []},
            truncated=list(data.get("truncated") or []),
        )
