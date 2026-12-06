"""Cloud providers the connector can read (ADR 0014). AWS first; the interface is in ``base``."""

from . import aws

PROVIDERS = {aws.NAME: aws}


def get(name: str):
    return PROVIDERS[name]
