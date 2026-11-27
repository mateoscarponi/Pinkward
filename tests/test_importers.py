import io
from datetime import UTC, datetime

import pytest

from inventory.importers import (
    ImportFormatError,
    Row,
    RowError,
    clean_text,
    decode_upload,
    parse_inventory,
    parse_shadowserver,
)

SHADOWSERVER = (
    "timestamp,severity,ip,protocol,port,hostname,tag,asn,geo,device_vendor,device_type,"
    "device_model,device_version\n"
    "2026-11-01 06:12:44,high,192.0.2.10,tcp,502,,ics;modbus,64496,zz,Vendor,PLC,Model X,1.0\n"
    "2026-11-01 06:13:00,high,192.0.2.11,udp,47808,,bacnet,64496,ZZ,,,,\n"
    "2026-11-01 06:14:00,high,999.1.1.1,tcp,502,,modbus,64496,ZZ,,,,\n"
    "2026-11-01 06:15:00,high,192.0.2.12,tcp,70000,,modbus,64496,ZZ,,,,\n"
)


def test_shadowserver_rows_are_parsed():
    items = list(parse_shadowserver(io.StringIO(SHADOWSERVER)))
    first, second = items[0], items[1]
    assert first == Row(
        ip="192.0.2.10",
        port=502,
        transport="tcp",
        protocol="ics;modbus",
        vendor="Vendor",
        product="Model X",
        version="1.0",
        country="ZZ",
        observed_at=datetime(2026, 11, 1, 6, 12, 44, tzinfo=UTC),
    )
    assert second.transport == "udp"
    assert items[2] == RowError(4, "invalid IP address")
    assert items[3] == RowError(5, "port out of range")


def test_missing_required_columns_is_a_format_error():
    with pytest.raises(ImportFormatError, match="ip"):
        list(parse_shadowserver(io.StringIO("timestamp,port\n2026-01-01,502\n")))


def test_inventory_rows_and_cve_validation():
    text = (
        "ip,port,transport,protocol,vendor,product,observed_at,cves,banner\n"
        "2001:db8::5,554,tcp,rtsp,Hikvision,Camera,2026-11-01T06:00:00Z,cve-2021-36260;CVE-2017-7921,"
        '"hello\x07 world"\n'
        "192.0.2.1,23,sctp,telnet,,,,,\n"
        "192.0.2.2,23,tcp,telnet,,,,not-a-cve,\n"
    )
    items = list(parse_inventory(io.StringIO(text)))
    assert items[0].ip == "2001:db8::5"
    assert items[0].cves == ("CVE-2021-36260", "CVE-2017-7921")
    assert items[0].banner == "hello world"
    assert items[1] == RowError(3, "transport must be tcp or udp")
    assert items[2] == RowError(4, "invalid CVE identifier")


def test_text_is_sanitised_and_truncated():
    assert clean_text("a\x00b\r\nc‮d" + "x" * 500, 10) == "a b c dxxx"
    assert clean_text(None, 5) == ""


def test_upload_decoding_strips_bom():
    stream = decode_upload("﻿ip,port\n192.0.2.1,502\n".encode())
    assert stream.readline().startswith("ip,port")
