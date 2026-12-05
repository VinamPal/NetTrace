"""Unit tests for safe defusedxml Nmap XML parsing, CPE normalization, and JSON ingestion."""

import json
from pathlib import Path

import pytest

from app.core.cpe import normalize_cpe_to_23, parse_cpe
from app.core.exceptions import ParseError
from app.scanner.nmap_parser import parse_nmap_xml, parse_scan_json


def test_cpe_22_to_23_normalization() -> None:
    cpe23 = normalize_cpe_to_23("cpe:/a:vsftpd:vsftpd:2.3.4")
    assert cpe23 == "cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*"

    parsed = parse_cpe(cpe23)
    assert parsed is not None
    assert parsed.vendor == "vsftpd"
    assert parsed.product == "vsftpd"
    assert parsed.version == "2.3.4"


def test_parse_nmap_xml_fixture() -> None:
    fixture = Path(__file__).parent / "fixtures" / "lab_scan_v1.xml"
    result = parse_nmap_xml(fixture.read_bytes())

    assert result.scanner_version == "7.95"
    assert result.elapsed_seconds == pytest.approx(18.42)
    assert len(result.hosts) == 2

    host1 = result.hosts[0]
    assert host1.ip_address == "192.168.56.101"
    assert host1.hostname == "metasploitable.lab.local"
    assert host1.mac_address == "08:00:27:AA:BB:01"
    assert host1.mac_vendor == "Oracle VirtualBox"
    assert host1.device_type == "Virtual Machine"
    assert host1.os_guess == "Linux 2.6.9 - 2.6.33"
    assert host1.os_accuracy == 96
    assert len(host1.services) == 4

    ftp = host1.services[0]
    assert ftp.port == 21
    assert ftp.cpe_23 == "cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*"
    assert ftp.nse_scripts["banner"] == "220 (vsFTPd 2.3.4)"

    https = host1.services[3]
    assert https.port == 443
    assert https.nse_cves == ["CVE-2014-0160"]


def test_rejects_xxe_and_invalid_xml() -> None:
    xxe_payload = b"""<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <nmaprun><host><address addr="&xxe;" addrtype="ipv4"/></host></nmaprun>
    """
    with pytest.raises(ParseError, match="Failed to parse Nmap XML safely"):
        parse_nmap_xml(xxe_payload)

    with pytest.raises(ParseError, match="Expected <nmaprun>"):
        parse_nmap_xml(b"<otherroot/>")

    with pytest.raises(ParseError, match="empty"):
        parse_nmap_xml(b"   ")


def test_parse_scan_json_normalizes_cpes() -> None:
    payload = json.dumps(
        {
            "scanner_version": "custom-1.0",
            "hosts": [
                {
                    "ip_address": "192.168.56.105",
                    "status": "up",
                    "services": [
                        {
                            "port": 80,
                            "protocol": "tcp",
                            "state": "open",
                            "service_name": "http",
                            "product": "nginx",
                            "version": "1.18.0",
                            "cpes": ["cpe:/a:igor_sysoev:nginx:1.18.0"],
                        }
                    ],
                }
            ],
        }
    )
    parsed = parse_scan_json(payload)
    assert len(parsed.hosts) == 1
    svc = parsed.hosts[0].services[0]
    assert svc.cpe_23 == "cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*"
