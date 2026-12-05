"""Safe Nmap XML (defusedxml) and normalized JSON scan parsers."""

import json
import re
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException
from pydantic import ValidationError

from app.core.cpe import normalize_cpe_to_23
from app.core.exceptions import ParseError
from app.schemas.asset import ParsedHost, ParsedScanResult, ParsedService

_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_KNOWN_VIRTUAL_OUIS: dict[str, tuple[str, str]] = {
    "08:00:27": ("Oracle VirtualBox", "Virtual Machine"),
    "00:0C:29": ("VMware", "Virtual Machine"),
    "00:50:56": ("VMware", "Virtual Machine"),
    "00:05:69": ("VMware", "Virtual Machine"),
    "52:54:00": ("QEMU / KVM", "Virtual Machine"),
    "00:15:5D": ("Microsoft Hyper-V", "Virtual Machine"),
}


def _infer_oui_details(mac_address: str | None) -> tuple[str | None, str | None]:
    """Infer NIC vendor and device type for well-known virtualization OUIs."""
    if not mac_address:
        return None, None
    prefix = mac_address.strip().upper()[:8]
    return _KNOWN_VIRTUAL_OUIS.get(prefix, (None, None))


def _extract_cves_from_text(text: str | None) -> list[str]:
    """Return deduplicated uppercase CVE IDs found in NSE script output."""
    if not text:
        return []
    seen: set[str] = set()
    ordered: list[str] = []
    for match in _CVE_PATTERN.findall(text):
        cve = match.upper()
        if cve not in seen:
            seen.add(cve)
            ordered.append(cve)
    return ordered


def _parse_service_element(port_el: Element) -> ParsedService:
    """Convert an Nmap XML <port> element into a normalized ParsedService."""
    try:
        port_num = int(port_el.attrib.get("portid", "0"))
    except ValueError as exc:
        raise ParseError(f"Invalid portid value in Nmap XML: {port_el.attrib!r}") from exc

    protocol = port_el.attrib.get("protocol", "tcp").lower()
    state_el = port_el.find("state")
    state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"

    service_el = port_el.find("service")
    service_name = None
    product = None
    version = None
    extrainfo = None
    cpes: list[str] = []

    if service_el is not None:
        service_name = service_el.attrib.get("name")
        product = service_el.attrib.get("product")
        version = service_el.attrib.get("version")
        extrainfo = service_el.attrib.get("extrainfo")
        for cpe_el in service_el.findall("cpe"):
            if cpe_el.text:
                normalized = normalize_cpe_to_23(cpe_el.text)
                if normalized and normalized not in cpes:
                    cpes.append(normalized)

    nse_scripts: dict[str, Any] = {}
    nse_cves: list[str] = []
    seen_cves: set[str] = set()

    for script_el in port_el.findall("script"):
        script_id = script_el.attrib.get("id", "unknown")
        output = script_el.attrib.get("output", "")
        nse_scripts[script_id] = output
        for cve in _extract_cves_from_text(output):
            if cve not in seen_cves:
                seen_cves.add(cve)
                nse_cves.append(cve)

    return ParsedService(
        port=port_num,
        protocol=protocol,
        state=state,
        service_name=service_name,
        product=product,
        version=version,
        extrainfo=extrainfo,
        cpe_23=cpes[0] if cpes else None,
        cpes=cpes,
        nse_scripts=nse_scripts,
        nse_cves=nse_cves,
    )


def _parse_host_element(host_el: Element) -> ParsedHost | None:
    """Convert an Nmap XML <host> element into a ParsedHost (or None if no IP)."""
    status_el = host_el.find("status")
    status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"

    ip_address: str | None = None
    mac_address: str | None = None
    mac_vendor: str | None = None
    for addr_el in host_el.findall("address"):
        addr_type = addr_el.attrib.get("addrtype", "")
        addr = addr_el.attrib.get("addr")
        if addr_type in ("ipv4", "ipv6") and addr:
            ip_address = addr
        elif addr_type == "mac" and addr:
            mac_address = addr
            mac_vendor = addr_el.attrib.get("vendor") or None

    if not ip_address:
        return None

    hostname: str | None = None
    hostnames_el = host_el.find("hostnames")
    if hostnames_el is not None:
        first_host = hostnames_el.find("hostname")
        if first_host is not None:
            hostname = first_host.attrib.get("name")

    os_guess: str | None = None
    os_accuracy: int | None = None
    os_vendor: str | None = None
    device_type: str | None = None
    os_el = host_el.find("os")
    if os_el is not None:
        best_acc = -1
        for osmatch_el in os_el.findall("osmatch"):
            name = osmatch_el.attrib.get("name")
            acc_raw = osmatch_el.attrib.get("accuracy", "0")
            try:
                acc = int(acc_raw)
            except ValueError:
                acc = 0
            if name and acc > best_acc:
                best_acc = acc
                os_guess = name
                os_accuracy = acc
                first_class = osmatch_el.find("osclass")
                if first_class is not None:
                    os_vendor = first_class.attrib.get("vendor") or None
                    device_type = first_class.attrib.get("type") or None

    services: list[ParsedService] = []
    service_ostype: str | None = None
    ports_el = host_el.find("ports")
    if ports_el is not None:
        for port_el in ports_el.findall("port"):
            services.append(_parse_service_element(port_el))
            if not service_ostype:
                svc_el = port_el.find("service")
                if svc_el is not None and svc_el.attrib.get("ostype"):
                    service_ostype = svc_el.attrib.get("ostype")

    oui_vendor, oui_device = _infer_oui_details(mac_address)
    if not mac_vendor:
        mac_vendor = oui_vendor
    if not device_type:
        device_type = oui_device
    if not os_guess and service_ostype:
        os_guess = f"{service_ostype} (service banner)"
    if not os_vendor and service_ostype:
        os_vendor = service_ostype

    return ParsedHost(
        ip_address=ip_address,
        hostname=hostname,
        mac_address=mac_address,
        mac_vendor=mac_vendor,
        status=status,
        os_guess=os_guess,
        os_accuracy=os_accuracy,
        os_vendor=os_vendor,
        device_type=device_type,
        services=services,
    )


def parse_nmap_xml(xml_payload: bytes | str) -> ParsedScanResult:
    """Safely parse Nmap XML output using defusedxml into a ParsedScanResult."""
    if not xml_payload or (isinstance(xml_payload, (bytes, str)) and not xml_payload.strip()):
        raise ParseError("Nmap XML payload is empty.")

    try:
        root = SafeET.fromstring(xml_payload)
    except (DefusedXmlException, Exception) as exc:
        raise ParseError(f"Failed to parse Nmap XML safely: {exc}") from exc

    if root.tag != "nmaprun":
        raise ParseError(f"Expected <nmaprun> root tag, found <{root.tag}>.")

    elapsed_seconds: float | None = None
    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        if finished is not None and finished.attrib.get("elapsed"):
            try:
                elapsed_seconds = float(finished.attrib["elapsed"])
            except ValueError:
                elapsed_seconds = None

    hosts: list[ParsedHost] = []
    for host_el in root.findall("host"):
        parsed_host = _parse_host_element(host_el)
        if parsed_host is not None:
            hosts.append(parsed_host)

    return ParsedScanResult(
        scanner_version=root.attrib.get("version"),
        command_args=root.attrib.get("args"),
        elapsed_seconds=elapsed_seconds,
        hosts=hosts,
    )


def parse_scan_json(json_payload: bytes | str) -> ParsedScanResult:
    """Parse a normalized JSON scan payload into a ParsedScanResult."""
    if not json_payload or not json_payload.strip():
        raise ParseError("Scan JSON payload is empty.")

    try:
        raw_data = json.loads(json_payload)
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid JSON scan payload: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise ParseError("JSON scan payload must be an object.")

    # Normalize any CPE 2.2 entries inside JSON services as well
    for host in raw_data.get("hosts", []) if isinstance(raw_data.get("hosts"), list) else []:
        if not isinstance(host, dict):
            continue
        for svc in host.get("services", []) if isinstance(host.get("services"), list) else []:
            if not isinstance(svc, dict):
                continue
            if svc.get("cpe_23"):
                svc["cpe_23"] = normalize_cpe_to_23(str(svc["cpe_23"]))
            if isinstance(svc.get("cpes"), list):
                svc["cpes"] = [normalize_cpe_to_23(str(c)) for c in svc["cpes"] if c]
                if not svc.get("cpe_23") and svc["cpes"]:
                    svc["cpe_23"] = svc["cpes"][0]

    try:
        return ParsedScanResult.model_validate(raw_data)
    except ValidationError as exc:
        raise ParseError(f"JSON scan payload failed schema validation: {exc}") from exc
