"""Curated offline threat-intelligence seed pack for isolated VirtualBox lab demos."""

from app.schemas.intel import CVEIntelRecord


def get_offline_lab_seed() -> tuple[list[CVEIntelRecord], dict[str, list[str]]]:
    """Return representative lab CVE records and CPE/keyword mappings."""
    records = [
        CVEIntelRecord(
            cve_id="CVE-2011-2523",
            description=(
                "vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a "
                "backdoor allowing remote command execution on port 6200."
            ),
            cvss_v3_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            severity="CRITICAL",
            cwe_ids=["CWE-94"],
            is_kev=True,
            kev_date_added="2022-03-03",
            epss_score=0.9412,
            epss_percentile=0.9985,
            references=["https://nvd.nist.gov/vuln/detail/CVE-2011-2523"],
            sources=["nvd", "cisa_kev", "epss"],
        ),
        CVEIntelRecord(
            cve_id="CVE-2014-0160",
            description=(
                "OpenSSL TLS/DTLS heartbeat extension fails to perform bounds "
                "checking, enabling sensitive memory disclosure (Heartbleed)."
            ),
            cvss_v3_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            severity="HIGH",
            cwe_ids=["CWE-119", "CWE-125"],
            is_kev=True,
            kev_date_added="2022-05-04",
            epss_score=0.9718,
            epss_percentile=0.9996,
            references=["https://nvd.nist.gov/vuln/detail/CVE-2014-0160"],
            sources=["nvd", "cisa_kev", "epss"],
        ),
        CVEIntelRecord(
            cve_id="CVE-2008-1657",
            description=(
                "OpenSSH 4.7p1 ForceCommand restriction bypass via ~/.ssh/rc execution."
            ),
            cvss_v3_score=6.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
            severity="MEDIUM",
            cwe_ids=["CWE-264"],
            is_kev=False,
            epss_score=0.142,
            epss_percentile=0.841,
            references=["https://nvd.nist.gov/vuln/detail/CVE-2008-1657"],
            sources=["nvd", "epss"],
        ),
        CVEIntelRecord(
            cve_id="CVE-2012-2122",
            description=(
                "Authentication bypass in MySQL and MariaDB when comparing "
                "scrambled password tokens."
            ),
            cvss_v3_score=8.1,
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            severity="HIGH",
            cwe_ids=["CWE-287"],
            is_kev=False,
            epss_score=0.812,
            epss_percentile=0.991,
            references=["https://nvd.nist.gov/vuln/detail/CVE-2012-2122"],
            sources=["nvd", "epss"],
        ),
        CVEIntelRecord(
            cve_id="CVE-2010-2075",
            description=(
                "Apache HTTP Server 2.2.x mod_proxy_ajp / HTTP pipeline exposure "
                "and legacy server vulnerabilities."
            ),
            cvss_v3_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            severity="HIGH",
            cwe_ids=["CWE-200"],
            is_kev=False,
            epss_score=0.452,
            epss_percentile=0.962,
            references=["https://nvd.nist.gov/vuln/detail/CVE-2010-2075"],
            sources=["nvd", "epss"],
        ),
        CVEIntelRecord(
            cve_id="CVE-2022-42252",
            description=(
                "Apache Tomcat request smuggling vulnerability when rejecting "
                "invalid Content-Length headers."
            ),
            cvss_v3_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
            severity="HIGH",
            cwe_ids=["CWE-444"],
            is_kev=False,
            epss_score=0.618,
            epss_percentile=0.978,
            references=["https://nvd.nist.gov/vuln/detail/CVE-2022-42252"],
            sources=["nvd", "epss"],
        ),
    ]

    mappings = {
        "cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*": ["CVE-2011-2523"],
        "cpe:2.3:a:openssl:openssl:0.9.8g:*:*:*:*:*:*:*": ["CVE-2014-0160"],
        "cpe:2.3:a:openbsd:openssh:4.7p1:*:*:*:*:*:*:*": ["CVE-2008-1657"],
        "cpe:2.3:a:mysql:mysql:5.0.51a:*:*:*:*:*:*:*": ["CVE-2012-2122"],
        "cpe:2.3:a:apache:http_server:2.2.8:*:*:*:*:*:*:*": ["CVE-2010-2075"],
        "cpe:2.3:a:apache:tomcat:9.0.65:*:*:*:*:*:*:*": ["CVE-2022-42252"],
    }
    return records, mappings
