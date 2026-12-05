"""Tests for NVD, CISA KEV, FIRST EPSS clients and cache-first FeedManager."""

import json
from pathlib import Path

import httpx
import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core.exceptions import FeedError
from app.db.session import create_db_engine, init_db
from app.intel.epss_client import EPSSClient
from app.intel.feed_manager import FeedManager
from app.intel.kev_client import KEVClient
from app.intel.nvd_client import NVDClient
from app.schemas.intel import CVEIntelRecord


def _sample_nvd_payload() -> dict:
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2011-2523",
                    "descriptions": [
                        {"lang": "en", "value": "vsftpd 2.3.4 backdoor command execution."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 9.8,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                }
                            }
                        ]
                    },
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-94"}]}],
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2011-2523"}],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": (
                                                "cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*"
                                            ),
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]
    }


def _sample_kev_payload() -> dict:
    return {
        "catalogVersion": "2026.12.01",
        "vulnerabilities": [
            {
                "cveID": "CVE-2011-2523",
                "vendorProject": "vsftpd",
                "product": "vsftpd",
                "vulnerabilityName": "vsftpd Backdoor",
                "dateAdded": "2022-03-03",
                "shortDescription": "Known exploited vulnerability in vsftpd 2.3.4.",
                "requiredAction": "Upgrade immediately.",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }


def _sample_epss_payload() -> dict:
    return {
        "status": "OK",
        "data": [
            {"cve": "CVE-2011-2523", "epss": "0.94120", "percentile": "0.99850"},
        ],
    }


def _make_session(tmp_path: Path) -> tuple[Session, Settings]:
    db_file = tmp_path / "intel_test.db"
    settings = Settings(
        data_dir=tmp_path,
        database_url=f"sqlite:///{db_file.as_posix()}",
    )
    settings.ensure_directories()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    return factory(), settings


def test_nvd_kev_epss_clients_with_mock_transport(tmp_path: Path) -> None:
    nvd_http = httpx.Client(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, json=_sample_nvd_payload())
        )
    )
    kev_http = httpx.Client(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, json=_sample_kev_payload())
        )
    )
    epss_http = httpx.Client(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, json=_sample_epss_payload())
        )
    )

    nvd = NVDClient(http_client=nvd_http)
    records = nvd.fetch_by_cpe("cpe:/a:vsftpd:vsftpd:2.3.4")
    assert len(records) == 1
    assert records[0].cve_id == "CVE-2011-2523"
    assert records[0].cvss_v3_score == pytest.approx(9.8)
    assert records[0].severity == "CRITICAL"
    assert records[0].cwe_ids == ["CWE-94"]

    kev_file = tmp_path / "kev.json"
    kev = KEVClient(cache_file=kev_file, http_client=kev_http)
    kev_entries = kev.fetch_and_cache()
    assert "CVE-2011-2523" in kev_entries
    assert kev_file.is_file()
    assert kev.is_cache_fresh(24)

    epss = EPSSClient(http_client=epss_http)
    scores = epss.fetch_scores(["CVE-2011-2523"])
    assert scores["CVE-2011-2523"].epss == pytest.approx(0.9412)
    assert scores["CVE-2011-2523"].percentile == pytest.approx(0.9985)


def test_feed_manager_caches_nvd_kev_and_epss(tmp_path: Path) -> None:
    db, settings = _make_session(tmp_path)
    nvd_calls = {"count": 0}

    def nvd_handler(_req: httpx.Request) -> httpx.Response:
        nvd_calls["count"] += 1
        return httpx.Response(200, json=_sample_nvd_payload())

    nvd_client = NVDClient(http_client=httpx.Client(transport=httpx.MockTransport(nvd_handler)))
    kev_client = KEVClient(
        cache_file=settings.data_dir / "feeds" / "cisa_kev.json",
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, json=_sample_kev_payload())
            )
        ),
    )
    epss_client = EPSSClient(
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(200, json=_sample_epss_payload())
            )
        )
    )

    try:
        with FeedManager(
            db=db,
            settings=settings,
            nvd_client=nvd_client,
            kev_client=kev_client,
            epss_client=epss_client,
        ) as fm:
            kev_result = fm.sync_kev()
            assert kev_result.status == "success"

            # First lookup hits remote NVD + EPSS and overlays cached KEV
            first = fm.lookup_cves_for_service(
                cpe_23="cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*",
                product="vsftpd",
                version="2.3.4",
            )
            assert nvd_calls["count"] == 1
            assert len(first) == 1
            assert first[0].is_kev is True
            assert first[0].epss_score == pytest.approx(0.9412)
            assert set(first[0].sources) == {"nvd", "cisa_kev", "epss"}

            # Second lookup hits SQLite CpeCveCache without hitting NVD again
            second = fm.lookup_cves_for_service(
                cpe_23="cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*",
                product="vsftpd",
                version="2.3.4",
            )
            assert nvd_calls["count"] == 1
            assert len(second) == 1
            assert second[0].cve_id == "CVE-2011-2523"
    finally:
        db.close()
        db.get_bind().dispose()


def test_feed_manager_offline_seed_and_http_error(tmp_path: Path) -> None:
    db, settings = _make_session(tmp_path)
    failing_nvd = NVDClient(
        http_client=httpx.Client(
            transport=httpx.MockTransport(lambda _req: httpx.Response(503, text="unavailable"))
        )
    )

    try:
        with FeedManager(db=db, settings=settings, nvd_client=failing_nvd) as fm:
            seeded = fm.seed_offline_intel(
                records=[
                    CVEIntelRecord(
                        cve_id="CVE-2014-0160",
                        description="OpenSSL Heartbleed",
                        cvss_v3_score=7.5,
                        severity="HIGH",
                        is_kev=True,
                        epss_score=0.97,
                        epss_percentile=0.99,
                    )
                ],
                cache_mappings={
                    "cpe:2.3:a:openssl:openssl:0.9.8g:*:*:*:*:*:*:*": ["CVE-2014-0160"]
                },
            )
            assert seeded == 1

            offline_hits = fm.lookup_cves_for_service(
                cpe_23="cpe:2.3:a:openssl:openssl:0.9.8g:*:*:*:*:*:*:*",
                product="OpenSSL",
                version="0.9.8g",
                allow_remote=False,
            )
            assert len(offline_hits) == 1
            assert offline_hits[0].cve_id == "CVE-2014-0160"

            with pytest.raises(FeedError, match="HTTP 503"):
                failing_nvd.fetch_by_keyword("openssh 4.7p1")

            # Service lookup degrades gracefully when offline/unavailable instead of failing scan
            fallback_hits = fm.lookup_cves_for_service(
                cpe_23="cpe:2.3:a:unknown:offline_svc:1.0:*:*:*:*:*:*:*",
                product="offline_svc",
                version="1.0",
                allow_remote=True,
            )
            assert fallback_hits == []
    finally:
        db.close()
        db.get_bind().dispose()


def test_kev_loads_malformed_cache_raises(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad_kev.json"
    bad_file.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    kev = KEVClient(cache_file=bad_file)
    with pytest.raises(FeedError, match="malformed"):
        kev.load_cached()
