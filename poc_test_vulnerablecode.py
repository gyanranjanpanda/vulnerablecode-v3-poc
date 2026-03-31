# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.
#
# ScanCode.io is a free software code scanning tool from nexB Inc. and others.
# Visit https://github.com/aboutcode-org/scancode.io for support and download.

import io
import json
from unittest import mock

from django.test import TestCase

from scanpipe.models import Project
from scanpipe.pipes.vulnerablecode import (
    _post_with_retry,
    bulk_lookup_advisories,
    chunked,
    fetch_advisories,
    filter_advisories,
    get_purls,
    parse_advisory,
    parse_v2_response,
)
from scanpipe.tests import make_package


# -- Sample v3 API response fixture ------------------------------------------

SAMPLE_V3_RESPONSE = {
    "packages": [
        {
            "purl": "pkg:pypi/django@5.0",
            "affected_by_vulnerabilities": [
                {
                    "advisory_id": "pysec_importer_v2/PYSEC-2024-1",
                    "fixed_by_packages": ["pkg:pypi/django@5.0.3"],
                    "duplicate_advisory_ids": [],
                },
                {
                    "advisory_id": "github_importer_v2/GHSA-abcd-1234-efgh",
                    "fixed_by_packages": [],
                    "duplicate_advisory_ids": [
                        "debian_importer_v2/DSA-5678"
                    ],
                },
            ],
            "fixing_vulnerabilities": [],
            "risk_score": 7.5,
            "next_non_vulnerable_version": "5.0.3",
            "latest_non_vulnerable_version": "5.1.2",
        },
    ],
    "advisories_by_id": {
        "pysec_importer_v2/PYSEC-2024-1": {
            "advisory_id": "pysec_importer_v2/PYSEC-2024-1",
            "summary": "Potential DoS in django.utils.text.Truncator",
            "url": "https://osv.dev/vulnerability/PYSEC-2024-1",
            "aliases": ["CVE-2024-24680", "GHSA-xxxx-yyyy-zzzz"],
            "severities": [
                {
                    "url": "https://nvd.nist.gov",
                    "value": "7.5",
                    "scoring_system": "cvssv3",
                    "scoring_elements": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                }
            ],
            "weaknesses": [
                {
                    "cwe_id": "CWE-400",
                    "name": "Uncontrolled Resource Consumption",
                    "description": "",
                }
            ],
            "references": [
                {
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-24680",
                    "reference_type": "advisory",
                    "reference_id": "CVE-2024-24680",
                }
            ],
            "exploitability": 1.0,
            "weighted_severity": 7.5,
            "risk_score": 7.5,
        },
        "github_importer_v2/GHSA-abcd-1234-efgh": {
            "advisory_id": "github_importer_v2/GHSA-abcd-1234-efgh",
            "summary": "SQL injection in Django QuerySet.extra()",
            "url": "https://github.com/advisories/GHSA-abcd-1234-efgh",
            "aliases": ["CVE-2024-99999"],
            "severities": [],
            "weaknesses": [],
            "references": [],
            "exploitability": None,
            "weighted_severity": None,
            "risk_score": None,
        },
    },
}


# =============================================================================
# Transport layer tests
# =============================================================================


class TransportLayerTest(TestCase):
    @mock.patch("scanpipe.pipes.vulnerablecode.session")
    def test_post_with_retry_success_on_first_attempt(self, mock_session):
        mock_resp = mock.Mock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"packages": [], "advisories_by_id": {}}
        mock_resp.raise_for_status = mock.Mock()
        mock_session.post.return_value = mock_resp

        result = _post_with_retry("http://vcio/api/v3/packages/bulk_lookup/", {"purls": []})

        self.assertEqual(result, {"packages": [], "advisories_by_id": {}})
        self.assertEqual(mock_session.post.call_count, 1)

    @mock.patch("scanpipe.pipes.vulnerablecode.time.sleep")
    @mock.patch("scanpipe.pipes.vulnerablecode.session")
    def test_post_with_retry_handles_429_with_retry_after(self, mock_session, mock_sleep):
        rate_resp = mock.Mock()
        rate_resp.status_code = 429
        rate_resp.headers = {"Retry-After": "3"}

        ok_resp = mock.Mock()
        ok_resp.status_code = 200
        ok_resp.json.return_value = {"packages": []}
        ok_resp.raise_for_status = mock.Mock()

        mock_session.post.side_effect = [rate_resp, ok_resp]

        result = _post_with_retry("http://vcio/api/v3/test/", {})

        self.assertIsNotNone(result)
        mock_sleep.assert_called_once_with(3)
        self.assertEqual(mock_session.post.call_count, 2)

    @mock.patch("scanpipe.pipes.vulnerablecode.time.sleep")
    @mock.patch("scanpipe.pipes.vulnerablecode.session")
    def test_post_with_retry_connection_error_then_success(self, mock_session, mock_sleep):
        import requests as req

        ok_resp = mock.Mock()
        ok_resp.status_code = 200
        ok_resp.json.return_value = {"packages": []}
        ok_resp.raise_for_status = mock.Mock()

        mock_session.post.side_effect = [
            req.exceptions.ConnectionError("refused"),
            ok_resp,
        ]

        result = _post_with_retry("http://vcio/api/v3/test/", {})

        self.assertIsNotNone(result)
        mock_sleep.assert_called_once_with(1)

    @mock.patch("scanpipe.pipes.vulnerablecode.time.sleep")
    @mock.patch("scanpipe.pipes.vulnerablecode.session")
    def test_post_with_retry_exhausts_all_retries(self, mock_session, mock_sleep):
        import requests as req

        mock_session.post.side_effect = req.exceptions.ConnectionError("down")

        result = _post_with_retry("http://vcio/api/v3/test/", {})

        self.assertIsNone(result)
        self.assertEqual(mock_session.post.call_count, 3)

    @mock.patch("scanpipe.pipes.vulnerablecode.session")
    def test_post_with_retry_non_retryable_error_returns_none(self, mock_session):
        import requests as req

        mock_session.post.side_effect = req.exceptions.HTTPError("403 Forbidden")

        result = _post_with_retry("http://vcio/api/v3/test/", {})

        self.assertIsNone(result)
        self.assertEqual(mock_session.post.call_count, 1)

    @mock.patch("scanpipe.pipes.vulnerablecode.time.sleep")
    @mock.patch("scanpipe.pipes.vulnerablecode.session")
    def test_post_with_retry_timeout_is_retried(self, mock_session, mock_sleep):
        import requests as req

        ok_resp = mock.Mock()
        ok_resp.status_code = 200
        ok_resp.json.return_value = {}
        ok_resp.raise_for_status = mock.Mock()

        mock_session.post.side_effect = [
            req.exceptions.Timeout("timed out"),
            ok_resp,
        ]

        result = _post_with_retry("http://vcio/api/v3/test/", {}, timeout=5)

        self.assertIsNotNone(result)


# =============================================================================
# Parser layer tests
# =============================================================================


class ParserLayerTest(TestCase):
    def test_parse_advisory_with_complete_data(self):
        raw = SAMPLE_V3_RESPONSE["advisories_by_id"]["pysec_importer_v2/PYSEC-2024-1"]
        parsed = parse_advisory("pysec_importer_v2/PYSEC-2024-1", raw)

        self.assertEqual(parsed["advisory_id"], "pysec_importer_v2/PYSEC-2024-1")
        self.assertEqual(len(parsed["aliases"]), 2)
        self.assertIn("CVE-2024-24680", parsed["aliases"])
        self.assertEqual(parsed["severities"][0]["value"], "7.5")
        self.assertEqual(parsed["severities"][0]["scoring_system"], "cvssv3")
        self.assertEqual(parsed["weaknesses"][0]["cwe_id"], "CWE-400")
        self.assertEqual(parsed["references"][0]["reference_id"], "CVE-2024-24680")
        self.assertAlmostEqual(parsed["risk_score"], 7.5)
        self.assertAlmostEqual(parsed["exploitability"], 1.0)

    def test_parse_advisory_with_empty_data(self):
        parsed = parse_advisory("test/ADV-EMPTY", {})

        self.assertEqual(parsed["advisory_id"], "test/ADV-EMPTY")
        self.assertEqual(parsed["summary"], "")
        self.assertEqual(parsed["url"], "")
        self.assertEqual(parsed["aliases"], [])
        self.assertEqual(parsed["severities"], [])
        self.assertEqual(parsed["weaknesses"], [])
        self.assertEqual(parsed["references"], [])
        self.assertIsNone(parsed["risk_score"])
        self.assertIsNone(parsed["exploitability"])

    def test_parse_advisory_with_no_severity(self):
        raw = SAMPLE_V3_RESPONSE["advisories_by_id"][
            "github_importer_v2/GHSA-abcd-1234-efgh"
        ]
        parsed = parse_advisory("github_importer_v2/GHSA-abcd-1234-efgh", raw)

        self.assertEqual(parsed["severities"], [])
        self.assertIsNone(parsed["risk_score"])

    def test_parse_v2_response_complete(self):
        advisories, packages = parse_v2_response(SAMPLE_V3_RESPONSE)

        self.assertEqual(len(advisories), 2)
        self.assertIn("pysec_importer_v2/PYSEC-2024-1", advisories)
        self.assertIn("github_importer_v2/GHSA-abcd-1234-efgh", advisories)

        self.assertIn("pkg:pypi/django@5.0", packages)
        pkg = packages["pkg:pypi/django@5.0"]
        self.assertEqual(len(pkg["affected_by"]), 2)
        self.assertEqual(
            pkg["affected_by"][0]["fixed_by_packages"],
            ["pkg:pypi/django@5.0.3"],
        )
        self.assertEqual(
            pkg["affected_by"][1]["duplicate_advisory_ids"],
            ["debian_importer_v2/DSA-5678"],
        )
        self.assertEqual(pkg["risk_score"], 7.5)
        self.assertEqual(pkg["next_non_vulnerable_version"], "5.0.3")

    def test_parse_v2_response_none_input(self):
        advisories, packages = parse_v2_response(None)
        self.assertEqual(advisories, {})
        self.assertEqual(packages, {})

    def test_parse_v2_response_empty_response(self):
        advisories, packages = parse_v2_response({})
        self.assertEqual(advisories, {})
        self.assertEqual(packages, {})

    def test_parse_v2_response_skips_packages_without_purl(self):
        response = {
            "packages": [{"affected_by_vulnerabilities": []}],
            "advisories_by_id": {},
        }
        _, packages = parse_v2_response(response)
        self.assertEqual(len(packages), 0)


# =============================================================================
# Filter tests
# =============================================================================


class FilterAdvisoriesTest(TestCase):
    def test_filter_by_advisory_id(self):
        entries = [
            {"advisory_id": "adv-1"},
            {"advisory_id": "adv-2"},
            {"advisory_id": "adv-3"},
        ]
        result = filter_advisories(entries, {"adv-1", "adv-3"})
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["advisory_id"], "adv-2")

    def test_filter_with_none_ignore_set(self):
        entries = [{"advisory_id": "adv-1"}]
        result = filter_advisories(entries, None)
        self.assertEqual(result, entries)

    def test_filter_with_empty_ignore_set(self):
        entries = [{"advisory_id": "adv-1"}]
        result = filter_advisories(entries, set())
        self.assertEqual(result, entries)

    def test_filter_removes_all(self):
        entries = [{"advisory_id": "adv-1"}, {"advisory_id": "adv-2"}]
        result = filter_advisories(entries, {"adv-1", "adv-2"})
        self.assertEqual(result, [])


# =============================================================================
# Helper tests
# =============================================================================


class HelperFunctionTest(TestCase):
    def test_chunked_basic(self):
        self.assertEqual(list(chunked([1, 2, 3, 4, 5], 2)), [[1, 2], [3, 4], [5]])

    def test_chunked_exact_fit(self):
        self.assertEqual(list(chunked([1, 2, 3], 3)), [[1, 2, 3]])

    def test_chunked_single_element(self):
        self.assertEqual(list(chunked([1], 5)), [[1]])

    def test_chunked_empty(self):
        self.assertEqual(list(chunked([], 10)), [])

    def test_get_purls(self):
        project = Project.objects.create(name="test-purls")
        pkg1 = make_package(project, "pkg:pypi/django@5.0")
        pkg2 = make_package(project, "pkg:npm/express@4.18.2")
        result = get_purls([pkg1, pkg2])
        self.assertEqual(result, ["pkg:pypi/django@5.0", "pkg:npm/express@4.18.2"])

    def test_get_purls_empty(self):
        self.assertEqual(get_purls([]), [])


# =============================================================================
# Integration / orchestrator tests
# =============================================================================


class FetchAdvisoriesIntegrationTest(TestCase):
    def setUp(self):
        self.project = Project.objects.create(name="test-fetch")
        self.django_pkg = make_package(self.project, "pkg:pypi/django@5.0")

    @mock.patch("scanpipe.pipes.vulnerablecode.bulk_lookup_advisories")
    def test_fetch_advisories_creates_advisory_records(self, mock_lookup):
        mock_lookup.return_value = SAMPLE_V3_RESPONSE
        buffer = io.StringIO()

        fetch_advisories(packages=[self.django_pkg], logger=buffer.write)

        from scanpipe.models import Advisory, AffectedByAdvisory

        self.assertEqual(Advisory.objects.count(), 2)
        adv = Advisory.objects.get(advisory_id="pysec_importer_v2/PYSEC-2024-1")
        self.assertEqual(adv.summary, "Potential DoS in django.utils.text.Truncator")
        self.assertAlmostEqual(adv.risk_score, 7.5)
        self.assertEqual(list(adv.aliases.values_list("alias", flat=True).order_by("alias")),
                         ["CVE-2024-24680", "GHSA-xxxx-yyyy-zzzz"])
        self.assertEqual(adv.severities.count(), 1)
        self.assertEqual(adv.weaknesses.count(), 1)
        self.assertEqual(adv.references.count(), 1)

        links = AffectedByAdvisory.objects.filter(discovered_package=self.django_pkg)
        self.assertEqual(links.filter(role="affected").count(), 2)

        self.assertIn("Found 2 advisories affecting 2 packages", buffer.getvalue())

    @mock.patch("scanpipe.pipes.vulnerablecode.bulk_lookup_advisories")
    def test_fetch_advisories_idempotent_on_rerun(self, mock_lookup):
        mock_lookup.return_value = SAMPLE_V3_RESPONSE

        fetch_advisories(packages=[self.django_pkg], logger=lambda m: None)
        fetch_advisories(packages=[self.django_pkg], logger=lambda m: None)

        from scanpipe.models import Advisory, AffectedByAdvisory

        self.assertEqual(Advisory.objects.count(), 2)
        links = AffectedByAdvisory.objects.filter(discovered_package=self.django_pkg)
        self.assertEqual(links.filter(role="affected").count(), 2)

    @mock.patch("scanpipe.pipes.vulnerablecode.bulk_lookup_advisories")
    def test_fetch_advisories_with_ignore_set(self, mock_lookup):
        mock_lookup.return_value = SAMPLE_V3_RESPONSE
        ignore = {"pysec_importer_v2/PYSEC-2024-1"}

        fetch_advisories(
            packages=[self.django_pkg],
            ignore_set=ignore,
            logger=lambda m: None,
        )

        from scanpipe.models import AffectedByAdvisory

        links = AffectedByAdvisory.objects.filter(
            discovered_package=self.django_pkg, role="affected"
        )
        avids = set(links.values_list("advisory__advisory_id", flat=True))
        self.assertNotIn("pysec_importer_v2/PYSEC-2024-1", avids)
        self.assertIn("github_importer_v2/GHSA-abcd-1234-efgh", avids)

    @mock.patch("scanpipe.pipes.vulnerablecode.bulk_lookup_advisories")
    def test_fetch_advisories_handles_api_failure_gracefully(self, mock_lookup):
        mock_lookup.return_value = None
        buffer = io.StringIO()

        fetch_advisories(packages=[self.django_pkg], logger=buffer.write)

        from scanpipe.models import Advisory

        self.assertEqual(Advisory.objects.count(), 0)
        self.assertIn("failed", buffer.getvalue())

    @mock.patch("scanpipe.pipes.vulnerablecode.bulk_lookup_advisories")
    def test_fetch_advisories_partial_batch_failure(self, mock_lookup):
        mock_lookup.side_effect = [None, SAMPLE_V3_RESPONSE]
        buffer = io.StringIO()

        pkg2 = make_package(self.project, "pkg:npm/express@4.18.2")

        fetch_advisories(
            packages=[self.django_pkg, pkg2],
            chunk_size=1,
            logger=buffer.write,
        )

        from scanpipe.models import Advisory

        self.assertEqual(Advisory.objects.count(), 2)
        self.assertIn("1 batch(es) failed", buffer.getvalue())

    def test_fetch_advisories_empty_packages(self):
        buffer = io.StringIO()
        fetch_advisories(packages=[], logger=buffer.write)
        self.assertEqual(buffer.getvalue(), "")
