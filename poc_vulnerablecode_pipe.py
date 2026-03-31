# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.
# Data generated with ScanCode.io is provided as-is without warranties.
# ScanCode is a trademark of nexB Inc.
#
# You may not use this software except in compliance with the License.
# You may obtain a copy of the License at: http://apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software distributed
# under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
# CONDITIONS OF ANY KIND, either express or implied. See the License for the
# specific language governing permissions and limitations under the License.
#
# Data Generated with ScanCode.io is provided on an "AS IS" BASIS, WITHOUT WARRANTIES
# OR CONDITIONS OF ANY KIND, either express or implied. No content created from
# ScanCode.io should be considered or used as legal advice. Consult an Attorney
# for any legal advice.
#
# ScanCode.io is a free software code scanning tool from nexB Inc. and others.
# Visit https://github.com/aboutcode-org/scancode.io for support and download.

import logging
import time

from django.conf import settings
from django.db import transaction

import requests

label = "VulnerableCode"
logger = logging.getLogger(__name__)
session = requests.Session()

VULNERABLECODE_URL = settings.VULNERABLECODE_URL
VULNERABLECODE_API_URL = f"{VULNERABLECODE_URL}/api/v3/" if VULNERABLECODE_URL else None
VULNERABLECODE_BATCH_SIZE = getattr(settings, "VULNERABLECODE_BATCH_SIZE", 100)
VULNERABLECODE_TIMEOUT = getattr(settings, "VULNERABLECODE_TIMEOUT", 30)

MAX_RETRIES = 3
BACKOFF_BASE = 1

VULNERABLECODE_USER = settings.VULNERABLECODE_USER
VULNERABLECODE_PASSWORD = settings.VULNERABLECODE_PASSWORD
if VULNERABLECODE_USER and VULNERABLECODE_PASSWORD:
    session.auth = (VULNERABLECODE_USER, VULNERABLECODE_PASSWORD)

VULNERABLECODE_API_KEY = settings.VULNERABLECODE_API_KEY
if VULNERABLECODE_API_KEY:
    session.headers.update({"Authorization": f"Token {VULNERABLECODE_API_KEY}"})


def is_configured():
    """Return True if the required VulnerableCode settings have been set."""
    return bool(VULNERABLECODE_API_URL)


def is_available():
    """Return True if the configured VulnerableCode server is available."""
    if not is_configured():
        return False
    try:
        response = session.head(VULNERABLECODE_API_URL, timeout=VULNERABLECODE_TIMEOUT)
        response.raise_for_status()
    except requests.exceptions.RequestException as e:
        logger.debug(f"{label} is_available() error: {e}")
        return False
    return response.status_code == requests.codes.ok


# ---------------------------------------------------------------------------
# Transport layer
# ---------------------------------------------------------------------------


def chunked(iterable, chunk_size):
    """
    Break an `iterable` into lists of `chunk_size` length.

    >>> list(chunked([1, 2, 3, 4, 5], 2))
    [[1, 2], [3, 4], [5]]
    >>> list(chunked([1, 2, 3, 4, 5], 3))
    [[1, 2, 3], [4, 5]]
    """
    for index in range(0, len(iterable), chunk_size):
        yield iterable[index : index + chunk_size]


def get_purls(packages):
    """Return the PURLs for the given list of `packages`."""
    return [purl for pkg in packages if (purl := pkg.package_url)]


def _post_with_retry(url, data, timeout=None):
    """POST ``data`` as JSON to ``url`` with retry on transient failures."""
    timeout = timeout or VULNERABLECODE_TIMEOUT
    last_exception = None

    for attempt in range(MAX_RETRIES):
        try:
            response = session.post(url, json=data, timeout=timeout)

            if response.status_code == 429:
                wait = int(
                    response.headers.get("Retry-After", BACKOFF_BASE * (2**attempt))
                )
                logger.warning(f"{label} rate-limited (429), waiting {wait}s")
                time.sleep(wait)
                continue

            response.raise_for_status()
            return response.json()

        except requests.exceptions.ConnectionError as e:
            last_exception = e
            wait = BACKOFF_BASE * (2**attempt)
            logger.warning(
                f"{label} connection error on attempt {attempt + 1}/{MAX_RETRIES}, "
                f"retrying in {wait}s: {e}"
            )
            time.sleep(wait)

        except requests.exceptions.Timeout as e:
            last_exception = e
            logger.warning(f"{label} timeout on attempt {attempt + 1}/{MAX_RETRIES}: {e}")
            time.sleep(BACKOFF_BASE * (2**attempt))

        except (requests.RequestException, ValueError, TypeError) as e:
            logger.error(f"{label} non-retryable error: {e}")
            return None

    logger.error(f"{label} all {MAX_RETRIES} retries exhausted: {last_exception}")
    return None


def bulk_lookup_advisories(purls, timeout=None):
    """POST a batch of PURLs to the v3 bulk_lookup endpoint."""
    url = f"{VULNERABLECODE_API_URL}packages/bulk_lookup/"
    data = {"purls": purls}
    logger.debug(f"{label}: url={url} purls_count={len(purls)}")
    return _post_with_retry(url, data, timeout)


# ---------------------------------------------------------------------------
# Parsing layer
# ---------------------------------------------------------------------------


def parse_advisory(advisory_id, raw):
    """Extract structured advisory data from a single advisories_by_id entry."""
    return {
        "advisory_id": advisory_id,
        "summary": raw.get("summary", ""),
        "url": raw.get("url", ""),
        "aliases": raw.get("aliases", []),
        "references": [
            {
                "url": r.get("url", ""),
                "reference_type": r.get("reference_type", ""),
                "reference_id": r.get("reference_id", ""),
            }
            for r in raw.get("references", [])
        ],
        "severities": [
            {
                "url": s.get("url", ""),
                "value": s.get("value", ""),
                "scoring_system": s.get("scoring_system", ""),
                "scoring_elements": s.get("scoring_elements", ""),
            }
            for s in raw.get("severities", [])
        ],
        "weaknesses": [
            {
                "cwe_id": w.get("cwe_id", ""),
                "name": w.get("name", ""),
                "description": w.get("description", ""),
            }
            for w in raw.get("weaknesses", [])
        ],
        "exploitability": raw.get("exploitability"),
        "weighted_severity": raw.get("weighted_severity"),
        "risk_score": raw.get("risk_score"),
    }


def parse_v2_response(response_data):
    """
    Parse the two-part v3 bulk_lookup response into (advisories, packages) dicts.

    Returns a tuple of:
    - advisories: {avid: parsed_advisory_dict, ...}
    - packages:   {purl: {affected_by: [...], fixing: [...], ...}, ...}
    """
    if not response_data:
        return {}, {}

    advisories = {
        avid: parse_advisory(avid, data)
        for avid, data in response_data.get("advisories_by_id", {}).items()
    }

    packages = {}
    for pkg_data in response_data.get("packages", []):
        purl = pkg_data.get("purl", "")
        if not purl:
            continue

        packages[purl] = {
            "purl": purl,
            "affected_by": [
                {
                    "advisory_id": v.get("advisory_id", ""),
                    "fixed_by_packages": v.get("fixed_by_packages", []),
                    "duplicate_advisory_ids": v.get("duplicate_advisory_ids", []),
                }
                for v in pkg_data.get("affected_by_vulnerabilities", [])
            ],
            "fixing": [
                v.get("advisory_id", "")
                for v in pkg_data.get("fixing_vulnerabilities", [])
                if isinstance(v, dict)
            ],
            "risk_score": pkg_data.get("risk_score"),
            "next_non_vulnerable_version": pkg_data.get("next_non_vulnerable_version"),
            "latest_non_vulnerable_version": pkg_data.get(
                "latest_non_vulnerable_version"
            ),
        }

    return advisories, packages


# ---------------------------------------------------------------------------
# Storage layer
# ---------------------------------------------------------------------------


def _upsert_advisories(advisories_map):
    """
    Persist parsed advisories into the database.

    Accepts a dict of ``{avid: parsed_advisory_dict}``.
    Returns a dict of ``{avid: Advisory model instance}``.
    """
    from scanpipe.models import (
        Advisory,
        AdvisoryAlias,
        AdvisoryReference,
        AdvisorySeverity,
        AdvisoryWeakness,
    )

    persisted = {}

    for avid, parsed in advisories_map.items():
        advisory_obj, _ = Advisory.objects.update_or_create(
            advisory_id=avid,
            defaults={
                "summary": parsed.get("summary", ""),
                "url": parsed.get("url", ""),
                "exploitability": parsed.get("exploitability"),
                "weighted_severity": parsed.get("weighted_severity"),
                "risk_score": parsed.get("risk_score"),
            },
        )

        AdvisoryAlias.objects.bulk_create(
            [
                AdvisoryAlias(advisory=advisory_obj, alias=alias)
                for alias in parsed.get("aliases", [])
                if alias
            ],
            ignore_conflicts=True,
        )

        AdvisorySeverity.objects.bulk_create(
            [
                AdvisorySeverity(
                    advisory=advisory_obj,
                    url=s.get("url", ""),
                    value=s.get("value", ""),
                    scoring_system=s.get("scoring_system", ""),
                    scoring_elements=s.get("scoring_elements", ""),
                )
                for s in parsed.get("severities", [])
            ],
            ignore_conflicts=True,
        )

        AdvisoryReference.objects.bulk_create(
            [
                AdvisoryReference(
                    advisory=advisory_obj,
                    url=r.get("url", ""),
                    reference_type=r.get("reference_type", ""),
                    reference_id=r.get("reference_id", ""),
                )
                for r in parsed.get("references", [])
            ],
            ignore_conflicts=True,
        )

        AdvisoryWeakness.objects.bulk_create(
            [
                AdvisoryWeakness(
                    advisory=advisory_obj,
                    cwe_id=w.get("cwe_id", ""),
                    name=w.get("name", ""),
                    description=w.get("description", ""),
                )
                for w in parsed.get("weaknesses", [])
                if w.get("cwe_id")
            ],
            ignore_conflicts=True,
        )

        persisted[avid] = advisory_obj

    return persisted


def _link_packages_to_advisories(packages_map, purl_to_package, advisory_objects):
    """
    Create AffectedByAdvisory junction records linking DiscoveredPackage
    instances to Advisory instances.

    Returns the count of affected (package, advisory) links created.
    """
    from scanpipe.models import AffectedByAdvisory

    link_records = []

    for purl, pkg_data in packages_map.items():
        pkg_obj = purl_to_package.get(purl)
        if not pkg_obj:
            continue

        for entry in pkg_data.get("affected_by", []):
            avid = entry.get("advisory_id")
            advisory_obj = advisory_objects.get(avid)
            if not advisory_obj:
                continue

            fixed_purls = entry.get("fixed_by_packages", [])
            link_records.append(
                AffectedByAdvisory(
                    advisory=advisory_obj,
                    discovered_package=pkg_obj,
                    role="affected",
                    fixed_by_purl=fixed_purls[0] if fixed_purls else "",
                )
            )

        for fixing_avid in pkg_data.get("fixing", []):
            advisory_obj = advisory_objects.get(fixing_avid)
            if not advisory_obj:
                continue
            link_records.append(
                AffectedByAdvisory(
                    advisory=advisory_obj,
                    discovered_package=pkg_obj,
                    role="fixing",
                )
            )

    if link_records:
        AffectedByAdvisory.objects.bulk_create(link_records, ignore_conflicts=True)

    return sum(1 for r in link_records if r.role == "affected")


# ---------------------------------------------------------------------------
# Filtering
# ---------------------------------------------------------------------------


def filter_advisories(affected_entries, ignore_set):
    """Filter out advisory entries whose advisory_id or any alias is in ignore_set."""
    if not ignore_set:
        return affected_entries
    return [
        entry
        for entry in affected_entries
        if entry.get("advisory_id") not in ignore_set
    ]


# ---------------------------------------------------------------------------
# Public orchestrator
# ---------------------------------------------------------------------------


def fetch_advisories(
    packages, chunk_size=None, logger=logger.info, ignore_set=None
):
    """
    Fetch advisory data from VulnerableCode for each provided ``packages``.

    PURLs are batched per ``chunk_size`` (default VULNERABLECODE_BATCH_SIZE).
    Each batch is processed independently so committed data survives partial
    failures in subsequent batches.
    """
    chunk_size = chunk_size or VULNERABLECODE_BATCH_SIZE
    purls = get_purls(packages)
    if not purls:
        return

    purl_to_package = {pkg.package_url: pkg for pkg in packages if pkg.package_url}

    total_advisories = 0
    total_affected = 0
    failed_batches = 0

    for batch_num, purl_batch in enumerate(chunked(purls, chunk_size), start=1):
        response = bulk_lookup_advisories(purl_batch)
        if not response:
            failed_batches += 1
            logger(
                f"Batch {batch_num} failed ({len(purl_batch)} PURLs). "
                f"Continuing with next batch."
            )
            continue

        advisories_map, packages_map = parse_v2_response(response)

        if ignore_set:
            for purl in packages_map:
                packages_map[purl]["affected_by"] = filter_advisories(
                    packages_map[purl].get("affected_by", []),
                    ignore_set,
                )

        with transaction.atomic():
            advisory_objects = _upsert_advisories(advisories_map)
            affected_count = _link_packages_to_advisories(
                packages_map, purl_to_package, advisory_objects
            )

        total_advisories += len(advisories_map)
        total_affected += affected_count

    parts = [
        f"Found {total_advisories} advisories affecting {total_affected} packages."
    ]
    if failed_batches:
        parts.append(f"{failed_batches} batch(es) failed.")
    logger(" ".join(parts))
