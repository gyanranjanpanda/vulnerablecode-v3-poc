# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.
#
# Advisory models — additions to scanpipe/models.py
# These models store advisory data fetched from VulnerableCode's v3 API
# and normalize the flat JSON field into relational structure.


from django.db import models
from django.utils.translation import gettext_lazy as _


# ---------------------------------------------------------------------------
# Advisory storage models
# ---------------------------------------------------------------------------
# These are ADDITIVE — the existing VulnerabilityMixin and its JSONField
# (affected_by_vulnerabilities) remain untouched for backward compatibility.
# The advisory models provide normalized relational access to the same data.
# ---------------------------------------------------------------------------


class Advisory(UUIDPKModel):
    """Top-level advisory record, keyed by avid from VulnerableCode."""

    advisory_id = models.CharField(
        max_length=500,
        unique=True,
        db_index=True,
        help_text=_("Unique advisory identifier (avid) from VulnerableCode."),
    )
    summary = models.TextField(blank=True, default="")
    url = models.URLField(
        max_length=1024,
        blank=True,
        default="",
        help_text=_("Link to the advisory on the upstream source."),
    )
    exploitability = models.FloatField(null=True, blank=True)
    weighted_severity = models.FloatField(null=True, blank=True)
    risk_score = models.FloatField(null=True, blank=True)
    created_date = models.DateTimeField(auto_now_add=True)
    last_modified_date = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["advisory_id"]
        verbose_name_plural = "advisories"

    def __str__(self):
        return self.advisory_id

    @property
    def aliases_list(self):
        return list(self.aliases.values_list("alias", flat=True))

    @property
    def max_severity_value(self):
        severity = self.severities.exclude(value="").order_by("-value").first()
        return severity.value if severity else None


class AdvisoryAlias(UUIDPKModel):
    """CVE, GHSA, or other identifier associated with an advisory."""

    advisory = models.ForeignKey(
        Advisory,
        on_delete=models.CASCADE,
        related_name="aliases",
    )
    alias = models.CharField(max_length=200, db_index=True)

    class Meta:
        unique_together = [("advisory", "alias")]

    def __str__(self):
        return self.alias


class AdvisorySeverity(UUIDPKModel):
    """CVSS or other severity score for an advisory."""

    advisory = models.ForeignKey(
        Advisory,
        on_delete=models.CASCADE,
        related_name="severities",
    )
    url = models.URLField(max_length=1024, blank=True, default="")
    value = models.CharField(max_length=50, blank=True, default="")
    scoring_system = models.CharField(max_length=50, blank=True, default="")
    scoring_elements = models.CharField(max_length=200, blank=True, default="")

    class Meta:
        unique_together = [("advisory", "scoring_system", "value")]


class AdvisoryReference(UUIDPKModel):
    """External reference (NVD, GitHub, CERT, etc.) for an advisory."""

    advisory = models.ForeignKey(
        Advisory,
        on_delete=models.CASCADE,
        related_name="references",
    )
    url = models.URLField(max_length=1024, blank=True, default="")
    reference_type = models.CharField(max_length=50, blank=True, default="")
    reference_id = models.CharField(max_length=200, blank=True, default="")


class AdvisoryWeakness(UUIDPKModel):
    """CWE classification for an advisory."""

    advisory = models.ForeignKey(
        Advisory,
        on_delete=models.CASCADE,
        related_name="weaknesses",
    )
    cwe_id = models.CharField(max_length=20)
    name = models.CharField(max_length=200, blank=True, default="")
    description = models.TextField(blank=True, default="")

    class Meta:
        unique_together = [("advisory", "cwe_id")]

    def __str__(self):
        return self.cwe_id


class AffectedByAdvisory(UUIDPKModel):
    """Junction table linking DiscoveredPackage to Advisory."""

    ROLE_CHOICES = [
        ("affected", "Affected"),
        ("fixing", "Fixing"),
    ]

    advisory = models.ForeignKey(
        Advisory,
        on_delete=models.CASCADE,
        related_name="affected_packages",
    )
    discovered_package = models.ForeignKey(
        "DiscoveredPackage",
        on_delete=models.CASCADE,
        related_name="advisory_relations",
    )
    role = models.CharField(
        max_length=10,
        choices=ROLE_CHOICES,
        default="affected",
    )
    fixed_by_purl = models.CharField(
        max_length=500,
        blank=True,
        default="",
        help_text=_("PURL of the package version that fixes this advisory."),
    )

    class Meta:
        unique_together = [("advisory", "discovered_package", "role")]

    def __str__(self):
        return f"{self.discovered_package} -> {self.advisory} ({self.role})"
