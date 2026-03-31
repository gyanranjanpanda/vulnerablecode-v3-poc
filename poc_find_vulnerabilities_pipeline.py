# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.
#
# ScanCode.io is a free software code scanning tool from nexB Inc. and others.
# Visit https://github.com/aboutcode-org/scancode.io for support and download.

from scanpipe.pipelines import Pipeline
from scanpipe.pipes import vulnerablecode


class FindVulnerabilities(Pipeline):
    """
    Find vulnerabilities for packages and dependencies using the
    VulnerableCode advisory-based API (v3).

    Advisory data is stored in normalized relational models and linked
    to each affected DiscoveredPackage and DiscoveredDependency.
    """

    download_inputs = False
    is_addon = True
    results_url = "/project/{slug}/packages/?is_vulnerable=yes"

    @classmethod
    def steps(cls):
        return (
            cls.check_vulnerablecode_service_availability,
            cls.lookup_packages_vulnerabilities,
            cls.lookup_dependencies_vulnerabilities,
        )

    def check_vulnerablecode_service_availability(self):
        """Check if the VulnerableCode service is configured and available."""
        if not vulnerablecode.is_configured():
            raise Exception("VulnerableCode is not configured.")
        if not vulnerablecode.is_available():
            raise Exception("VulnerableCode is not available.")

    def lookup_packages_vulnerabilities(self):
        """Fetch advisory data for each of the project's discovered packages."""
        packages = self.project.discoveredpackages.all()
        vulnerablecode.fetch_advisories(
            packages=packages,
            ignore_set=self.project.ignored_vulnerabilities_set,
            logger=self.log,
        )

    def lookup_dependencies_vulnerabilities(self):
        """Fetch advisory data for each of the project's pinned dependencies."""
        dependencies = self.project.discovereddependencies.filter(is_pinned=True)
        vulnerablecode.fetch_advisories(
            packages=dependencies,
            ignore_set=self.project.ignored_vulnerabilities_set,
            logger=self.log,
        )
