# VulnerableCode v3 API Integration PoC

This repository contains a Proof of Concept (PoC) for integrating the [ScanCode.io](https://github.com/aboutcode-org/scancode.io) application with the **VulnerableCode v3 API**. This PoC was developed to demonstrate a proposed architecture for fetching, normalizing, and storing security advisories using relational models rather than flat JSON structures.

## Overview

The VulnerableCode v3 API introduces a separated schema for `packages` and `advisories`. This PoC contains the structural implementations to ingest this new schema, handle rate-limiting, and persist the data in normalized relational Django models to enable richer querying and analysis.

## Key Components

- **`poc_vulnerablecode_pipe.py`**: The core data pipeline logic. Includes:
  - Robust transport layer with exponential backoffs and retry logic for rate limits (429) and transient network failures.
  - Parsing layer designed to safely unpack the two-part v3 bulk lookup response (`advisories_by_id` and `packages`).
  - Storage layer providing `_upsert_advisories` and `_link_packages_to_advisories` to persist data into relational Django models inside an atomic transaction.
- **`poc_models_advisory.py`**: The proposed Django models schema mapping.
  - Replaces nested JSON structures with explicit `Advisory`, `AdvisoryAlias`, `AdvisorySeverity`, `AdvisoryReference`, and `AdvisoryWeakness` tables for cleaner database-level interaction.
  - Implements the `AffectedByAdvisory` junction table to map `DiscoveredPackage` elements to the normalized advisories.
- **`poc_find_vulnerabilities_pipeline.py`**: The orchestrator.
  - A ScanPipe `Pipeline` class implementation that triggers the vulnerability fetching for discovered project packages and pinned dependencies.
- **`poc_test_vulnerablecode.py`**: Comprehensive test suite.
  - Includes tests for transport (rate limiting, retries, mocked network exceptions).
  - Parser layer tests with complex mocked `bulk_lookup_advisories` fixture payloads.
  - End-to-end integration and orchestration tests ensuring idempotency and robustness. 

## Context & Purpose

This implementation is intended to demonstrate a cleaner, atomic, and more robust approach to importing VulnerableCode data into ScanCode.io. By migrating from monolithic JSON fields to a normalized structure, users and developers can more easily perform complex queries on aliases (CVE/GHSA), severities (CVSS), and exploitability mappings directly within the database. 

## License

SPDX-License-Identifier: Apache-2.0

Derived from and built for the [AboutCode / ScanCode.io](https://github.com/aboutcode-org/scancode.io) project.
