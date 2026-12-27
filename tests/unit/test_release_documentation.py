"""Contracts for v0.1.6 release and installation guidance."""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).parents[2]
INSTALL = ROOT / "docs" / "runbooks" / "install-upgrade-uninstall.md"
RELEASE = ROOT / "docs" / "releases" / "github-native-release.md"
READINESS = ROOT / "docs" / "releases" / "current-release-readiness.md"
NOTES = ROOT / "docs" / "releases" / "v0.1.6.md"
README = ROOT / "README.md"
CHECKLIST = ROOT / "docs" / "releases" / "release-checklist.md"
COMPATIBILITY = ROOT / "docs" / "releases" / "compatibility.md"
MATRIX = ROOT / "docs" / "releases" / "requirements-evidence-matrix.md"
OWNERSHIP = ROOT / "docs" / "releases" / "release-ownership.md"
MVP_SUMMARY = ROOT / "docs" / "releases" / "mvp-013.md"
MANIFEST_GUIDE = ROOT / "docs" / "releases" / "release-manifest.md"
OPERATOR_GUIDE = ROOT / "docs" / "guides" / "operator.md"
OPERATOR_DRILL = ROOT / "docs" / "runbooks" / "operator-acceptance-drill.md"
RETENTION = ROOT / "docs" / "runbooks" / "retention-and-decommission.md"
PRODUCT_THREAT_MODEL = ROOT / "docs" / "security" / "product-threat-model.md"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
HISTORICAL_REPAIR = ROOT / ".github" / "workflows" / "release-metadata-repair.yml"
V012_NOTES = ROOT / "docs" / "releases" / "v0.1.2.md"
V013_NOTES = ROOT / "docs" / "releases" / "v0.1.3.md"
V014_NOTES = ROOT / "docs" / "releases" / "v0.1.4.md"


def test_candidate_workflow_keeps_published_v016_install_guidance() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    for document in (INSTALL, RELEASE, READINESS, NOTES):
        text = document.read_text(encoding="utf-8")
        assert "v0.1.6" in text
    assert "ANVA_VERSION: 0.1.8" in workflow
    assert "default: v0.1.8" in workflow
    assert "group: release-v0.1.8" in workflow
    assert "ANVA_SOURCE_VERSION=0.1.6" in INSTALL.read_text(encoding="utf-8")
    assert "anva-install-0.1.6.tar.gz" in INSTALL.read_text(encoding="utf-8")


def test_published_v016_records_are_current_and_prepare_v018_fix_forward() -> None:
    source = "e89b06aed8207cc32eee0eeebde4a2731f0c0203"
    image = (
        "ghcr.io/rishavt/anva@sha256:"
        "916ea866ac290af35b5e97a6bd875fb365b832cb171284cf701a128b5ea524fb"
    )
    required = (source, image, "33781714974", "33910747236")
    for document in (NOTES, READINESS, CHECKLIST, MATRIX, MVP_SUMMARY):
        text = document.read_text(encoding="utf-8")
        for value in required:
            assert value in text, f"{document.name} is missing {value}"
    for document in (README, NOTES, READINESS, CHECKLIST, COMPATIBILITY):
        text = document.read_text(encoding="utf-8")
        assert "v0.1.7" in text, f"{document.name} lacks the unpublished v0.1.7 record"
    for document in (README, READINESS, CHECKLIST, COMPATIBILITY, MATRIX, MVP_SUMMARY):
        text = " ".join(document.read_text(encoding="utf-8").split())
        assert "v0.1.8" in text, f"{document.name} lacks the fix-forward version"
        assert "`v0.1.7` is the next" not in text
        assert "tagged but never published" in text
    assert "12 public assets" in NOTES.read_text(encoding="utf-8")


def test_active_v016_records_do_not_claim_published_or_closed_gates_are_pending() -> None:
    forbidden_by_document = {
        README: (
            "Published `v0.1.5` remains the immutable predecessor",
            "its still-open human gates",
        ),
        NOTES: ("Status: release preparation", "No `v0.1.6` tag"),
        READINESS: ("is in release preparation", "Human acceptance #44 | Still separate"),
        COMPATIBILITY: ("human gates #43 and #44 remain open",),
        CHECKLIST: (
            "Human gates #43/#44 remain open",
            "Human completion remains blocked on #43 and #44",
        ),
        MATRIX: ("#43/#44 human gates", "#42, #44, and umbrella #13 remain open"),
        OWNERSHIP: ("does not claim a completed operator exercise",),
        MVP_SUMMARY: ("human acceptance gates #43 and #44 remain open",),
        OPERATOR_GUIDE: ("still-open human exercise in #44",),
        OPERATOR_DRILL: (
            "The next eligible target is v0.1.6, which is not yet published",
            "The v0.1.6 release must contain",
        ),
        RETENTION: ("Manual interruption/recovery and human acceptance remain open",),
        PRODUCT_THREAT_MODEL: (
            "MVP-013 release candidate",
            "approved exact 13-CVE/16-tuple",
            "Exact-commit revalidation is pending",
            "interruption and recovery evidence remain open",
        ),
    }
    for document, forbidden_values in forbidden_by_document.items():
        text = document.read_text(encoding="utf-8")
        for value in forbidden_values:
            assert value not in text, f"{document.name} retains stale claim: {value}"


def test_active_docs_use_the_exact_published_risk_and_source_scan_facts() -> None:
    risk_fact = "14-unique-cve/18-high-or-critical-tuple"
    for document in (CHECKLIST, PRODUCT_THREAT_MODEL):
        normalized = "-".join(document.read_text(encoding="utf-8").lower().split())
        assert risk_fact in normalized, f"{document.name} lacks the exact v0.1.6 risk set"
        assert "13-cve/16-tuple" not in normalized

    ownership = " ".join(OWNERSHIP.read_text(encoding="utf-8").split()).lower()
    assert "14 unique cves across 18 high-or-critical package tuples" in ownership
    assert "13-cve/16-tuple" not in ownership

    compatibility = " ".join(COMPATIBILITY.read_text(encoding="utf-8").split())
    assert "three MEDIUM and eight LOW Django vulnerability findings" in compatibility
    assert "one medium and three low" not in compatibility.lower()
    assert "not part of the separately approved" in compatibility

    lines = COMPATIBILITY.read_text(encoding="utf-8").splitlines()
    table_start = lines.index("| Component | Candidate boundary | Evidence status |")
    table_end = lines.index("", table_start)
    table = lines[table_start:table_end]
    assert all(line.startswith("|") and line.endswith("|") for line in table)
    assert any(line.startswith("| Other browsers |") for line in table)


def test_release_ownership_uses_published_v016_decision_not_tracked_v010_exception() -> None:
    ownership = " ".join(OWNERSHIP.read_text(encoding="utf-8").split())
    assert "releases/download/v0.1.6/vulnerability-risk-acceptance.json" in ownership
    assert "14 unique CVEs across 18 HIGH-or-CRITICAL package tuples" in ownership
    assert (
        "tracked v0.1.0 exception and all older release approvals are historical only" in ownership
    )


def test_completed_operator_and_lifecycle_docs_preserve_future_release_gates() -> None:
    operator = " ".join(OPERATOR_GUIDE.read_text(encoding="utf-8").split())
    drill = " ".join(OPERATOR_DRILL.read_text(encoding="utf-8").split())
    drill_lower = drill.lower()
    retention = " ".join(RETENTION.read_text(encoding="utf-8").split())
    threat_model = " ".join(PRODUCT_THREAT_MODEL.read_text(encoding="utf-8").split())

    assert "separate human exercise in #44 are complete" in operator
    for value in (
        "now-complete issue #44",
        "operator-signoff run `33910747236`",
        "completed v0.1.6 record is externally anchored and final rather than pending",
        "no future operator exercise may begin during release preparation",
    ):
        assert value in drill_lower
    assert "synthetic interruption/recovery exercise passed" in retention
    assert "remains explicitly deferred to issue #38" in retention
    assert "published v0.1.6" in threat_model
    assert "Persistent telemetry pipeline controls remain post-MVP issue #39" in threat_model


def test_published_docs_explain_build_stage_publication_status_semantics() -> None:
    manifest = MANIFEST_GUIDE.read_text(encoding="utf-8")
    notes = NOTES.read_text(encoding="utf-8")
    assert "generated_unpublished" in manifest
    assert "build-stage" in manifest
    assert "does not mean that v0.1.6 remained unpublished" in manifest
    assert "generated_unpublished" in notes
    assert "build-stage" in notes


def test_runtime_build_and_compose_defaults_agree_on_v018() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == "0.1.8"
    assert '__version__ = "0.1.8"' in (ROOT / "src/anva/__init__.py").read_text()
    assert "ANVA_VERSION ?= 0.1.8" in (ROOT / "Makefile").read_text()
    assert "cp docs/releases/v0.1.8.md /release/RELEASE_NOTES.md" in (ROOT / "Makefile").read_text()
    assert "ARG ANVA_VERSION=0.1.8" in (ROOT / "Dockerfile").read_text()
    for name in ("compose.yaml", "compose.acceptance.yaml", "compose.acceptance.case.yaml"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "ANVA_VERSION:-0.1.0" not in text
        assert "ANVA_VERSION:-0.1.7" not in text
        assert "ANVA_VERSION:-0.1.8" in text


def test_v018_candidate_records_are_pending_and_do_not_replay_old_approval() -> None:
    notes = (ROOT / "docs/releases/v0.1.8.md").read_text()
    checklist = (ROOT / "docs/releases/v0.1.8-checklist.md").read_text()
    procedure = (ROOT / "docs/releases/github-native-v0.1.8.md").read_text()
    assert "candidate preparation" in notes
    assert "pending" in notes
    assert "No v0.1.6 risk decision or approval authorizes v0.1.8" in notes
    assert "nothing from the failed v0.1.7 run may be replayed" in " ".join(notes.split())
    for change in (
        "python:3.12-alpine",
        "cgr.dev/chainguard/minio",
        "cgr.dev/chainguard/minio-client",
        "#179",
        "#178",
        "Django 5.2.13 to 5.2.20",
    ):
        assert change in " ".join(notes.split())
    assert "- [x]" not in checklist
    assert "all 31 committed public acceptance cases" in checklist
    assert "context-free manual assurance review" in checklist
    assert '-f tag=v0.1.8 -f source_commit="$ANVA_SOURCE_COMMIT"' in procedure
    assert "consumer install guidance continues" in procedure
    assert "published v0.1.6" in procedure


def test_v017_records_are_retained_as_tagged_but_unpublished_history() -> None:
    source = "d84432b62b5c7d1390c1b186c0b54e67350fb088"
    notes = " ".join((ROOT / "docs/releases/v0.1.7.md").read_text().split())
    checklist = " ".join((ROOT / "docs/releases/v0.1.7-checklist.md").read_text().split())
    procedure = " ".join((ROOT / "docs/releases/github-native-v0.1.7.md").read_text().split())
    readiness = " ".join(READINESS.read_text(encoding="utf-8").split())
    assert notes.startswith("# Anva v0.1.7 — tagged, unpublished")
    for text in (notes, checklist, readiness):
        assert source in text
    for text in (notes, checklist, procedure, readiness):
        assert "tagged but never published" in text
    assert "34689314723" in notes
    assert "34689314723" in readiness
    assert "No v0.1.7 GitHub Release exists" in notes
    assert "No v0.1.6 risk decision or approval authorizes v0.1.7" in notes
    assert "- [x]" not in checklist
    assert "v0.1.8-checklist.md" in checklist
    assert "github-native-v0.1.8.md" in procedure


def test_release_docs_require_separate_exact_source_and_human_risk_approval() -> None:
    release = " ".join(RELEASE.read_text(encoding="utf-8").split())
    readiness = " ".join(READINESS.read_text(encoding="utf-8").split())
    notes = " ".join(NOTES.read_text(encoding="utf-8").split())
    assert "requires the full lowercase candidate commit" in release
    assert '-f tag=v0.1.6 -f source_commit="$ANVA_SOURCE_COMMIT"' in release
    assert (
        "successful v0.1.5 approval and its associated evidence authorize only the "
        "immutable v0.1.5 release; they cannot be replayed or used to authorize v0.1.6" in release
    )
    assert (
        "v0.1.0 approval remains older historical evidence and likewise cannot "
        "authorize v0.1.6" in release
    )
    assert "explicit RishavT decision" in readiness
    assert "v0.1.0 vulnerability exception is historical evidence" in notes
    assert "protected `release` environment" in release


def test_release_rollback_uses_exact_verified_v015_predecessor() -> None:
    release = " ".join(RELEASE.read_text(encoding="utf-8").split())
    assert "rollback predecessor is the verified v0.1.5 image" in release
    assert (
        "ghcr.io/rishavt/anva@sha256:"
        "19488230c6f7900cda33bd11adc7f1ad824d23b77ee87fd65ac883cd0dacc725" in release
    )
    assert "previous verified v0.1.0 digest" not in release


def test_install_guidance_verifies_download_attestation_digest_and_no_build() -> None:
    install = INSTALL.read_text(encoding="utf-8")
    for contract in (
        "gh release download v0.1.6",
        "sha256sum --check SHA256SUMS",
        'gh attestation verify "$artifact"',
        "ANVA_SOURCE_PREDICATE_TYPE=https://github.com/RishavT/anva/attestations/source/v1",
        'gh attestation verify "oci://${ANVA_RELEASE_IMAGE}"',
        'docker pull "${ANVA_RELEASE_IMAGE}"',
        "docker compose up --no-build --wait",
        "export ANVA_VERSION=0.1.6",
    ):
        assert contract in install


def test_v010_metadata_repair_remains_historically_pinned() -> None:
    repair = HISTORICAL_REPAIR.read_text(encoding="utf-8")
    assert "Repair v0.1.0 release metadata" in repair
    assert "ANVA_RELEASE_TAG: v0.1.0" in repair
    assert "group: release-v0.1.0" in repair
    assert "v0.1.6" not in repair


def test_v012_history_distinguishes_build_approval_from_release_approval() -> None:
    readiness = " ".join(READINESS.read_text(encoding="utf-8").split())
    historical = " ".join(V012_NOTES.read_text(encoding="utf-8").split())
    for document in (readiness, historical):
        assert "33703772407" in document
        assert "exactly one RishavT `Build and attest` environment approval" in document
        assert "no generated or attested risk decision" in document
        assert "no publish/verify approval" in document
    assert "cancelled with zero approvals" in readiness
    assert "Both attempts were aborted with zero approvals" not in readiness


def test_v013_history_records_failed_decision_readback_without_publication() -> None:
    readiness = " ".join(READINESS.read_text(encoding="utf-8").split())
    historical = " ".join(V013_NOTES.read_text(encoding="utf-8").split())
    for document in (readiness, historical):
        assert "33713418248" in document
        assert "exactly one RishavT `Build and attest` environment approval" in document
        assert "decision-attestation" in document
        assert "zero Publish or Verify approvals" in document
        assert "No v0.1.3 GHCR image or GitHub Release" in document


def test_v014_history_records_successful_readback_and_failed_registry_copy() -> None:
    readiness = " ".join(READINESS.read_text(encoding="utf-8").split())
    historical = " ".join(V014_NOTES.read_text(encoding="utf-8").split())
    for document in (readiness, historical):
        assert "33718942806" in document
        assert "exactly one RishavT `Build and attest` environment approval" in document
        assert "passed" in document and "attestation readback" in document
        assert "mode-0600 auth bind" in document
        assert "zero Publish or Verify approvals" in document
        assert "No v0.1.4 GHCR image or GitHub Release" in document
