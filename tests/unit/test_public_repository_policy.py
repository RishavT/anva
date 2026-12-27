import hashlib
import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).parents[2]
ACTION_USE = re.compile(r"^\s*-?\s*uses:\s*[^#\s]+@([^\s#]+)", re.MULTILINE)
IMMUTABLE_SHA = re.compile(r"^[0-9a-f]{40}$")
LICENCE_SHA256 = "e1a738d6acda1f9912032b268ac8522fbc696ade40eda13bee6aa5344d50825d"
MARKDOWN_LINK = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def test_required_public_repository_policies_are_present() -> None:
    required = {
        "LICENSE",
        "NOTICE",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "SUPPORT.md",
        "docs/security/public-repository-policy.md",
        "docs/security/github-actions-trust-boundary.md",
        "docs/security/history-rewrite-plan.json",
    }
    assert not [path for path in sorted(required) if not (ROOT / path).is_file()]


def test_anva_licence_statements_agree_on_mitnc_1_1() -> None:
    licence = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert licence.startswith(
        "MIT + No Capture License (MITNC-1.1)\n"
        "SPDX-License-Identifier: LicenseRef-MITNC-1.1\n"
        "Source-Available License (Not OSI Open Source)\n"
        "\n"
        "Copyright (c) 2026 AI Soft Work\n"
    )
    assert hashlib.sha256(licence.encode("utf-8")).hexdigest() == LICENCE_SHA256
    assert "Proprietary" not in licence
    assert "All rights reserved" not in licence

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["license"] == "LicenseRef-MITNC-1.1"
    assert project["license-files"] == ["LICENSE"]
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert 'org.opencontainers.image.licenses="LicenseRef-MITNC-1.1"' in dockerfile
    assert "COPY pyproject.toml uv.lock README.md LICENSE ./" in dockerfile

    notice = " ".join((ROOT / "NOTICE").read_text(encoding="utf-8").split())
    assert "MIT + No Capture License (MITNC-1.1, SPDX identifier LicenseRef-MITNC-1.1)" in notice
    assert "not OSI open source" in notice
    assert "Release SBOMs are the authoritative inventory" in notice
    for name in ("NOTICE", "README.md", "CONTRIBUTING.md", "pyproject.toml", "Dockerfile"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "MITNC-1.1" in text, name
        assert "proprietary software" not in text.lower(), name
        assert "LicenseRef-Proprietary" not in text, name
        assert "All rights reserved" not in text, name
    policy = (ROOT / "docs/security/public-repository-policy.md").read_text(encoding="utf-8")
    assert "MITNC-1.1" in policy
    notes = " ".join((ROOT / "docs/releases/v0.1.8.md").read_text(encoding="utf-8").split())
    assert "from v0.1.8 onward" in notes
    assert "Earlier releases remain under their original terms" in notes


def test_all_github_actions_are_pinned_to_immutable_shas() -> None:
    workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    assert workflows
    uses = [
        (workflow, reference)
        for workflow in workflows
        for reference in ACTION_USE.findall(workflow.read_text(encoding="utf-8"))
    ]
    assert uses
    assert not [(path.name, ref) for path, ref in uses if not IMMUTABLE_SHA.fullmatch(ref)]


def test_history_decision_and_remote_ref_proposal_are_complete() -> None:
    plan = json.loads(
        (ROOT / "docs/security/history-rewrite-plan.json").read_text(encoding="utf-8")
    )
    assert plan["status"] == "OWNER_ACCEPTED_HISTORY_WITHOUT_REWRITE"
    assert plan["decision"]["rewrite_history"] is False
    assert plan["decision"]["rewrite_authorship"] is False
    assert plan["decision"]["credential_rotation_required"] is False
    assert plan["decision"]["potentially_real_credentials_found"] == 0
    assert plan["owner"]["organization"] == "AI Soft Work"
    inventory = plan["remote_inventory"]
    assert inventory["repository_visibility_at_inventory"] == "PRIVATE"
    assert inventory["tags"] == []
    assert len(inventory["refs"]) == 14
    assert plan["proposed_ref_actions"]["keep"] == ["refs/heads/main"]
    assert len(plan["proposed_ref_actions"]["delete_before_public"]) == 13
    assert plan["proposed_ref_actions"]["archive"] == []
    assert plan["mutation_performed_by_this_inventory"] is False
    assert plan["pre_visibility_requirements"]


def test_generated_private_artifacts_are_ignored() -> None:
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert ".worktrees/" in ignore
    assert "evidence/" in ignore
    for prohibited in ("raw-host-stdout.bin", "raw-host-stderr.bin", "run-record.json"):
        assert not list((ROOT / "docs" / "evidence").rglob(prohibited))


def test_local_markdown_links_resolve() -> None:
    missing: list[str] = []
    for document in sorted(ROOT.rglob("*.md")):
        relative_parts = document.relative_to(ROOT).parts
        if any(part.startswith(".") for part in relative_parts) or relative_parts[0] in {
            "backups",
            "build",
            "dist",
            "evidence",
            "release",
        }:
            continue
        for raw_target in MARKDOWN_LINK.findall(document.read_text(encoding="utf-8")):
            target = raw_target.strip("<>").split("#", 1)[0]
            if not target or "://" in target or target.startswith("mailto:"):
                continue
            resolved = (
                ROOT / target.lstrip("/") if target.startswith("/") else document.parent / target
            )
            try:
                repository_target = resolved.resolve().relative_to(ROOT.resolve())
            except ValueError:
                missing.append(f"{document.relative_to(ROOT)} -> {raw_target}")
                continue
            if (
                not repository_target.parts
                or repository_target.parts[0] == "evidence"
                or not resolved.resolve().exists()
            ):
                missing.append(f"{document.relative_to(ROOT)} -> {raw_target}")
    assert not missing
