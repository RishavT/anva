# GitHub-native v0.1.8 release

This is the v0.1.8 procedure and publication record. The release workflow targets
v0.1.8 and has published it; the workflow refuses to overwrite an existing release.
Item-by-item evidence is in the [release checklist](v0.1.8-checklist.md).

## Publication record

- Tag/source: `v0.1.8` / `8573d8d6bc487825be1da94cca862f513f08a7a7`.
- Protected run:
  [52105632795](https://github.com/RishavT/anva/actions/runs/52105632795). All four
  jobs succeeded: `Build exact risk proposal`, `Build and attest`, `Create GitHub
  Release`, `Verify published release`.
- Approvals: three protected `release` environment approvals by RishavT (before
  build, before publish, before verify).
- Release "Anva 0.1.8" published 2026-12-27T12:37:26Z, marked Latest, 12 public assets.
- Image:
  `ghcr.io/rishavt/anva@sha256:1d9fb3651f88432edb847d747a51840b99026a1e20a46505d7f428e1757ae30d`.
- The exact risk proposal listed zero vulnerabilities at every severity, so the
  published `vulnerability-risk-acceptance.json` accepts an empty list (decision
  expiry 2027-01-26).

## Procedure as used

The workflow implements the immutable identity, two-build reproducibility, fresh
scan/proposal, protected approval, attestation, publication and verification
sequence described in the [historical v0.1.6 procedure](github-native-release.md),
and ran it with the new tag and commit. No historical artifact, decision or approval was
reused, including anything produced by the
[failed v0.1.7 attempt](github-native-v0.1.7.md). The dispatch form was:

```sh
ANVA_SOURCE_COMMIT=<reviewed-full-40-character-commit>
gh workflow run release.yml --repo rishavt/anva --ref main \
  -f tag=v0.1.8 -f source_commit="$ANVA_SOURCE_COMMIT" \
  -f risk_expires_on=YYYY-MM-DD
```

The digest-bound v0.1.6 risk approval did not authorize these bytes. The protected
workflow's owner and approval checks were in force.

## After publication

Publication is verified, so consumer install guidance now points at v0.1.8; follow
the [install runbook](../runbooks/install-upgrade-uninstall.md). The v0.1.8
rollback predecessor is the verified published v0.1.6 image
`ghcr.io/rishavt/anva@sha256:916ea866ac290af35b5e97a6bd875fb365b832cb171284cf701a128b5ea524fb`;
establish schema compatibility or use paired restore. Never overwrite old releases.
`v0.1.7` was tagged but never published and is not a rollback target.
