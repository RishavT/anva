# Install, upgrade, rollback, and uninstall

This runbook covers the GitHub-native `v0.1.8` installation path and the
source-checkout fallback. The commands become usable only after the protected
release workflow publishes and verifies the exact tag, assets, attestations,
immutable GHCR image, and install lifecycle. For v0.1.8 that publication
completed in run `52105632795`. The published image is
`ghcr.io/rishavt/anva@sha256:1d9fb3651f88432edb847d747a51840b99026a1e20a46505d7f428e1757ae30d`
and the install bundle `anva-install-0.1.8.tar.gz` has SHA-256
`988a8f93112ceb63d6817f5be46bef0dc6a33e7554012ee23ef22736769d2d57`; the commands
below derive and verify both rather than trusting this text.

Published v0.1.6 (publication run `33781714974`, operator-signoff run
`33910747236`) is the rollback predecessor. Its human operator signoff covers
v0.1.6 only; no v0.1.8 operator-signoff run exists. `v0.1.7` was tagged but never
published and cannot be installed.

## GitHub-native v0.1.8 installation

Install Docker Engine with the Compose v2 plugin, GitHub CLI, `jq`, and standard
`sha256sum` and `tar` utilities. Public release asset download and checksum
validation do not require GitHub authentication. GitHub attestation lookup does,
so authenticate `gh` (for example, with `gh auth login` or a scoped `GH_TOKEN`)
before verifying standard build-provenance for every downloaded asset:

```sh
gh release download v0.1.8 --repo rishavt/anva --dir anva-v0.1.8
(cd anva-v0.1.8 && sha256sum --check SHA256SUMS)
for artifact in anva-v0.1.8/*; do
  gh attestation verify "$artifact" --repo rishavt/anva
done
```

Standard SLSA provenance identifies the reviewed workflow-dispatch revision on
`main`. Product source is independently authoritative only after the
supplemental predicate's GitHub signature, signer workflow, subject digest, and
exact tag, commit, and release-version fields all verify:

```sh
ANVA_SOURCE_COMMIT="$(jq -er '.source_commit' anva-v0.1.8/release-manifest.json)"
ANVA_SOURCE_TAG=v0.1.8
ANVA_SOURCE_VERSION=0.1.8
ANVA_SOURCE_PREDICATE_TYPE=https://github.com/RishavT/anva/attestations/source/v1
verify_source_binding() {
  gh attestation verify "$1" --repo rishavt/anva \
    --predicate-type "$ANVA_SOURCE_PREDICATE_TYPE" \
    --signer-workflow RishavT/anva/.github/workflows/release.yml \
    --format json | jq -e \
      --arg commit "$ANVA_SOURCE_COMMIT" \
      --arg ref "refs/tags/$ANVA_SOURCE_TAG" \
      --arg repository "https://github.com/RishavT/anva" \
      --arg tag "$ANVA_SOURCE_TAG" \
      --arg version "$ANVA_SOURCE_VERSION" \
      'map(select(.verificationResult.statement.predicate["sourceCommit"] == $commit)
        | select(.verificationResult.statement.predicate["sourceRef"] == $ref)
        | select(.verificationResult.statement.predicate["sourceRepository"] == $repository)
        | select(.verificationResult.statement.predicate["sourceTag"] == $tag)
        | select(.verificationResult.statement.predicate["version"] == $version))
        | length > 0'
}
for artifact in anva-v0.1.8/*; do
  verify_source_binding "$artifact"
done
```

The attested `release-manifest.json` records the immutable GHCR reference. Read
and validate that reference, verify the OCI attestation, pull by digest, and tag
that verified local image with the version reference expected by the shipped
Compose file:

```sh
ANVA_RELEASE_IMAGE="$(jq -er \
  '.image.reference | select(test("^ghcr\\.io/rishavt/anva@sha256:[0-9a-f]{64}$"))' \
  anva-v0.1.8/release-manifest.json)"
export ANVA_RELEASE_IMAGE
gh attestation verify "oci://${ANVA_RELEASE_IMAGE}" --repo rishavt/anva
verify_source_binding "oci://${ANVA_RELEASE_IMAGE}"
docker pull "${ANVA_RELEASE_IMAGE}"
docker tag "${ANVA_RELEASE_IMAGE}" ghcr.io/rishavt/anva:0.1.8
```

Extract the already verified install bundle, make local configuration explicit,
and start without allowing a source rebuild to replace the verified image:

```sh
mkdir anva-install
tar -xzf anva-v0.1.8/anva-install-0.1.8.tar.gz -C anva-install
cd anva-install/anva-0.1.8
cp .env.example .env
# Replace local-only credentials before any non-development deployment.
export ANVA_IMAGE_REPOSITORY=ghcr.io/rishavt/anva
export ANVA_VERSION=0.1.8
docker compose config --quiet
docker compose up --no-build --wait
```

Run `docker compose --profile demo run --rm --no-deps demo` only when synthetic
demo data is wanted. The one-shot command prints a newly issued repository token
only to the invoking terminal; do not redirect, transcribe, or expose it.

Keep `ANVA_IMAGE_REPOSITORY` and `ANVA_VERSION` set for later lifecycle commands
from this bundle. Record `ANVA_RELEASE_IMAGE` as the installed immutable identity;
the local version tag exists only so the shipped Compose contract can select the
already verified digest-pulled image.

## Source-checkout fallback

From the repository root, install the current checkout, wait for dependencies,
run migrations, start the application, and idempotently seed the synthetic demo:

```sh
cp .env.example .env
# Replace local-only credentials before any non-development deployment.
make install-demo
```

Use `compose.expose.yaml` only when host exposure is intentional. Use
`compose.acceptance.yaml` only with a pinned, public-only corpus as described in the
[acceptance runbook](acceptance-corpus.md); never mount an exporter checkout or held controls.
The source Compose file builds a wheel-installed runtime image from local source,
uses digest-pinned base/dependency images, and applies read-only filesystems,
dropped capabilities, no-new-privileges, and bounded writable mounts to Anva
application containers. Do not generalize those controls to every third-party
database or object-storage container in the topology. This path builds the
current checkout locally; it is not the digest-addressed release installation
above.

An exact replay of `make install-demo` returns an `already_exists` demo result
rather than creating a second tenant. The one-shot demo runs attached with
`run --rm` and Docker logging disabled, so the newly issued repository token is
shown only in the invoking terminal and no demo container is retained. Do not
redirect, transcribe, or expose that output. Use `make up` when demo data is not
wanted.

`compose.release.yaml` supplies local builder and scanner services for
`make release-artifacts`; it is not a deployment overlay. Do not present the
source workflow above as a published-image install.

## Production configuration checklist

Do not treat sample credentials as a production configuration. Before starting
a production project:

1. Set `ANVA_ENV=production` and `ANVA_DEBUG=false`; startup rejects the unsafe
   combination of production with debug enabled.
2. Set exact `ANVA_ALLOWED_HOSTS`, `ANVA_PUBLIC_BASE_URL`,
   `ANVA_MCP_PUBLIC_BASE_URL`, credential-free `ANVA_MCP_URL`, and
   `ANVA_MCP_ALLOWED_HOSTS` for the deployment boundary.
3. Deliver unique `ANVA_SECRET_KEY`, `ANVA_TOKEN_PEPPER`,
   `ANVA_BOOTSTRAP_SECRET`, database/object-store credentials, GitHub secrets
   when enabled, and a non-empty `ANVA_METRICS_TOKEN` out of band. Never reuse
   sample or application secrets as the metrics token.
4. Terminate TLS at a controlled reverse proxy, keep production HTTPS redirect
   and secure cookies enabled, and list only the proxy's exact IP addresses in
   `ANVA_TRUSTED_PROXY_IPS`. Forwarded client and protocol headers are accepted
   only when the immediate peer is in that list; do not trust an address range,
   hostname, or arbitrary internet client.
5. Keep PostgreSQL and object storage off public interfaces. Verify their
   credentials, bucket, and network reachability through readiness before
   admitting traffic.
6. Set `ANVA_REVISION` to the exact 40-character source commit used to build the
   image. The release manifest rejects an OCI revision label that differs from
   the clean source `HEAD`, including when untracked worktree files exist.
7. Resolve and review `docker compose config` (and the release overlay when
   used) with the intended environment. Treat any startup configuration
   validation failure as blocking; do not bypass it with development defaults.

The application has no Redis dependency in this release; PostgreSQL owns durable
coordination and cache records. Keep PostgreSQL and object storage off public
interfaces.

## Pre-upgrade checks

1. Record the running image digests and configuration revision.
2. Confirm readiness, storage reachability, free space, and recent backup
   restoration evidence.
3. Read the target release notes for schema, configuration, and compatibility
   changes.
4. Take a fresh database and object-store backup as one logical recovery point.
5. Stop if the backup manifest or checksums cannot be validated.

Use the implemented commands for the source-checkout boundary:

```sh
make backup
make backup-verify
make migrate
make up
```

The implemented `make backup` and `make restore` object operations target the
Compose-managed MinIO service. They are not an external S3 backup interface;
deployments using an external store need a separately reviewed and verified
paired database/object recovery procedure before upgrade.

For the current MVP-013 schema rehearsal, the project also provides:

```sh
make migration-rehearsal
```

That target first creates an activated paired backup, then requires
`REHEARSAL_PROJECT` to differ from the live project and refuses any rehearsal
project that already owns containers, volumes, or networks. It starts a guarded
disposable PostgreSQL project, restores the database dump there, migrates `core`
from `0020` back to `0019`, reapplies the head migration, and removes only that
disposable project's resources. It never reverses the live database.

The exact published lifecycle passed this disposable-clone behavior, removed
the clone resources, and left the live project at the current migration. This
is schema reversibility evidence, not proof of older-application compatibility.

After an upgrade, verify readiness, authentication, a representative repository
query, protected metrics access, object retrieval, and background processing.
Save the exact commit, image identity, commands, and output; do not infer success
from containers merely being started.

## Rollback

Application rollback is safe only when the previous application version is
compatible with the current schema. If release notes declare that compatibility,
restore the previous digest-pinned configuration and run `up -d --wait`.

Roll back only to a previously verified digest whose release notes declare
compatibility with the current schema. If no such release is available, or for
an incompatible or partially applied migration, stop all writers and restore
the database and object store from the same pre-upgrade recovery point. Do not
mix a new database snapshot with old object data, or the reverse. See
[Backup and restore](backup-and-restore.md).

For v0.1.8 the previously verified digest is published v0.1.6,
`ghcr.io/rishavt/anva@sha256:916ea866ac290af35b5e97a6bd875fb365b832cb171284cf701a128b5ea524fb`.
The v0.1.8 lifecycle lane exercised the upgrade from v0.1.6 and a paired
rollback. The [v0.1.8 notes](../releases/v0.1.8.md) treat object-storage
rollback to the older MinIO server as a paired database/object restore, not an
in-place downgrade.

## Uninstall while preserving data

For the current source installation:

```sh
make uninstall
```

This removes containers and networks while retaining named volumes. Record the
Compose project name because changing it can make preserved volumes appear
missing. Reinstall with the same project name and configuration to recover the
preserved data.

Removing a host-side MCP or skill registration is a separate client operation.
Anva provides safe skill installation and MCP configuration generation, but no
automated host uninstall command. Inspect and remove only the registration and
files belonging to the intended host/project; do not delete modified user
content.

## Clean uninstall (destructive)

Export and restore-test a backup first. Confirm the exact Compose project before
running:

```sh
make uninstall-clean
```

This deletes the selected Compose project's named volumes and is not recoverable
without an external backup. It does not prove that independently configured
external databases, object stores,
registry images, host client configuration, or exported backups were deleted;
remove those separately under their owners' retention policies.

For tests and drills, always supply and inspect an exact project name and use
`docker compose -p <exact-project> ... down --volumes --remove-orphans` (or the
matching Make target). Remove only explicitly identified Anva images and
task-owned cache directories afterward. Do not use engine-wide prune commands:
they can remove unrelated resources. The MVP-013 worktree exercise kept its
task-owned Docker footprint below 5 GB with exact-project cleanup, but Compose
does not enforce a global or per-project 5 GB quota.
