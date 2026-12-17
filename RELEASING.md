# Releasing

Every crate shares one version, and a release is a pushed tag: the
[Release workflow](.github/workflows/release.yml) builds the binaries,
publishes a GitHub Release with them, and publishes `batonlabs-stun` and
`batonlabs-turn` to crates.io.

## Cutting a release

1. Bump the version in the root `Cargo.toml`: `version` under
   `[workspace.package]`, and the `=X.Y.Z` of `stun` and `turn` under
   `[workspace.dependencies]`. Run `cargo check` to update `Cargo.lock`.
   Until 1.0, a release that breaks the libraries' API or the server's
   flags or config bumps the minor version.
2. Commit it as "Release vX.Y.Z", push to `main`, and wait for CI.
3. Tag it with the release notes as the tag's message, and push the tag:

   ```sh
   git tag -a vX.Y.Z    # the editor opens: the notes, in Markdown
   git push origin vX.Y.Z
   ```

   The notes become the GitHub Release's description, so write them for
   people deciding whether to upgrade: what's new, what changed, anything
   to do when upgrading.
4. Watch the Release workflow. It stops before building if the tag and
   `Cargo.toml` disagree. Otherwise it builds the binaries, creates the
   GitHub Release with them, and publishes the crates.

Make the tag from the command line, not on GitHub: its web interface
only makes tags through "Draft a new release", which creates the
release itself, so the workflow's own would fail, and the tag would
have no message for the notes.

If a step fails after the GitHub Release exists, fix the cause and rerun
the failed jobs. Publishing skips crates already on crates.io.

## What a release contains

| Archive | Runs on |
|---|---|
| `turn-server-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` | x86_64 Linux with glibc 2.35 or later: Ubuntu 22.04+, Debian 12+, Amazon Linux 2023, Fedora |
| `turn-server-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz` | The same on ARM (Graviton, Ampere) |
| `turn-server-vX.Y.Z-*-unknown-linux-musl.tar.gz` | Any Linux, static: Alpine, older distributions, `scratch` containers. About 20% slower per core flat out than the glibc build |

Each archive holds the binary, the README, DEPLOYMENT.md, the example
config and the licenses. `SHA256SUMS` lists their checksums, and each
has a build provenance attestation:

```sh
gh attestation verify turn-server-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz --repo batonlabs/turn
```

The same tag also publishes the image `batonlabs/turn` (Docker Hub) and
`ghcr.io/batonlabs/turn`, for `linux/amd64` and `linux/arm64`, tagged
`X.Y.Z`, `X.Y` and `latest`. It holds only the musl binary from the
archives above (see [`docker/Dockerfile`](docker/Dockerfile)), with
provenance and an SBOM attached.

## One-time setup

crates.io publishes from the workflow through trusted publishing, with
no stored token, but only for crates that already exist. Before the
first release:

1. Publish both crates once by hand, with an API token from crates.io:
   `cargo publish --locked -p batonlabs-stun -p batonlabs-turn`.
2. On crates.io, for each crate, under Settings → Trusted Publishing,
   add GitHub: owner `batonlabs`, repository `turn`, workflow
   `release.yml`, environment `release`.
3. In this repository's settings, create the environment `release`.
   Requiring a reviewer there makes every crates.io publish wait for
   approval.
4. For the image: on Docker Hub, create the repository `batonlabs/turn`
   and an access token with Read & Write on it, then store the token in
   the `release` environment:
   `gh secret set DOCKERHUB_TOKEN --env release -R batonlabs/turn`.
   ghcr.io needs nothing: the workflow's own token can push there. After
   the first push, make the ghcr.io package public in its settings.
