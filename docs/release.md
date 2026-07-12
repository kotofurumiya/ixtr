# Release

A release has two steps. Both are manual GitHub Actions workflows.

1. `Bump Version` bumps the version and creates a tag.
2. `Release` builds binaries and publishes the release for that tag.

## 1. Bump the version

Go to the Actions tab. Run `Bump Version` (`.github/workflows/bump.yml`).

- version: enter the new version. Use `0.0.0` or `v0.0.0`.

This updates `Cargo.toml` and `Cargo.lock`, commits the bump, and pushes
the commit plus a `vX.Y.Z` tag.

## 2. Publish the release

Go to the Actions tab. Run `Release` (`.github/workflows/release.yml`).

- Set "Use workflow from" to the new tag `vX.Y.Z`. Do not select a branch.
- Check the **confirm** box.

This builds release binaries for Linux and macOS, then creates a GitHub
release for the tag with the binaries attached.
