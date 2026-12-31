# Contributing

Matcha is a pure-Go, cgo-free Matrix client library. Cgo stays off.

Open a pull request against `main`. Do not merge, tag, or publish a release unless the maintainer asks.

## Changelog

`CHANGELOG.md` is a running log. The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/): an `## [Unreleased]` section at the top, a dated heading for every tagged version newest first, Added/Changed/Deprecated/Removed/Fixed/Security groups as applicable, and compare links at the bottom once versions exist.

Every pull request adds a bullet under Unreleased. Keep the existing file and keep older version sections.

A release moves those Unreleased entries under a new `## [vX.Y.Z] - YYYY-MM-DD` heading, leaves Unreleased in place for the next cycle, and updates the compare links. GitHub release notes can copy that version section. `CHANGELOG.md` remains the running log.

No workflow or script may overwrite `CHANGELOG.md`. If a workflow is added later, it keeps the running log and every earlier version.

Matcha has no tags yet. Until the first tag, history stays under Unreleased. Do not invent compare links for versions that do not exist.

## License

This repository is MIT. See [LICENSE](LICENSE). Leave `LICENSE` alone unless something is wrong.

## Dependency licenses

Every dependency, direct and transitive, must use a permissive license compatible with MIT. Allowed names are MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, and ISC. GPL, LGPL, AGPL, MPL, and other copyleft licenses are rejected.

Do not copy or depend on [mautrix-go](https://github.com/mautrix/go) (MPL-2.0). Olm and Megolm may be implemented from the Matrix specification (Apache-2.0). [libolm](https://gitlab.matrix.org/matrix-org/olm) and [vodozemac](https://github.com/matrix-org/vodozemac) (Apache-2.0) are acceptable references.

## Go version in go.mod

This repository has no `go.mod` yet. When one is added, every suite `go.mod` uses a major.minor `go` line only (for example `go 1.27`), never a patch (`go 1.27.4`). Do not add a `toolchain` line.

A patch, or a `toolchain` line that names a newer release, makes `GOTOOLCHAIN=local` fail on an older Go. Offline distro builds cannot download a toolchain. A major.minor line stays portable.

Builds and tests must work offline with:

```bash
GOTOOLCHAIN=local CGO_ENABLED=0 go test ./...
GOTOOLCHAIN=local CGO_ENABLED=0 go vet ./...
GOTOOLCHAIN=local CGO_ENABLED=0 go build ./...
```

Keep `CGO_ENABLED=0`. Do not import `C` or add a dependency that requires cgo.

## Spec support

Planned Matrix coverage is in [docs/SPEC_SUPPORT.md](docs/SPEC_SUPPORT.md). That file is a roadmap. It does not claim that any area is implemented.

## Commit and review

Prefer a short subject line and a body that says what changed for a caller. The pull request description should name API and behavior changes, not only the files touched.
