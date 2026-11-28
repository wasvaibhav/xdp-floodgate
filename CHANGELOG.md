# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- golangci-lint config (`.golangci.yml`) and a lint step in CI.
- govulncheck step in CI.
- Coverage gate for `internal/limiter` in CI, coverage report for the
  in-kernel loader tests.
- Dependabot for Go modules, GitHub Actions and Docker base images.
- `make lint`, `make vuln`, `make cover`.
- Dev container, CONTRIBUTING.md, this changelog.
- README sections on requirements, architecture, BPF maps, CLI flags.

### Changed
- GitHub Actions pinned to full commit SHAs.

## Phase 1

### Added
- XDP per-source-IP rate limiter using GCRA, IPv4 and IPv6.
- Per-IP TCP SYN limit.
- Node-wide PPS cap, sharded per CPU.
- Per-CPU pass/drop counters.
- CLI: `start`, `stop`, `status`, `set-limit` with pinned maps, so limits
  change live without reloading the program.
- In-kernel BPF_PROG_RUN tests and CI with a gated release job.
