# Floodgate

[![ci](https://github.com/wasvaibhav/xdp-floodgate/actions/workflows/ci.yml/badge.svg)](https://github.com/wasvaibhav/xdp-floodgate/actions/workflows/ci.yml)

Kernel-level overload protection with eBPF/XDP: per-IP and node-wide rate
limits enforced in the NIC driver, tunable live, with fleet coordination
planned.

**Status: phase 1 of 6.** An XDP per-source-IP limiter (GCRA token
bucket), SYN limiting, a node-wide PPS cap, per-CPU stats, and a CLI.
The full write-up with trade-offs is in
[docs/01-xdp-rate-limiter.md](docs/01-xdp-rate-limiter.md).

## Quick start

```sh
make docker-test    # tests, including in-kernel BPF_PROG_RUN
make docker-build   # image: floodgate:dev
```

On a Linux host, as root:

```sh
floodgate start -iface eth0 -ip-rate 1000 -ip-burst 2000 -syn-rate 50 -global-pps 2000000
floodgate status
floodgate set-limit -ip-rate 200    # live, unspecified limits stay as they are
floodgate stop
```

## Requirements

| what | version | needed for |
|---|---|---|
| Linux kernel | 5.9+ | XDP bpf_link (attach + pin) |
| Go | see `go.mod` | building the CLI |
| clang, llvm, libbpf-dev | any recent | `go generate` compiles `bpf/floodgate.c` |
| bpffs at `/sys/fs/bpf` | | pinned maps and link |
| root (CAP_BPF + CAP_NET_ADMIN) | | `start`, `stop`, in-kernel tests |
| Docker | | building/testing on macOS or Windows |

There are no environment variables or config files. All settings are CLI
flags, and the live limits are stored in the pinned `config` map.

## Architecture

```
            userspace                                 kernel
  +--------------------------------+      +--------------------------------+
  | cmd/floodgate (CLI)            |      | bpf/floodgate.c  (XDP program) |
  |   start / stop / status /      |      |   runs per packet in the NIC   |
  |   set-limit                    |      |   driver, returns DROP or PASS |
  |            |                   |      |                ^               |
  | internal/loader                |      |                | reads/writes  |
  |   load, attach, pin, read maps |----->|  maps pinned at /sys/fs/bpf/   |
  | internal/limiter               |      |  floodgate/{config,ip_state,   |
  |   GCRA math (rate -> interval) |      |  global_tat,stats,xdp_link}    |
  +--------------------------------+      +--------------------------------+
```

`floodgate start` loads the program, writes the limits, attaches it and
pins everything, then exits. The filter keeps running because the pins
hold the kernel objects alive. `status` and `set-limit` are separate runs
that open the pinned maps. `stop` unpins the link, which detaches the
program, and removes the pin directory.

### BPF maps

| map | type | written by | purpose |
|---|---|---|---|
| `config` | ARRAY[1] | userspace | live limits, read by XDP on every packet |
| `ip_state` | LRU_HASH | XDP | per-source GCRA state, oldest IP evicted when full (`-max-ips`) |
| `global_tat` | PERCPU_ARRAY | XDP | node-wide cap, one bucket per CPU so CPUs never contend |
| `stats` | PERCPU_ARRAY | XDP | pass/drop counters, summed per CPU by `status` |

IPv4 sources are stored IPv4-mapped (`::ffff:a.b.c.d`) so one `ip_state`
map serves both families.

### Packet path

```
packet -> parse eth / VLAN / IPv4|IPv6 / TCP flags
       -> not IP?                    PASS  (ARP etc. keep working)
       -> bare SYN over syn limit?   DROP  drop_syn
       -> over per-IP limit?         DROP  drop_ip
       -> over node-wide cap?        DROP  drop_global
       -> PASS
```

Userspace turns rate/burst into `interval_ns` and `tolerance_ns`
(`internal/limiter/gcra.go`) so the XDP hot path never divides.

### Repository layout

```
bpf/floodgate.c            XDP data plane (GPL-2.0)
cmd/floodgate/             CLI entry point and flags
internal/loader/           load/attach/pin, map access, BPF_PROG_RUN tests
internal/limiter/          GCRA conversion, unit tests
docs/                      design notes per phase
```

## CLI flags

`start` takes `-iface` (required), `-generic` (force skb-mode XDP, needed
on veths and NICs without native XDP) and `-max-ips` (default 2,000,000,
about 100 B each). `start` and `set-limit` both take:

| flag | meaning | `start` default |
|---|---|---|
| `-ip-rate` / `-ip-burst` | packets/s and burst per source IP | 1000 / 2000 |
| `-syn-rate` / `-syn-burst` | TCP SYNs/s and burst per source IP | 50 / 100 |
| `-global-pps` / `-global-burst` | packets/s and burst for the whole node | off |

A rate of 0 turns that limit off.

## Development

```sh
make build     # native Linux: go generate + go build -> bin/floodgate
make test      # all tests, BPF ones under sudo
make lint      # gofmt, go vet, golangci-lint (config in .golangci.yml)
make vuln      # govulncheck
make cover     # coverage for internal/limiter
```

A dev container (`.devcontainer/`) gives you the same toolchain on any OS.
See [CONTRIBUTING.md](CONTRIBUTING.md) for the PR workflow and
[CHANGELOG.md](CHANGELOG.md) for what changed.

## Pipeline

Every pull request runs gofmt, go vet, golangci-lint, govulncheck, build,
unit tests with a coverage gate, and the in-kernel verifier tests. Actions
are pinned to commit SHAs and Dependabot keeps them, the Go modules and the
base images up to date. `main` only accepts PRs with green checks and the
maintainer's approval. After a merge, the release job waits for a manual
Approve/Reject before publishing `ghcr.io/wasvaibhav/xdp-floodgate`.

## Author

Vaibhav ([@wasvaibhav](https://github.com/wasvaibhav))

Licensing: Go code Apache-2.0, BPF code GPL-2.0 (see SPDX headers).
