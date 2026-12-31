# amneziawg-rust

An unofficial Rust port of [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go),
the userspace AmneziaWG daemon, for Linux. It is not affiliated with or endorsed
by Amnezia or the WireGuard project.

**Work in progress.** The daemon runs and works with the unmodified `awg` and
`awg-quick`, and with the original in both roles, but it has not yet been
run for long in production or audited.

Based on amneziawg-go v3.1.20261221.

## Usage

The daemon takes the place of `amneziawg-go`:

```sh
WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-rust awg-quick up awg0
```

or, without `awg-quick`, `amneziawg-rust awg0` makes the interface and goes on in
the background; with `-f` it stays in the foreground. `LOG_LEVEL` is `verbose`,
`error` (the default) or `silent`. It ends when the interface or its socket
`/var/run/amneziawg/<interface>.sock` is deleted.

## Speed

The server limited to two cores (Ryzen laptop), beside amneziawg-go v3.1.20260814,
with header protection, content padding and random trailers. Medians of
`mise run bench`:

| Load                               | amneziawg-go | amneziawg-rust |
| ---------------------------------- | -----------: | -------------: |
| TCP in, Gbit/s                     |          2.8 |            3.2 |
| TCP out, Gbit/s                    |          3.2 |            3.7 |
| TCP in, processor seconds per GB   |          5.3 |            4.2 |
| TCP out, processor seconds per GB  |          4.8 |            3.7 |
| 64-byte datagrams out, a second    |      108 000 |        227 000 |
| Memory at most, 16 clients, MB     |         1388 |              9 |

## Development

The tests need `awg`, `awg-quick`, `ip`, `ping` and unprivileged user namespaces:
they make their interfaces in namespaces of their own. `mise run interop`, a part of
`mise test`, builds two versions of amneziawg-go and connects them with this one.

```sh
mise install
mise test
mise lint
mise format
mise run static                # the static binary, needs gcc for the assembly in ring
mise run bench                 # speed, processor time and memory beside amneziawg-go
mise run fuzz --seconds 600    # libFuzzer on the parsers, a malicious peer against a device
mise run soak start            # hours in containers against amneziawg-go; then: report, stop
```

## Publishing

Changes reach `main` only through a release, never a direct push:

```sh
mise publish 0.2.0 "What changed"
```

The task refuses a version whose tag `v<version>` already exists, writes the version
into `Cargo.toml` and the lock files, runs `mise lint` and `mise test`, commits
everything and pushes the commit to `test`. There `.github/workflows/publish.yml` runs
`mise test` again and only when it is green fast-forwards `main`, tags `v<version>` and
creates the GitHub release with the static binary and the commit message as its notes; a
red run leaves `main` untouched. The workflow pushes through the deploy key in the
`RELEASE_SSH_KEY` secret, because GitHub refuses a `GITHUB_TOKEN` push that changes
`.github/workflows/`.

## License

MIT, like the original. See [LICENSE](LICENSE).

"WireGuard" is a registered trademark of Jason A. Donenfeld.
