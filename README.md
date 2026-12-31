# amneziawg-rust

An unofficial Rust port of [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go),
the userspace AmneziaWG daemon, for Linux. It is not affiliated with or endorsed
by Amnezia or the WireGuard project.

**Work in progress.** The daemon runs and works with the unmodified `awg` and
`awg-quick`, but it has not yet been tested against the original, measured or
audited.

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

## Development

The tests need `awg`, `awg-quick`, `ip`, `ping` and unprivileged user namespaces:
they make their interfaces in namespaces of their own.

```sh
mise install
mise test
mise lint
mise format
```

## License

MIT, like the original. See [LICENSE](LICENSE).

"WireGuard" is a registered trademark of Jason A. Donenfeld.
