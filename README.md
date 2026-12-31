# amneziawg-rust

An unofficial Rust port of [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go),
the userspace AmneziaWG daemon, for Linux. It is not affiliated with or endorsed
by Amnezia or the WireGuard project.

**Work in progress: the daemon does not run yet.** Ported so far: the
cryptographic primitives, the Noise handshake, cookies, the replay window, the handshake rate limiter, allowed
IPs, signature packets, relay paths, the configuration and the text of the
control protocol. The code has not been audited.

Based on amneziawg-go v3.1.20261221.

## Development

```sh
mise install
mise test
mise lint
mise format
```

## License

MIT, like the original. See [LICENSE](LICENSE).

"WireGuard" is a registered trademark of Jason A. Donenfeld.
