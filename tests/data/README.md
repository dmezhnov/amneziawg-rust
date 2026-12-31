# Recorded data

Answers of amneziawg-go v3.1.20261221, made with throwaway keys:

- `go-handshake.txt`: one handshake with everything needed to replay either side;
- `uapi-answers.txt`: for every request in `uapi-cases.txt`, the error code and
  what `get` shows afterwards on a fresh device.

To record them again, put `record_test.go` into the `device` directory of
amneziawg-go and run there:

```sh
RECORD_TO=/path/to/amneziawg-rust/tests/data go test -run '^TestRecord' .
```
