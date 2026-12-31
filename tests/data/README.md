# Recorded data

`go-handshake.txt` is one handshake made by amneziawg-go v3.1.20261221 with
throwaway keys. To record another one, put `record_test.go` into the `device`
directory of amneziawg-go and run there:

```sh
RECORD_TO=/path/to/go-handshake.txt go test -run 'TestRecordHandshake$' .
```
