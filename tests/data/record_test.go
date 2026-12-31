package device

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

// Prints one handshake with everything needed to replay either side.
func TestRecordHandshake(t *testing.T) {
	var out bytes.Buffer
	put := func(name string, data []byte) { out.WriteString(name + "=" + hex.EncodeToString(data) + "\n") }
	pack := func(msg any) []byte {
		var b bytes.Buffer
		assertNil(t, binary.Write(&b, binary.LittleEndian, msg))
		return b.Bytes()
	}

	a, b := randDevice(t), randDevice(t)
	defer a.Close()
	defer b.Close()
	atB, err := b.NewPeer(a.staticIdentity.publicKey)
	assertNil(t, err)
	atA, err := a.NewPeer(b.staticIdentity.publicKey)
	assertNil(t, err)
	psk, err := newPrivateKey()
	assertNil(t, err)
	atA.handshake.presharedKey = NoisePresharedKey(psk)
	atB.handshake.presharedKey = NoisePresharedKey(psk)
	atA.Start()
	atB.Start()

	put("initiator_private", a.staticIdentity.privateKey[:])
	put("responder_private", b.staticIdentity.privateKey[:])
	put("preshared", psk[:])

	msg1, err := a.CreateMessageInitiation(atA)
	assertNil(t, err)
	packet := pack(msg1)
	atA.cookieGenerator.AddMacs(packet)
	put("initiation", packet)
	put("initiator_ephemeral", atA.handshake.localEphemeral[:])
	put("initiation_hash", atA.handshake.hash[:])
	put("initiation_chain_key", atA.handshake.chainKey[:])

	reply, err := b.cookieChecker.CreateReply(packet, msg1.Sender, []byte{192, 0, 2, 1, 1, 2}, MessageCookieReplyType)
	assertNil(t, err)
	put("cookie_reply", pack(reply))
	if !atA.cookieGenerator.ConsumeReply(reply) {
		t.Fatal("cookie reply")
	}
	atA.cookieGenerator.AddMacs(packet)
	put("initiation_with_cookie", packet)

	if b.ConsumeMessageInitiation(msg1) == nil {
		t.Fatal("initiation")
	}
	msg2, err := b.CreateMessageResponse(atB)
	assertNil(t, err)
	packet = pack(msg2)
	atB.cookieGenerator.AddMacs(packet)
	put("response", packet)
	if a.ConsumeMessageResponse(msg2) == nil {
		t.Fatal("response")
	}
	assertNil(t, atA.BeginSymmetricSession())
	assertNil(t, atB.BeginSymmetricSession())

	nonce := func(n byte) []byte { return []byte{0, 0, 0, 0, n, 0, 0, 0, 0, 0, 0, 0} }
	put("from_initiator_7", atA.keypairs.current.send.Seal(nil, nonce(7), []byte("wireguard test message 1"), nil))
	put("from_responder_9", atB.keypairs.next.Load().send.Seal(nil, nonce(9), []byte("wireguard test message 2"), nil))
	assertNil(t, os.WriteFile(filepath.Join(os.Getenv("RECORD_TO"), "go-handshake.txt"), out.Bytes(), 0o644))
}

// Runs every request of uapi-cases.txt on a fresh device.
func TestRecordUapi(t *testing.T) {
	dir := os.Getenv("RECORD_TO")
	cases, err := os.ReadFile(filepath.Join(dir, "uapi-cases.txt"))
	assertNil(t, err)
	var out strings.Builder
	for _, section := range strings.Split("\n"+string(cases), "\n## ")[1:] {
		name, request, _ := strings.Cut(section, "\n")
		dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
		// The test TUN brings the device up in the background, which binds a random port.
		for !dev.isUp() {
			time.Sleep(time.Millisecond)
		}
		assertNil(t, dev.Down())
		fmt.Fprintf(&out, "## %s\n", name)
		if err := dev.IpcSet(request); err != nil {
			var ipcErr *IPCError
			if !errors.As(err, &ipcErr) {
				t.Fatal(name, err)
			}
			fmt.Fprintf(&out, "errno=%d\n", ipcErr.ErrorCode())
		} else {
			status, err := dev.IpcGet()
			assertNil(t, err)
			out.WriteString("errno=0\n")
			for line := range strings.Lines(status) {
				// The random port from the start of the device.
				if strings.HasPrefix(line, "listen_port=") && !strings.Contains(request, line) {
					continue
				}
				out.WriteString(line)
			}
		}
		dev.Close()
	}
	assertNil(t, os.WriteFile(filepath.Join(dir, "uapi-answers.txt"), []byte(out.String()), 0o644))
}
