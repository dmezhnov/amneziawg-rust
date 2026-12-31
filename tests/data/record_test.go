package device

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"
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
	assertNil(t, os.WriteFile(os.Getenv("RECORD_TO"), out.Bytes(), 0o644))
}
