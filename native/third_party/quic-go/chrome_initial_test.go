package quic

import (
	"bytes"
	"testing"

	"github.com/sardanioss/quic-go/internal/protocol"
	"github.com/sardanioss/quic-go/internal/wire"
)

// Chrome 159 sent a hello of 1972 bytes as 0-81 and 1069-1972, then 81-1069.
func TestChromePlanDividesTheHelloAsChrome(t *testing.T) {
	for range 200 {
		plan := chromePlan(1972, 1214)
		first, second := plan[0], plan[1]
		head := first[0].end
		if head < 55 || head > 86 || head+first[1].end-first[1].start != 984 {
			t.Fatalf("first packet %v", first)
		}
		if first[0].start != 0 || first[1].end != 1972 || second[0] != (clientHelloCut{start: head, end: first[1].start}) {
			t.Fatalf("plan %v", plan)
		}
	}
	if plan := chromePlan(600, 1214); len(plan) != 1 || plan[0][0] != (clientHelloCut{start: 0, end: 600}) {
		t.Fatalf("a hello that fits one packet was divided: %v", plan)
	}
}

func TestChromeFramesCarryEveryByteAndFillThePacket(t *testing.T) {
	hello := make([]byte, 984)
	for i := range hello {
		hello[i] = byte(i%255 + 1)
	}
	for _, padding := range []protocol.ByteCount{0, 1, 7, 220} {
		for range 200 {
			whole := &wire.CryptoFrame{Offset: 100, Data: hello}
			raw, err := appendChromeFrames(nil, []wire.Frame{whole}, padding, protocol.Version1)
			if err != nil {
				t.Fatal(err)
			}
			if want := whole.Length(protocol.Version1) + padding; protocol.ByteCount(len(raw)) != want {
				t.Fatalf("%d bytes, want %d", len(raw), want)
			}
			got := make([]byte, len(hello))
			for parser := raw; len(parser) > 0; {
				if parser[0] == 0 || parser[0] == 1 { // PADDING, PING
					parser = parser[1:]
					continue
				}
				f, n := parseCrypto(t, parser)
				copy(got[f.Offset-100:], f.Data)
				parser = parser[n:]
			}
			if !bytes.Equal(got, hello) {
				t.Fatal("the hello does not come out whole")
			}
		}
	}
}

func parseCrypto(t *testing.T, b []byte) (*wire.CryptoFrame, int) {
	t.Helper()
	varint := func(p int) (int, int) {
		n := 1 << (b[p] >> 6)
		v := int(b[p] & 0x3f)
		for _, c := range b[p+1 : p+n] {
			v = v<<8 | int(c)
		}
		return v, p + n
	}
	if b[0] != 6 {
		t.Fatalf("frame type %d", b[0])
	}
	offset, p := varint(1)
	length, p := varint(p)
	return &wire.CryptoFrame{Offset: protocol.ByteCount(offset), Data: b[p : p+length]}, p + length
}
