package http3

import (
	"strings"
	"testing"

	"github.com/sardanioss/qpack"
)

// A server's encoder instructions, cut after every possible byte as packets may cut them. Facebook's arrived
// that way, and the connection was closed as broken.
func TestEncoderInstructionsMayArriveInPieces(t *testing.T) {
	value := strings.Repeat("v", 300) // a length of more than one byte
	name := strings.Repeat("n", 40)
	stream := appendQPACKPrefixedInt(nil, 5, 0x20, 4096) // capacity
	stream = appendQPACKPrefixedInt(stream, 6, 0xc0, 92) // static name: server
	stream = append(appendQPACKPrefixedInt(stream, 7, 0, uint64(len(value))), value...)
	stream = append(appendQPACKPrefixedInt(stream, 5, 0x40, uint64(len(name))), name...)
	stream = append(appendQPACKPrefixedInt(stream, 7, 0, 3), "abc"...)
	stream = appendQPACKPrefixedInt(stream, 5, 0, 1) // duplicate

	for cut := 0; cut <= len(stream); cut++ {
		decoder := qpack.NewDecoder()
		var pending []byte
		for _, piece := range [][]byte{stream[:cut], stream[cut:]} {
			pending = append(pending, piece...)
			whole := wholeEncoderInstructions(pending)
			if err := decoder.ProcessEncoderInstructions(pending[:whole]); err != nil {
				t.Fatalf("cut at %d: %v", cut, err)
			}
			pending = pending[whole:]
		}
		if len(pending) != 0 || decoder.InsertCount() != 3 {
			t.Fatalf("cut at %d: %d bytes left, %d entries", cut, len(pending), decoder.InsertCount())
		}
	}
}
