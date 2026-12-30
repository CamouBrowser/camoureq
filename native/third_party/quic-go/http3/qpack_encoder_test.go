package http3

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The captures in testdata are real browser request sequences (Firefox and
// Chrome, server QPACK table capacity 0 and 4096), reduced to the header
// lists, the field sections they produced and the encoder-stream bytes.
// Replaying them checks the exact wire bytes of both the instructions and the
// field sections, including dynamic-table reuse between requests.
func TestQPACKEncoderMatchesBrowserCaptures(t *testing.T) {
	data, err := os.ReadFile("testdata/qpack_captures.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name      string `json:"name"`
		Policy    string `json:"policy"`
		Capacity  int    `json:"capacity"`
		Encoder   string `json:"encoder_stream_hex"`
		Requests  []struct {
			Headers [][2]string `json:"headers"`
			Block   string      `json:"header_block_hex"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 4 {
		t.Fatalf("expected 4 capture cases, got %d", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var stream bytes.Buffer
			enc := newQPACKEncoder(tc.Policy)
			enc.setStream(&stream)
			enc.setCapacity(uint64(tc.Capacity))
			for i, req := range tc.Requests {
				fields := make([]qpField, 0, len(req.Headers))
				for _, h := range req.Headers {
					fields = append(fields, qpField{Name: h[0], Value: h[1]})
				}
				var out bytes.Buffer
				if err := enc.encodeHeaderBlock(fields, &out); err != nil {
					t.Fatal(err)
				}
				want, _ := hex.DecodeString(req.Block)
				if !bytes.Equal(out.Bytes(), want) {
					t.Errorf("request %d block mismatch:\n got %s\nwant %s",
						i, hex.EncodeToString(out.Bytes()), req.Block)
				}
			}
			wantStream, _ := hex.DecodeString(tc.Encoder)
			if !bytes.Equal(stream.Bytes(), wantStream) {
				t.Errorf("encoder stream mismatch:\n got %s\nwant %s",
					hex.EncodeToString(stream.Bytes()), tc.Encoder)
			}
		})
	}
}

func TestQPACKHuffmanTiePolicy(t *testing.T) {
	// "?1" encodes to two bytes, the same as its raw length.
	if !qpackUsesHuffman(qpackPolicyFirefox, 2, 2) {
		t.Error("Firefox encodes a Huffman length tie")
	}
	if qpackUsesHuffman(qpackPolicyChrome, 2, 2) {
		t.Error("Chrome sends a Huffman length tie raw")
	}
	if !qpackUsesHuffman(qpackPolicyChrome, 1, 2) {
		t.Error("Chrome encodes when Huffman is shorter")
	}
}
