package transport

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CamouBrowser/camoureq/native/fingerprint"
	utls "github.com/sardanioss/utls"
)

// Whoever lists a certificate authority must have its certificate: a server leaves it out of its chain.
func TestEveryListedTrustAnchorHasItsCertificate(t *testing.T) {
	have := map[string]bool{}
	for _, line := range strings.Split(string(trustAnchorsPEM), "\n") {
		if id, _, ok := strings.Cut(strings.TrimPrefix(line, "# "), " CN="); ok {
			have[id] = true
		}
	}
	certificates := 0
	for rest := trustAnchorsPEM; ; certificates++ {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			t.Fatal(err)
		}
	}
	if certificates != len(have) {
		t.Fatalf("%d certificates for %d IDs", certificates, len(have))
	}

	files, _ := filepath.Glob("../../camoureq/fingerprints/chrome-*.json")
	if len(files) == 0 {
		t.Fatal("no Chrome recordings found")
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		type hello struct {
			Raw string `json:"raw_client_hello"`
		}
		var recording struct {
			TLS   hello `json:"tls"`
			HTTP3 hello `json:"http3"`
		}
		if err := json.Unmarshal(data, &recording); err != nil {
			t.Fatal(err)
		}
		for _, h := range []hello{recording.TLS, recording.HTTP3} {
			raw, err := base64.StdEncoding.DecodeString(h.Raw)
			if err != nil {
				t.Fatal(err)
			}
			preset := &fingerprint.Preset{RawClientHello: raw, RawBluntMimicry: true}
			if presetVerify(preset) == nil {
				t.Fatalf("%s: checks servers without the certificates it lists", file)
			}
			spec, err := fingerprint.SpecFromRawClientHello(raw, true, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range spec.Extensions {
				if anchors, ok := e.(*utls.TrustAnchorsExtension); ok {
					for _, id := range anchors.TrustAnchors {
						if !have[dotted(id)] {
							t.Errorf("%s lists %s, whose certificate is not in trust_anchors.pem", file, dotted(id))
						}
					}
				}
			}
		}
	}
}

// dotted writes a trust anchor ID, a relative object identifier, as text.
func dotted(id []byte) string {
	var out bytes.Buffer
	value := 0
	for _, b := range id {
		value = value<<7 | int(b&0x7f)
		if b&0x80 == 0 {
			if out.Len() > 0 {
				out.WriteByte('.')
			}
			fmt.Fprint(&out, value)
			value = 0
		}
	}
	return out.String()
}
