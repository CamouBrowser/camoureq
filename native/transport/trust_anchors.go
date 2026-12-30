package transport

import (
	"crypto/x509"
	_ "embed"
	"sync"

	"github.com/CamouBrowser/camoureq/native/fingerprint"
)

// Chrome lists the certificate authorities it trusts in its ClientHello (extension 51764, TLS Trust Anchor
// IDs), its roots and also intermediates it ships with. A server may then leave those intermediates out of
// its chain, as Google's do over HTTP/3. Whoever sends the list therefore needs the certificates on it.
//
//go:embed trust_anchors.pem
var trustAnchorsPEM []byte

// trustAnchors is the system's pool and the certificates on Chrome's list.
var trustAnchors = sync.OnceValue(func() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(trustAnchorsPEM)
	return pool
})

// presetVerify is how a client that sends the preset's hello checks a server, or nil for the default.
func presetVerify(p *fingerprint.Preset) *TLSVerify {
	if !fingerprint.SendsTrustAnchors(p) {
		return nil
	}
	return &TLSVerify{RootCAs: trustAnchors()}
}
