module github.com/CamouBrowser/camoureq/native

go 1.26.0

require (
	github.com/andybalholm/brotli v1.2.0
	github.com/klauspost/compress v1.18.2
	github.com/miekg/dns v1.1.69
	github.com/sardanioss/http v1.2.0
	github.com/sardanioss/net v1.2.14
	github.com/sardanioss/quic-go v1.2.31
	github.com/sardanioss/udpbara v1.1.0
	github.com/sardanioss/utls v1.10.5
	golang.org/x/net v0.48.0
	golang.org/x/sync v0.19.0
)

require (
	github.com/sardanioss/qpack v0.6.3 // indirect
	golang.org/x/crypto v0.46.0 // indirect
	golang.org/x/mod v0.30.0 // indirect
	golang.org/x/sys v0.39.0 // indirect
	golang.org/x/text v0.32.0 // indirect
	golang.org/x/tools v0.39.0 // indirect
)

// Firefox's QUIC handshake needs changes inside quic-go; see NOTICE.
replace github.com/sardanioss/quic-go => ./third_party/quic-go

// Firefox's header compression and frame sizes need changes inside its HTTP/2 client; see NOTICE.
replace github.com/sardanioss/net => ./third_party/net
