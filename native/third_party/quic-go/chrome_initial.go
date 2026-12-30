package quic

import (
	"math/rand/v2"

	"github.com/sardanioss/quic-go/internal/protocol"
	"github.com/sardanioss/quic-go/internal/wire"
)

// Chrome cuts its ClientHello up at random (quiche's QuicPacketCreator::MultiPacketChaosProtect and
// QuicChaosProtector). The names and numbers here are quiche's.

// chromePlan divides a ClientHello of length l over the Initial packets, each with room for that many
// bytes of frames: the first gets the start and the end of the hello, the others its middle.
func chromePlan(l, room protocol.ByteCount) [][]clientHelloCut {
	overhead := (&wire.CryptoFrame{Offset: l - 1, Data: make([]byte, l)}).Length(protocol.Version1) - l
	inFirst, inOthers := room-2*overhead, room-overhead
	if l <= inFirst {
		return [][]clientHelloCut{{{start: 0, end: l}}}
	}
	occupied := inOthers - inFirst
	packets := (l + occupied + inOthers - 1) / inOthers
	inFirst = (l+occupied+packets-1)/packets - occupied
	head := 55 + protocol.ByteCount(rand.IntN(32))
	tail := inFirst - head
	return [][]clientHelloCut{
		{{start: 0, end: head}, {start: l - tail, end: l}},
		{{start: head, end: l - tail}},
	}
}

// appendChromeFrames writes a packet's CRYPTO frames as Chrome does: some of them split, PING frames
// added, all in random order, and the padding spread between them. It writes the frames and exactly
// padding more bytes.
func appendChromeFrames(raw []byte, frames []wire.Frame, padding protocol.ByteCount, v protocol.Version) ([]byte, error) {
	frames = append([]wire.Frame{}, frames...)
	for range 2 + rand.IntN(9) {
		i := rand.IntN(len(frames))
		cf, ok := frames[i].(*wire.CryptoFrame)
		if !ok || len(cf.Data) <= 1 {
			continue
		}
		at := 1 + rand.IntN(len(cf.Data)-1)
		head := &wire.CryptoFrame{Offset: cf.Offset, Data: cf.Data[:at]}
		tail := &wire.CryptoFrame{Offset: cf.Offset + protocol.ByteCount(at), Data: cf.Data[at:]}
		cost := head.Length(v) + tail.Length(v) - cf.Length(v)
		if cost > padding {
			break
		}
		padding -= cost
		frames[i] = head
		frames = append(frames, tail)
	}
	for range min(protocol.ByteCount(2+rand.IntN(9)), padding) {
		frames = append(frames, &wire.PingFrame{})
		padding--
	}
	// quiche spreads the padding before it shuffles, so that runs of padding can end up side by side.
	pieces := make([][]byte, 0, 2*len(frames)+1)
	for _, f := range frames {
		if n := rand.Int64N(int64(padding) + 1); n > 0 {
			pieces = append(pieces, make([]byte, n))
			padding -= protocol.ByteCount(n)
		}
		piece, err := f.Append(nil, v)
		if err != nil {
			return nil, err
		}
		pieces = append(pieces, piece)
	}
	pieces = append(pieces, make([]byte, padding))
	rand.Shuffle(len(pieces), func(i, j int) { pieces[i], pieces[j] = pieces[j], pieces[i] })
	for _, piece := range pieces {
		raw = append(raw, piece...)
	}
	return raw, nil
}
