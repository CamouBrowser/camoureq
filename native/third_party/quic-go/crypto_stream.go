package quic

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"

	"github.com/sardanioss/quic-go/internal/protocol"
	"github.com/sardanioss/quic-go/internal/qerr"
	"github.com/sardanioss/quic-go/internal/wire"
)

const disableClientHelloScramblingEnv = "QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING"

// The baseCryptoStream is used by the cryptoStream and the initialCryptoStream.
// This allows us to implement different logic for PopCryptoFrame for the two streams.
type baseCryptoStream struct {
	queue frameSorter

	highestOffset protocol.ByteCount
	finished      bool

	writeOffset protocol.ByteCount
	writeBuf    []byte
}

func newCryptoStream() *cryptoStream {
	return &cryptoStream{baseCryptoStream{queue: *newFrameSorter()}}
}

func (s *baseCryptoStream) HandleCryptoFrame(f *wire.CryptoFrame) error {
	highestOffset := f.Offset + protocol.ByteCount(len(f.Data))
	if maxOffset := highestOffset; maxOffset > protocol.MaxCryptoStreamOffset {
		return &qerr.TransportError{
			ErrorCode:    qerr.CryptoBufferExceeded,
			ErrorMessage: fmt.Sprintf("received invalid offset %d on crypto stream, maximum allowed %d", maxOffset, protocol.MaxCryptoStreamOffset),
		}
	}
	if s.finished {
		if highestOffset > s.highestOffset {
			// reject crypto data received after this stream was already finished
			return &qerr.TransportError{
				ErrorCode:    qerr.ProtocolViolation,
				ErrorMessage: "received crypto data after change of encryption level",
			}
		}
		// ignore data with a smaller offset than the highest received
		// could e.g. be a retransmission
		return nil
	}
	s.highestOffset = max(s.highestOffset, highestOffset)
	return s.queue.Push(f.Data, f.Offset, nil)
}

// GetCryptoData retrieves data that was received in CRYPTO frames
func (s *baseCryptoStream) GetCryptoData() []byte {
	_, data, _ := s.queue.Pop()
	return data
}

func (s *baseCryptoStream) Finish() error {
	if s.queue.HasMoreData() {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "encryption level changed, but crypto stream has more data to read",
		}
	}
	s.finished = true
	return nil
}

// Writes writes data that should be sent out in CRYPTO frames
func (s *baseCryptoStream) Write(p []byte) (int, error) {
	s.writeBuf = append(s.writeBuf, p...)
	return len(p), nil
}

func (s *baseCryptoStream) HasData() bool {
	return len(s.writeBuf) > 0
}

func (s *baseCryptoStream) PopCryptoFrame(maxLen protocol.ByteCount) *wire.CryptoFrame {
	f := &wire.CryptoFrame{Offset: s.writeOffset}
	n := min(f.MaxDataLen(maxLen), protocol.ByteCount(len(s.writeBuf)))
	if n <= 0 {
		return nil
	}
	f.Data = s.writeBuf[:n]
	s.writeBuf = s.writeBuf[n:]
	s.writeOffset += n
	return f
}

type cryptoStream struct {
	baseCryptoStream
}

type clientHelloCut struct {
	start protocol.ByteCount
	end   protocol.ByteCount
}

type initialCryptoStream struct {
	baseCryptoStream

	isClient            bool
	scramble            bool
	clientHelloComplete bool
	end                 protocol.ByteCount
	cuts                [2]clientHelloCut

	// firefox and chrome lay the ClientHello out over the packets as that
	// browser does; plan holds the byte ranges of each packet, consumed front
	// to back.
	firefox bool
	chrome  bool
	plan    [][]clientHelloCut
}

// SetFirefoxLayout makes the ClientHello go out as Firefox sends it. It
// replaces the scrambling, which splits the hello differently.
func (s *initialCryptoStream) SetFirefoxLayout() {
	s.firefox = s.isClient
}

// SetChromeLayout makes the ClientHello go out as Chrome sends it, which also
// replaces the scrambling. How it is divided depends on the room in a packet,
// so PopPlannedPacket plans it.
func (s *initialCryptoStream) SetChromeLayout() {
	s.chrome = s.isClient
	s.scramble = false
}

// firefoxPlan is neqo's layout of a ClientHello of length l whose server name
// is split at cut: the hello in two halves, the second packet holding the
// half that starts at the cut (or ends there, when the hello is too short
// after it), the first packet the rest, its tail before its head.
func firefoxPlan(l, cut protocol.ByteCount) [][]clientHelloCut {
	half := (l + 1) / 2
	start := cut
	if start+half > l {
		start = cut - half
	}
	start = max(start, 0)
	var first []clientHelloCut
	if start+half < l {
		first = append(first, clientHelloCut{start: start + half, end: l})
	}
	if start > 0 {
		first = append(first, clientHelloCut{start: 0, end: start})
	}
	return [][]clientHelloCut{first, {{start: start, end: start + half}}}
}

func newInitialCryptoStream(isClient bool, disableScrambling bool) *initialCryptoStream {
	var scramble bool
	if isClient && !disableScrambling {
		disabled, err := strconv.ParseBool(os.Getenv(disableClientHelloScramblingEnv))
		scramble = err != nil || !disabled
	}
	s := &initialCryptoStream{
		baseCryptoStream: baseCryptoStream{queue: *newFrameSorter()},
		isClient:         isClient,
		scramble:         scramble,
	}
	for i := range len(s.cuts) {
		s.cuts[i].start = protocol.InvalidByteCount
		s.cuts[i].end = protocol.InvalidByteCount
	}
	return s
}

func (s *initialCryptoStream) HasData() bool {
	if s.plan != nil {
		return true
	}
	// The ClientHello might be written in multiple parts.
	// Wait for the entire ClientHello to be queued before sending.
	// This ensures we send the ClientHello in as few packets as possible.
	if s.isClient && s.writeOffset == 0 && !s.clientHelloComplete {
		return false
	}
	return s.baseCryptoStream.HasData()
}

func (s *initialCryptoStream) Write(p []byte) (int, error) {
	s.writeBuf = append(s.writeBuf, p...)
	// For clients, detect when the full ClientHello is buffered
	if s.isClient && !s.clientHelloComplete {
		sniPos, sniLen, echPos, err := findSNIAndECH(s.writeBuf)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			// ClientHello not yet complete, wait for more data
			return len(p), nil
		}
		if err != nil {
			// Parse error, mark as complete to allow sending
			s.clientHelloComplete = true
			return len(p), err
		}
		// ClientHello is complete
		s.clientHelloComplete = true
		s.end = protocol.ByteCount(len(s.writeBuf))

		if s.firefox {
			cut := s.end / 2
			if sniPos != -1 {
				cut = protocol.ByteCount(sniPos + sniLen/2)
			}
			s.plan = firefoxPlan(s.end, cut)
			s.scramble = false
			return len(p), nil
		}

		// Only set up scrambling cuts if scrambling is enabled
		if s.scramble && (sniPos != -1 || echPos != -1) {
			s.cuts[0].start = protocol.ByteCount(sniPos + sniLen/2) // right in the middle
			s.cuts[0].end = protocol.ByteCount(sniPos + sniLen)
			if echPos > 0 {
				// ECH extension found, cut the ECH extension type value (a uint16) in half
				start := protocol.ByteCount(echPos + 1)
				s.cuts[1].start = start
				// cut somewhere (16 bytes), most likely in the ECH extension value
				s.cuts[1].end = min(start+16, s.end)
			}
			slices.SortFunc(s.cuts[:], func(a, b clientHelloCut) int {
				if a.start == protocol.InvalidByteCount {
					return 1
				}
				if a.start > b.start {
					return 1
				}
				return -1
			})
		} else {
			// No scrambling needed
			s.scramble = false
		}
	}
	return len(p), nil
}

func (s *initialCryptoStream) PopCryptoFrame(maxLen protocol.ByteCount) *wire.CryptoFrame {
	if !s.scramble {
		return s.baseCryptoStream.PopCryptoFrame(maxLen)
	}

	// send out the skipped parts
	if s.writeOffset == s.end {
		var foundCuts bool
		var f *wire.CryptoFrame
		for i, c := range s.cuts {
			if c.start == protocol.InvalidByteCount {
				continue
			}
			foundCuts = true
			if f != nil {
				break
			}
			f = &wire.CryptoFrame{Offset: c.start}
			n := min(f.MaxDataLen(maxLen), c.end-c.start)
			if n <= 0 {
				return nil
			}
			f.Data = s.writeBuf[c.start : c.start+n]
			s.cuts[i].start += n
			if s.cuts[i].start == c.end {
				s.cuts[i].start = protocol.InvalidByteCount
				s.cuts[i].end = protocol.InvalidByteCount
				foundCuts = false
			}
		}
		if !foundCuts {
			// no more cuts found, we're done sending out everything up until s.end
			s.writeBuf = s.writeBuf[s.end:]
			s.end = protocol.InvalidByteCount
			s.scramble = false
		}
		return f
	}

	nextCut := clientHelloCut{start: protocol.InvalidByteCount, end: protocol.InvalidByteCount}
	for _, c := range s.cuts {
		if c.start == protocol.InvalidByteCount {
			continue
		}
		if c.start > s.writeOffset {
			nextCut = c
			break
		}
	}
	f := &wire.CryptoFrame{Offset: s.writeOffset}
	maxOffset := nextCut.start
	if maxOffset == protocol.InvalidByteCount {
		maxOffset = s.end
	}
	n := min(f.MaxDataLen(maxLen), maxOffset-s.writeOffset)
	if n <= 0 {
		return nil
	}
	f.Data = s.writeBuf[s.writeOffset : s.writeOffset+n]
	// Don't reslice the writeBuf yet.
	// This is done once all parts have been sent out.
	s.writeOffset += n
	if s.writeOffset == nextCut.start {
		s.writeOffset = nextCut.end
	}

	return f
}

// PopPlannedPacket returns the CRYPTO frames of the next packet of the
// browser's layout, or nil when there is no layout (left) to follow. A range
// that does not fit in maxLen is cut, and its rest leads the next packet.
func (s *initialCryptoStream) PopPlannedPacket(maxLen protocol.ByteCount) []*wire.CryptoFrame {
	if s.chrome && s.clientHelloComplete {
		s.chrome = false // planned once
		s.plan = chromePlan(s.end, maxLen)
	}
	if s.plan == nil {
		return nil
	}
	var frames []*wire.CryptoFrame
	packet := s.plan[0]
	for len(packet) > 0 {
		c := &packet[0]
		f := &wire.CryptoFrame{Offset: c.start}
		n := min(f.MaxDataLen(maxLen), c.end-c.start)
		if n <= 0 {
			break
		}
		f.Data = s.writeBuf[c.start : c.start+n]
		frames = append(frames, f)
		maxLen -= f.Length(protocol.Version1)
		c.start += n
		if c.start < c.end {
			break
		}
		packet = packet[1:]
	}
	if len(packet) > 0 && len(s.plan) > 1 {
		s.plan[1] = append(packet, s.plan[1]...)
	} else if len(packet) > 0 {
		s.plan = append(s.plan, packet)
	}
	s.plan = s.plan[1:]
	if len(s.plan) == 0 {
		s.plan = nil
		s.writeBuf = s.writeBuf[s.end:]
		s.writeOffset = s.end
		s.end = protocol.InvalidByteCount
	}
	return frames
}
