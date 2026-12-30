package http3

import (
	"context"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2/hpack"
)

// qpackPolicy selects the QPACK encoder behaviour of a browser engine.
type qpackPolicy int

const (
	qpackPolicyChrome qpackPolicy = iota
	qpackPolicyFirefox
)

func parseQPACKPolicy(name string) qpackPolicy {
	if strings.EqualFold(name, "firefox") {
		return qpackPolicyFirefox
	}
	return qpackPolicyChrome
}

// qpField is one header field in wire order.
type qpField struct {
	Name, Value string
}

// qpEntry is one dynamic table entry. abs is its absolute index: 0 for the
// first insert ever on the connection, increasing by one per insert.
type qpEntry struct {
	abs   uint64
	name  string
	value string
	size  uint64
}

type qpPlanKind uint8

const (
	qpPlanStaticIndexed qpPlanKind = iota
	qpPlanStaticNameLiteral
	qpPlanDynamic
	qpPlanLiteral
)

type qpPlan struct {
	kind qpPlanKind
	idx  uint64
	abs  uint64
	name string
	val  string
}

// maxQPACKEncoderTableCapacity bounds the dynamic table we are willing to
// answer with, however much the peer offers.
const maxQPACKEncoderTableCapacity = 64 << 10

// qpackEncoder encodes request header blocks with the representation policy a
// browser uses. Firefox inserts only fields whose names are absent from the
// static table and keeps static-named fields literal; Chrome inserts every
// field that is not an exact static-table match. Both send cookie and
// authorization without the never-indexed bit on HTTP/3.
type qpackEncoder struct {
	mu     sync.Mutex
	policy qpackPolicy

	stream io.Writer

	capacity    uint64
	capacitySet bool
	ready       chan struct{}
	readyOnce   sync.Once

	pendingCapacity []byte

	table       []qpEntry // oldest first
	tableSize   uint64
	insertCount uint64 // next absolute index to assign, also total inserts
}

func newQPACKEncoder(policyName string) *qpackEncoder {
	return &qpackEncoder{
		policy: parseQPACKPolicy(policyName),
		ready:  make(chan struct{}),
	}
}

func (e *qpackEncoder) setStream(w io.Writer) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stream = w
	if len(e.pendingCapacity) > 0 && w != nil {
		_, _ = w.Write(e.pendingCapacity)
		e.pendingCapacity = nil
	}
}

// setCapacity answers the peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY. Chrome
// sends Set Dynamic Table Capacity even for zero (0x20); Firefox sends it only
// when the peer offers a non-zero table.
func (e *qpackEncoder) setCapacity(peer uint64) {
	if peer > maxQPACKEncoderTableCapacity {
		peer = maxQPACKEncoderTableCapacity
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.capacitySet {
		return
	}
	e.capacity = peer
	e.capacitySet = true
	e.evictToFit(0)

	var b []byte
	if e.policy == qpackPolicyChrome {
		b = appendQPACKPrefixedInt(nil, 5, 0x20, peer)
	} else if peer > 0 {
		b = appendQPACKPrefixedInt(nil, 5, 0x20, peer)
	}
	if len(b) > 0 {
		if e.stream != nil {
			_, _ = e.stream.Write(b)
		} else {
			e.pendingCapacity = append(e.pendingCapacity, b...)
		}
	}
	e.readyOnce.Do(func() { close(e.ready) })
}

func (e *qpackEncoder) waitCapacity(ctx context.Context) error {
	select {
	case <-e.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * time.Second):
		e.mu.Lock()
		if !e.capacitySet {
			e.capacitySet = true
			e.readyOnce.Do(func() { close(e.ready) })
		}
		e.mu.Unlock()
		return nil
	}
}

func (e *qpackEncoder) evictToFit(extra uint64) {
	for len(e.table) > 0 && e.tableSize+extra > e.capacity {
		old := e.table[0]
		e.table = e.table[1:]
		e.tableSize -= old.size
	}
}

func (e *qpackEncoder) find(name, value string) (uint64, bool) {
	for i := len(e.table) - 1; i >= 0; i-- {
		if e.table[i].name == name && e.table[i].value == value {
			return e.table[i].abs, true
		}
	}
	return 0, false
}

func (e *qpackEncoder) insert(name, value string, instructions *[]byte) (uint64, bool) {
	entrySize := uint64(len(name) + len(value) + 32)
	if e.policy == qpackPolicyFirefox {
		// Firefox only inserts names that are absent from the static table.
		if _, ok := qpackStaticName[name]; ok {
			return 0, false
		}
	}
	if e.capacity < 32 || entrySize > e.capacity {
		return 0, false
	}
	e.evictToFit(entrySize)
	abs := e.insertCount
	e.insertCount++
	e.table = append(e.table, qpEntry{abs: abs, name: name, value: value, size: entrySize})
	e.tableSize += entrySize

	if idx, ok := qpackStaticName[name]; ok && e.policy == qpackPolicyChrome {
		*instructions = appendQPACKPrefixedInt(*instructions, 6, 0xC0, uint64(idx))
		*instructions = appendQPACKValue(*instructions, value, e.policy)
	} else {
		*instructions = appendQPACKLiteralInsert(*instructions, name, value, e.policy)
	}
	return abs, true
}

func (e *qpackEncoder) encodeHeaderBlock(fields []qpField, out io.Writer) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	var instructions []byte
	plans := make([]qpPlan, 0, len(fields))
	useDynamic := e.capacity >= 32 && e.stream != nil
	startInsertCount := e.insertCount

	var maxAbs uint64
	var anyDynamic bool

	for _, f := range fields {
		if idx, ok := qpackStaticPair[f.Name+"\x00"+f.Value]; ok {
			plans = append(plans, qpPlan{kind: qpPlanStaticIndexed, idx: uint64(idx)})
			continue
		}
		if e.policy == qpackPolicyFirefox {
			if idx, ok := qpackStaticName[f.Name]; ok {
				plans = append(plans, qpPlan{kind: qpPlanStaticNameLiteral, idx: uint64(idx), val: f.Value})
				continue
			}
			if useDynamic {
				if abs, ok := e.find(f.Name, f.Value); ok {
					plans = append(plans, qpPlan{kind: qpPlanDynamic, abs: abs, name: f.Name, val: f.Value})
					if !anyDynamic || abs > maxAbs {
						maxAbs = abs
					}
					anyDynamic = true
					continue
				}
				if abs, ok := e.insert(f.Name, f.Value, &instructions); ok {
					plans = append(plans, qpPlan{kind: qpPlanDynamic, abs: abs, name: f.Name, val: f.Value})
					if !anyDynamic || abs > maxAbs {
						maxAbs = abs
					}
					anyDynamic = true
					continue
				}
			}
			plans = append(plans, qpPlan{kind: qpPlanLiteral, name: f.Name, val: f.Value})
			continue
		}

		// Chrome policy: index every field except exact static matches.
		if useDynamic {
			if abs, ok := e.find(f.Name, f.Value); ok {
				plans = append(plans, qpPlan{kind: qpPlanDynamic, abs: abs, name: f.Name, val: f.Value})
				if !anyDynamic || abs > maxAbs {
					maxAbs = abs
				}
				anyDynamic = true
				continue
			}
			if abs, ok := e.insert(f.Name, f.Value, &instructions); ok {
				plans = append(plans, qpPlan{kind: qpPlanDynamic, abs: abs, name: f.Name, val: f.Value})
				if !anyDynamic || abs > maxAbs {
					maxAbs = abs
				}
				anyDynamic = true
				continue
			}
		}
		if idx, ok := qpackStaticName[f.Name]; ok {
			plans = append(plans, qpPlan{kind: qpPlanStaticNameLiteral, idx: uint64(idx), val: f.Value})
		} else {
			plans = append(plans, qpPlan{kind: qpPlanLiteral, name: f.Name, val: f.Value})
		}
	}

	var ric uint64
	if anyDynamic {
		ric = maxAbs + 1
	}
	var base uint64
	if e.policy == qpackPolicyFirefox {
		if ric == 0 {
			base = 0
		} else {
			base = startInsertCount
		}
	} else {
		base = ric
	}

	var block []byte
	var encodedRIC uint64
	if ric > 0 {
		maxEntries := e.capacity / 32
		if maxEntries == 0 {
			maxEntries = 1
		}
		encodedRIC = (ric % (2 * maxEntries)) + 1
	}
	block = appendQPACKPrefixedInt(block, 8, 0x00, encodedRIC)
	if base >= ric {
		block = appendQPACKPrefixedInt(block, 7, 0x00, base-ric)
	} else {
		block = appendQPACKPrefixedInt(block, 7, 0x80, ric-base-1)
	}

	for _, p := range plans {
		switch p.kind {
		case qpPlanStaticIndexed:
			block = appendQPACKPrefixedInt(block, 6, 0xC0, p.idx)
		case qpPlanStaticNameLiteral:
			// 01 N T index(4+), N=0 T=1
			block = appendQPACKPrefixedInt(block, 4, 0x50, p.idx)
			block = appendQPACKValue(block, p.val, e.policy)
		case qpPlanDynamic:
			if p.abs < base {
				rel := base - 1 - p.abs
				block = appendQPACKPrefixedInt(block, 6, 0x80, rel)
			} else {
				block = appendQPACKPrefixedInt(block, 4, 0x10, p.abs-base)
			}
		case qpPlanLiteral:
			block = appendQPACKLiteralField(block, p.name, p.val, e.policy)
		}
	}

	if len(instructions) > 0 {
		if _, err := e.stream.Write(instructions); err != nil {
			return err
		}
	}
	_, err := out.Write(block)
	return err
}

// qpackUsesHuffman reports whether a browser Huffman-encodes a string of raw
// length n whose Huffman encoding is h bytes. Chrome only encodes when that
// shortens the string; Firefox also encodes on a tie (observed on "?1").
func qpackUsesHuffman(policy qpackPolicy, h uint64, n int) bool {
	if policy == qpackPolicyFirefox {
		return h <= uint64(n)
	}
	return h < uint64(n)
}

func appendQPACKString(dst []byte, prefixBits uint8, base byte, s string, policy qpackPolicy) []byte {
	h := hpack.HuffmanEncodeLength(s)
	if qpackUsesHuffman(policy, h, len(s)) {
		dst = appendQPACKPrefixedInt(dst, prefixBits, base|(1<<prefixBits), h)
		return hpack.AppendHuffmanString(dst, s)
	}
	dst = appendQPACKPrefixedInt(dst, prefixBits, base, uint64(len(s)))
	return append(dst, s...)
}

// appendQPACKValue appends the 7-bit-prefixed value string.
func appendQPACKValue(dst []byte, s string, policy qpackPolicy) []byte {
	return appendQPACKString(dst, 7, 0x00, s, policy)
}

// appendQPACKLiteralInsert appends Insert Without Name Reference (01Hxxxxx).
func appendQPACKLiteralInsert(dst []byte, name, value string, policy qpackPolicy) []byte {
	dst = appendQPACKString(dst, 5, 0x40, name, policy)
	return appendQPACKValue(dst, value, policy)
}

// appendQPACKLiteralField appends Literal Field Line With Literal Name
// (001N H xxx).
func appendQPACKLiteralField(dst []byte, name, value string, policy qpackPolicy) []byte {
	dst = appendQPACKString(dst, 3, 0x20, name, policy)
	return appendQPACKValue(dst, value, policy)
}

// qpackStaticTable is RFC 9204 Appendix A.
var qpackStaticTable = [...]qpField{
	{":authority", ""},
	{":path", "/"},
	{"age", "0"},
	{"content-disposition", ""},
	{"content-length", "0"},
	{"cookie", ""},
	{"date", ""},
	{"etag", ""},
	{"if-modified-since", ""},
	{"if-none-match", ""},
	{"last-modified", ""},
	{"link", ""},
	{"location", ""},
	{"referer", ""},
	{"set-cookie", ""},
	{":method", "CONNECT"},
	{":method", "DELETE"},
	{":method", "GET"},
	{":method", "HEAD"},
	{":method", "OPTIONS"},
	{":method", "POST"},
	{":method", "PUT"},
	{":scheme", "http"},
	{":scheme", "https"},
	{":status", "103"},
	{":status", "200"},
	{":status", "304"},
	{":status", "404"},
	{":status", "503"},
	{"accept", "*/*"},
	{"accept", "application/dns-message"},
	{"accept-encoding", "gzip, deflate, br"},
	{"accept-ranges", "bytes"},
	{"access-control-allow-headers", "cache-control"},
	{"access-control-allow-headers", "content-type"},
	{"access-control-allow-origin", "*"},
	{"cache-control", "max-age=0"},
	{"cache-control", "max-age=2592000"},
	{"cache-control", "max-age=604800"},
	{"cache-control", "no-cache"},
	{"cache-control", "no-store"},
	{"cache-control", "public, max-age=31536000"},
	{"content-encoding", "br"},
	{"content-encoding", "gzip"},
	{"content-type", "application/dns-message"},
	{"content-type", "application/javascript"},
	{"content-type", "application/json"},
	{"content-type", "application/x-www-form-urlencoded"},
	{"content-type", "image/gif"},
	{"content-type", "image/jpeg"},
	{"content-type", "image/png"},
	{"content-type", "text/css"},
	{"content-type", "text/html; charset=utf-8"},
	{"content-type", "text/plain"},
	{"content-type", "text/plain;charset=utf-8"},
	{"range", "bytes=0-"},
	{"strict-transport-security", "max-age=31536000"},
	{"strict-transport-security", "max-age=31536000; includesubdomains"},
	{"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
	{"vary", "accept-encoding"},
	{"vary", "origin"},
	{"x-content-type-options", "nosniff"},
	{"x-xss-protection", "1; mode=block"},
	{":status", "100"},
	{":status", "204"},
	{":status", "206"},
	{":status", "302"},
	{":status", "400"},
	{":status", "403"},
	{":status", "421"},
	{":status", "425"},
	{":status", "500"},
	{"accept-language", ""},
	{"access-control-allow-credentials", "FALSE"},
	{"access-control-allow-credentials", "TRUE"},
	{"access-control-allow-headers", "*"},
	{"access-control-allow-methods", "get"},
	{"access-control-allow-methods", "get, post, options"},
	{"access-control-allow-methods", "options"},
	{"access-control-expose-headers", "content-length"},
	{"access-control-request-headers", "content-type"},
	{"access-control-request-method", "get"},
	{"access-control-request-method", "post"},
	{"alt-svc", "clear"},
	{"authorization", ""},
	{"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"},
	{"early-data", "1"},
	{"expect-ct", ""},
	{"forwarded", ""},
	{"if-range", ""},
	{"origin", ""},
	{"purpose", "prefetch"},
	{"server", ""},
	{"timing-allow-origin", "*"},
	{"upgrade-insecure-requests", "1"},
	{"user-agent", ""},
	{"x-forwarded-for", ""},
	{"x-frame-options", "deny"},
	{"x-frame-options", "sameorigin"},
}

var (
	qpackStaticName map[string]int
	qpackStaticPair map[string]int
)

func init() {
	qpackStaticName = make(map[string]int, len(qpackStaticTable))
	qpackStaticPair = make(map[string]int, len(qpackStaticTable))
	for i, f := range qpackStaticTable {
		if _, ok := qpackStaticName[f.Name]; !ok {
			qpackStaticName[f.Name] = i
		}
		key := f.Name + "\x00" + f.Value
		if _, ok := qpackStaticPair[key]; !ok {
			qpackStaticPair[key] = i
		}
	}
}
