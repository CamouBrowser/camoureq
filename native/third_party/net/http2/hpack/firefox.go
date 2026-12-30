package hpack

// Firefox's header compressor, Http2Compressor in netwerk/protocol/http/Http2Compression.cpp.

// firefoxShortCookie is the length from which Firefox lets a cookie into the dynamic table.
const firefoxShortCookie = 20

// appendFirefox appends f to e.buf as Http2Compressor::ProcessHeader writes it.
func (e *Encoder) appendFirefox(f HeaderField) {
	index, match := e.searchFirefox(f)
	switch {
	case f.Sensitive, f.Name == "authorization", f.Name == "cookie" && len(f.Value) < firefoxShortCookie:
		e.buf = appendFirefoxLiteral(e.buf, f, index, 4, 0x10)
	case f.Name == ":path", !match && (f.Size() > e.dynTab.maxSize/2 || e.dynTab.maxSize < 128):
		e.buf = appendFirefoxLiteral(e.buf, f, index, 4, 0)
	case match:
		e.buf = appendIndexed(e.buf, index)
	default:
		e.buf = appendFirefoxLiteral(e.buf, f, index, 6, 0x40)
		e.dynTab.add(f)
	}
}

// searchFirefox walks the static and then the dynamic table and stops at the first full match. Without
// one the name reference is the last entry with the name, where other encoders take the first: 5 and
// not 4 for a :path, and the oldest dynamic entry before any static one.
func (e *Encoder) searchFirefox(f HeaderField) (index uint64, match bool) {
	static, dynamic := staticTable.len(), e.dynTab.table.len()
	for i := range static + dynamic {
		var entry HeaderField
		if i < static {
			entry = staticTable.entry(i)
		} else {
			entry = e.dynTab.table.entry(dynamic - 1 - (i - static)) // the newest entry comes first
		}
		if entry.Name == f.Name {
			index = uint64(i + 1)
			if entry.Value == f.Value {
				return index, true
			}
		}
	}
	return index, false
}

// appendFirefoxLiteral appends f with a name reference, or its name when index is 0. Firefox always
// writes Huffman codes, where other encoders do so only when it makes the string shorter.
func appendFirefoxLiteral(dst []byte, f HeaderField, index uint64, prefix, kind byte) []byte {
	first := len(dst)
	dst = appendVarInt(dst, prefix, index)
	dst[first] |= kind
	if index == 0 {
		dst = appendHuffman(dst, f.Name)
	}
	return appendHuffman(dst, f.Value)
}

func appendHuffman(dst []byte, s string) []byte {
	first := len(dst)
	dst = appendVarInt(dst, 7, HuffmanEncodeLength(s))
	dst[first] |= 0x80
	return AppendHuffmanString(dst, s)
}
