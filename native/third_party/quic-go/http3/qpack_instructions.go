package http3

// wholeEncoderInstructions returns how many bytes of b are complete QPACK encoder instructions (RFC 9204,
// section 4.3). A stream hands over whatever has arrived, so the last one may be cut off anywhere, and the
// decoder takes a cut-off instruction for a broken one.
func wholeEncoderInstructions(b []byte) int {
	whole := 0
	for whole < len(b) {
		rest, ok := b[whole:], false
		switch first := rest[0]; {
		case first&0x80 != 0: // insert with name reference: the name's index, the value
			if _, rest, ok = prefixedInt(rest, 6); ok {
				rest, ok = skipString(rest, 7)
			}
		case first&0x40 != 0: // insert with literal name: the name, the value
			if rest, ok = skipString(rest, 5); ok {
				rest, ok = skipString(rest, 7)
			}
		default: // set the table's capacity, or duplicate an entry: one number
			_, rest, ok = prefixedInt(rest, 5)
		}
		if !ok {
			break
		}
		whole = len(b) - len(rest)
	}
	return whole
}

// skipString is what follows a string whose length has an n-bit prefix, and whether all of it is there.
func skipString(b []byte, n uint8) ([]byte, bool) {
	length, rest, ok := prefixedInt(b, n)
	if !ok || length > uint64(len(rest)) {
		return nil, false
	}
	return rest[length:], true
}

// prefixedInt reads an integer with an n-bit prefix (RFC 7541, section 5.1), and whether all of it is there.
// One too long for 64 bits counts as whole, for the decoder to refuse.
func prefixedInt(b []byte, n uint8) (uint64, []byte, bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	limit := uint64(1)<<n - 1
	value := uint64(b[0]) & limit
	b = b[1:]
	if value < limit {
		return value, b, true
	}
	for shift := 0; len(b) > 0; shift += 7 {
		more := b[0]&0x80 != 0
		if shift < 63 {
			value += uint64(b[0]&0x7f) << shift
		}
		b = b[1:]
		if !more || shift >= 63 {
			return value, b, true
		}
	}
	return 0, nil, false
}
