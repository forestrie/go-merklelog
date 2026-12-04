package massifs

import (
	"bytes"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/x448/float16"
)

// The deterministic item walker checks that a byte string is one CBOR item in
// core deterministic form (RFC 8949 section 4.2.1, ADR-0072 D6.1): shortest
// form heads, definite lengths, map keys strictly increasing in bytewise
// order, valid UTF-8, shortest-form floats, nesting at most maxUnreadDepth.
//
// It is not the receipt protected header's reader. Protocol ADR-0075 relaxes
// that walker (protectedheader.go) to step over the values it does not read.
// This one keeps the strict rule for the raw values of a receipt of
// inclusion's envelope, which are written back verbatim
// (requireDeterministicItem), as ADR-0075 D4 requires.

func detFault(reason, detail string, args ...any) *headerFault {
	return &headerFault{reason: reason, detail: fmt.Sprintf(detail, args...)}
}

// deterministicWalker validates CBOR items in place; it decodes nothing.
type deterministicWalker struct {
	b   []byte
	pos int
}

type detItemHead struct {
	major byte
	ai    byte
	arg   uint64
	// indefinite is set for ai 31 on major types 2 to 5, which the caller
	// refuses.
	indefinite bool
}

// readHead reads and validates one item head: shortest form, no reserved
// additional information, simple values from 32 up, nothing truncated.
func (w *deterministicWalker) readHead() (detItemHead, *headerFault) {
	if w.pos >= len(w.b) {
		return detItemHead{}, detFault("truncated", "no item at offset %d", w.pos)
	}
	ib := w.b[w.pos]
	h := detItemHead{major: ib >> 5, ai: ib & 0x1f}
	w.pos++
	width := 0
	switch {
	case h.ai < 24:
		h.arg = uint64(h.ai)
	case h.ai == 24:
		width = 1
	case h.ai == 25:
		width = 2
	case h.ai == 26:
		width = 4
	case h.ai == 27:
		width = 8
	case h.ai == 31:
		switch h.major {
		case 2, 3, 4, 5:
			h.indefinite = true
			return h, nil
		}
		return h, detFault("malformed", "additional information 31 on major type %d", h.major)
	default:
		return h, detFault("malformed", "reserved additional information %d", h.ai)
	}
	if width > 0 {
		if len(w.b)-w.pos < width {
			return h, detFault("truncated", "head cut short")
		}
		for i := 0; i < width; i++ {
			h.arg = h.arg<<8 | uint64(w.b[w.pos+i])
		}
		w.pos += width
	}
	if h.major == 7 {
		if h.ai == 24 && h.arg < 32 {
			return h, detFault("malformed", "two-byte simple value %d below 32", h.arg)
		}
		return h, nil
	}
	shortest := (h.ai == 24 && h.arg >= 24) ||
		(h.ai == 25 && h.arg >= 1<<8) ||
		(h.ai == 26 && h.arg >= 1<<16) ||
		(h.ai == 27 && h.arg >= 1<<32) ||
		h.ai < 24
	if !shortest {
		return h, detFault("shortest_form", "major %d argument %d is not in its shortest form", h.major, h.arg)
	}
	return h, nil
}

// skipString consumes the content of a byte or text string whose head is h.
func (w *deterministicWalker) skipString(h detItemHead, text bool) *headerFault {
	if h.arg > uint64(len(w.b)-w.pos) {
		return detFault("truncated", "a string of %d bytes at offset %d", h.arg, w.pos)
	}
	content := w.b[w.pos : w.pos+int(h.arg)]
	w.pos += int(h.arg)
	if text && !utf8.Valid(content) {
		return detFault("invalid_utf8", "a text string is not UTF-8")
	}
	return nil
}

// skipItem validates one item of any type at depth, checking it against the
// rules of D6.3: shortest-form heads, definite lengths, map keys strictly
// increasing in bytewise order, valid UTF-8, shortest-form floats, nesting at
// most maxUnreadDepth.
func (w *deterministicWalker) skipItem(depth int) *headerFault {
	if depth > maxUnreadDepth {
		return detFault("nesting_too_deep", "more than %d levels", maxUnreadDepth)
	}
	h, f := w.readHead()
	if f != nil {
		return f
	}
	if h.indefinite {
		return detFault("indefinite_length", "major type %d", h.major)
	}
	switch h.major {
	case 0, 1:
		return nil
	case 2:
		return w.skipString(h, false)
	case 3:
		return w.skipString(h, true)
	case 4:
		for i := uint64(0); i < h.arg; i++ {
			if f := w.skipItem(depth + 1); f != nil {
				return f
			}
		}
		return nil
	case 5:
		var prev []byte
		for i := uint64(0); i < h.arg; i++ {
			start := w.pos
			if f := w.skipItem(depth + 1); f != nil {
				return f
			}
			key := w.b[start:w.pos]
			if prev != nil {
				switch c := bytes.Compare(prev, key); {
				case c == 0:
					return detFault("duplicate_key", "a map key appears twice")
				case c > 0:
					return detFault("key_order", "map keys are not in bytewise order")
				}
			}
			prev = key
			if f := w.skipItem(depth + 1); f != nil {
				return f
			}
		}
		return nil
	case 6:
		// Tags are not interpreted: the content is checked as an item.
		return w.skipItem(depth + 1)
	}
	return checkSimpleOrFloat(h)
}

// checkSimpleOrFloat applies the rules for major type 7: any well-formed
// simple value, and floats only in the shortest form that preserves the
// value, with NaN only as f97e00.
func checkSimpleOrFloat(h detItemHead) *headerFault {
	switch h.ai {
	case 25:
		bits := uint16(h.arg)
		isNaN := bits&0x7c00 == 0x7c00 && bits&0x03ff != 0
		if isNaN && bits != 0x7e00 {
			return detFault("shortest_form", "a half-precision NaN other than f97e00")
		}
	case 26:
		f := math.Float32frombits(uint32(h.arg))
		if f != f {
			return detFault("shortest_form", "a single-precision NaN")
		}
		if math.Float32bits(float16.Fromfloat32(f).Float32()) == uint32(h.arg) {
			return detFault("shortest_form", "a single-precision float a half holds")
		}
	case 27:
		f := math.Float64frombits(h.arg)
		if f != f {
			return detFault("shortest_form", "a double-precision NaN")
		}
		if float64(float32(f)) == f {
			return detFault("shortest_form", "a double-precision float a single holds")
		}
	}
	return nil
}
