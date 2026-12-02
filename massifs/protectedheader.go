package massifs

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/x448/float16"
)

// The protected header walker: the one reader of a receipt's protected header,
// for receipts of inclusion and of consistency alike. It implements protocol
// ADR-0072 D6 (core deterministic CBOR, unread labels skipped at any depth
// with deep checks, crit) and D7 (vds required and compared).
//
// Conformance is the 110 protected_headers rows of the KAT-39 vectors
// (testdata/checkpoint-receipt-kat39.json); each reject row names the reason
// a headerFault carries.

// maxUnreadDepth is how deep arrays, maps and tags may nest below a label's
// value, the value itself being depth 0 (ADR-0072 D6.3).
const maxUnreadDepth = 16

var (
	// ErrVDSUnsupported is returned for a protected header whose vds (label
	// 395) is missing, is not an integer, or is not a supported value
	// (ADR-0072 D7). The stable reason is vds_unsupported.
	ErrVDSUnsupported = errors.New("the protected header's vds is missing or not supported")
	// ErrVDSMismatch is returned for a protected header whose vds is an
	// integer other than the trusted value (ADR-0072 D7). The stable reason
	// is vds_mismatch.
	ErrVDSMismatch = errors.New("the protected header's vds differs from the trusted value")
)

// headerFault is a protected header refusal. reason is the stable name the
// vectors use. Every fault is an ErrProtectedHeaderInvalid except the two vds
// reasons, which match their own sentinels.
type headerFault struct {
	reason string
	detail string
}

func (f *headerFault) Error() string {
	if f.detail == "" {
		return fmt.Sprintf("protected header: %s", f.reason)
	}
	return fmt.Sprintf("protected header: %s: %s", f.reason, f.detail)
}

func (f *headerFault) Is(target error) bool {
	switch target {
	case ErrVDSUnsupported:
		return f.reason == "vds_unsupported"
	case ErrVDSMismatch:
		return f.reason == "vds_mismatch"
	case ErrProtectedHeaderInvalid:
		return f.reason != "vds_unsupported" && f.reason != "vds_mismatch"
	}
	return false
}

func fault(reason, detail string, args ...any) *headerFault {
	return &headerFault{reason: reason, detail: fmt.Sprintf(detail, args...)}
}

// protectedHeader is what the walker reads of a receipt's protected header.
type protectedHeader struct {
	alg          int64
	hasAlg       bool
	treeSize2    uint64
	hasTreeSize2 bool
}

// parseProtectedHeader is how a verifier reads a receipt's protected header,
// raw: it walks it under D6, requires the profile's vds under D7, then checks
// crit and reads the labels, in that order of verdicts. fromTrustedState says
// whether the verifier compares with state it already trusts; it picks the
// reason for a different vds (see checkVDS). A header that is empty reads as
// an empty map, and so has no vds.
func parseProtectedHeader(raw []byte, fromTrustedState bool) (protectedHeader, error) {
	labels, err := walkProtectedHeader(raw)
	if err != nil {
		return protectedHeader{}, err
	}
	if err := checkVDS(labels[string(labelVDS)], fromTrustedState); err != nil {
		return protectedHeader{}, err
	}
	return readProtectedHeader(labels)
}

// readProtectedHeaderLabels is parseProtectedHeader without the vds check, for
// the readers that only want a label (ProtectedHeaderAlgorithm,
// ProtectedHeaderTreeSize). The header must still pass the D6 walk and crit.
func readProtectedHeaderLabels(raw []byte) (protectedHeader, error) {
	labels, err := walkProtectedHeader(raw)
	if err != nil {
		return protectedHeader{}, err
	}
	return readProtectedHeader(labels)
}

// walkProtectedHeader walks raw under D6 and returns its labels, keyed by
// their encodings, with their encoded values.
func walkProtectedHeader(raw []byte) (map[string][]byte, error) {
	if len(raw) == 0 {
		return map[string][]byte{}, nil
	}
	w := &headerWalker{b: raw}
	labels, err := w.walkMap()
	if err != nil {
		return nil, err
	}
	if w.pos != len(raw) {
		return nil, fault("trailing_bytes", "%d bytes after the map", len(raw)-w.pos)
	}
	return labels, nil
}

// readProtectedHeader checks crit (D6.4) and reads the labels the package uses.
func readProtectedHeader(labels map[string][]byte) (protectedHeader, error) {
	var h protectedHeader
	if crit, ok := labels[string(labelCrit)]; ok {
		if err := checkCrit(crit, labels); err != nil {
			return h, err
		}
	}
	if v, ok := labels[string(labelAlg)]; ok {
		alg, ok := readInt64(v)
		if !ok {
			return h, fault("alg_not_integer", "the algorithm is not an integer")
		}
		h.alg, h.hasAlg = alg, true
	}
	if v, ok := labels[string(labelTreeSize2)]; ok {
		size, ok := readUint64(v)
		if !ok {
			return h, fault("size_not_uint", "tree-size-2 is not an unsigned integer")
		}
		h.treeSize2, h.hasTreeSize2 = size, true
	}
	return h, nil
}

// The encodings of the labels the walker reads, as they appear as map keys.
var (
	labelAlg       = []byte{0x01}
	labelCrit      = []byte{0x02}
	labelVDS       = []byte{0x19, 0x01, 0x8b}             // 395
	labelTreeSize2 = []byte{0x3a, 0x00, 0x01, 0x01, 0x8c} // -65933
)

// implementedLabels are the labels a receipt's crit may list (D6.4).
var implementedLabels = [][]byte{labelAlg, labelVDS, labelTreeSize2}

// checkVDS applies D7 to the encoded value of label 395, nil when absent. The
// profile has one vds, VDSMMRProfile, so it is the only value accepted. D7
// names two refusals for a different unsigned integer, of any size:
// vds_mismatch for a verifier comparing with state it already trusts
// (fromTrustedState), vds_unsupported for one with none. An absent vds, or
// one that is not an unsigned integer (a negative, a float, a tagged 3), is
// vds_unsupported either way (spec section 1.3).
func checkVDS(v []byte, fromTrustedState bool) error {
	if v == nil {
		return fault("vds_unsupported", "vds is absent")
	}
	w := &headerWalker{b: v}
	h, f := w.readHead()
	if f != nil || w.pos != len(v) || h.major != 0 {
		return fault("vds_unsupported", "vds is not an unsigned integer")
	}
	if h.arg == uint64(VDSMMRProfile) {
		return nil
	}
	if fromTrustedState {
		return fault("vds_mismatch", "vds is not the trusted value %d", VDSMMRProfile)
	}
	return fault("vds_unsupported", "vds is not the supported value %d", VDSMMRProfile)
}

// checkCrit applies D6.4 to the encoded value of label 2: a non-empty array
// of labels, each present in the header, each implemented.
func checkCrit(v []byte, labels map[string][]byte) error {
	r := &headerWalker{b: v}
	h, f := r.readHead()
	if f != nil || h.major != 4 || h.arg == 0 {
		return fault("crit_invalid", "crit is not a non-empty array")
	}
	listed := make([][]byte, 0, h.arg)
	for i := uint64(0); i < h.arg; i++ {
		start := r.pos
		eh, f := r.readHead()
		if f != nil {
			return f
		}
		switch eh.major {
		case 0, 1:
			if eh.arg > math.MaxInt64 {
				return fault("crit_invalid", "a crit label is beyond int64")
			}
		case 3:
			r.pos += int(eh.arg)
		default:
			return fault("crit_invalid", "a crit label is neither an integer nor a text string")
		}
		listed = append(listed, v[start:r.pos])
	}
	for _, l := range listed {
		if _, ok := labels[string(l)]; !ok {
			return fault("crit_invalid", "crit lists a label the header does not carry")
		}
	}
	for _, l := range listed {
		implemented := false
		for _, known := range implementedLabels {
			if bytes.Equal(l, known) {
				implemented = true
			}
		}
		if !implemented {
			return fault("crit_unsupported", "crit lists a label this verifier does not implement")
		}
	}
	return nil
}

// readInt64 reads an encoded item that is exactly an integer in int64.
func readInt64(v []byte) (int64, bool) {
	w := &headerWalker{b: v}
	h, f := w.readHead()
	if f != nil || w.pos != len(v) || h.arg > math.MaxInt64 {
		return 0, false
	}
	switch h.major {
	case 0:
		return int64(h.arg), true
	case 1:
		return -1 - int64(h.arg), true
	}
	return 0, false
}

// readUint64 reads an encoded item that is exactly an unsigned integer.
func readUint64(v []byte) (uint64, bool) {
	w := &headerWalker{b: v}
	h, f := w.readHead()
	if f != nil || w.pos != len(v) || h.major != 0 {
		return 0, false
	}
	return h.arg, true
}

// headerWalker validates CBOR items in place; it decodes nothing.
type headerWalker struct {
	b   []byte
	pos int
}

type itemHead struct {
	major byte
	ai    byte
	arg   uint64
	// indefinite is set for ai 31 on major types 2 to 5, which the caller
	// refuses.
	indefinite bool
}

// readHead reads and validates one item head: shortest form, no reserved
// additional information, simple values from 32 up, nothing truncated.
func (w *headerWalker) readHead() (itemHead, *headerFault) {
	if w.pos >= len(w.b) {
		return itemHead{}, fault("truncated", "no item at offset %d", w.pos)
	}
	ib := w.b[w.pos]
	h := itemHead{major: ib >> 5, ai: ib & 0x1f}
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
		return h, fault("malformed", "additional information 31 on major type %d", h.major)
	default:
		return h, fault("malformed", "reserved additional information %d", h.ai)
	}
	if width > 0 {
		if len(w.b)-w.pos < width {
			return h, fault("truncated", "head cut short")
		}
		for i := 0; i < width; i++ {
			h.arg = h.arg<<8 | uint64(w.b[w.pos+i])
		}
		w.pos += width
	}
	if h.major == 7 {
		if h.ai == 24 && h.arg < 32 {
			return h, fault("malformed", "two-byte simple value %d below 32", h.arg)
		}
		return h, nil
	}
	shortest := (h.ai == 24 && h.arg >= 24) ||
		(h.ai == 25 && h.arg >= 1<<8) ||
		(h.ai == 26 && h.arg >= 1<<16) ||
		(h.ai == 27 && h.arg >= 1<<32) ||
		h.ai < 24
	if !shortest {
		return h, fault("shortest_form", "major %d argument %d is not in its shortest form", h.major, h.arg)
	}
	return h, nil
}

// walkMap walks the header's map: labels are integers within int64 or text
// strings, strictly increasing in bytewise order of their encodings, and each
// value is skipped under the deep rules. It returns each label's encoding
// mapped to the encoding of its value.
func (w *headerWalker) walkMap() (map[string][]byte, *headerFault) {
	h, f := w.readHead()
	if f != nil {
		return nil, f
	}
	if h.major != 5 {
		return nil, fault("not_a_map", "major type %d", h.major)
	}
	if h.indefinite {
		return nil, fault("indefinite_length", "the header map")
	}
	labels := map[string][]byte{}
	var prev []byte
	for i := uint64(0); i < h.arg; i++ {
		key, f := w.readLabel()
		if f != nil {
			return nil, f
		}
		if prev != nil {
			switch c := bytes.Compare(prev, key); {
			case c == 0:
				return nil, fault("duplicate_key", "a label appears twice")
			case c > 0:
				return nil, fault("key_order", "labels are not in bytewise order")
			}
		}
		prev = key
		start := w.pos
		if f := w.skipItem(0); f != nil {
			return nil, f
		}
		labels[string(key)] = w.b[start:w.pos]
	}
	return labels, nil
}

// readLabel reads one protected header label and returns its encoding.
func (w *headerWalker) readLabel() ([]byte, *headerFault) {
	if w.pos >= len(w.b) {
		return nil, fault("truncated", "no label at offset %d", w.pos)
	}
	start := w.pos
	if m := w.b[w.pos] >> 5; m != 0 && m != 1 && m != 3 {
		return nil, fault("label_type", "major type %d is neither an integer nor a text string", m)
	}
	h, f := w.readHead()
	if f != nil {
		return nil, f
	}
	switch h.major {
	case 0, 1:
		if h.arg > math.MaxInt64 {
			return nil, fault("key_beyond_int64", "label argument %d", h.arg)
		}
	case 3:
		if h.indefinite {
			return nil, fault("indefinite_length", "a text string label")
		}
		if f := w.skipString(h, true); f != nil {
			return nil, f
		}
	}
	return w.b[start:w.pos], nil
}

// skipString consumes the content of a byte or text string whose head is h.
func (w *headerWalker) skipString(h itemHead, text bool) *headerFault {
	if h.arg > uint64(len(w.b)-w.pos) {
		return fault("truncated", "a string of %d bytes at offset %d", h.arg, w.pos)
	}
	content := w.b[w.pos : w.pos+int(h.arg)]
	w.pos += int(h.arg)
	if text && !utf8.Valid(content) {
		return fault("invalid_utf8", "a text string is not UTF-8")
	}
	return nil
}

// skipItem validates one item of any type at depth, checking it against the
// rules of D6.3: shortest-form heads, definite lengths, map keys strictly
// increasing in bytewise order, valid UTF-8, shortest-form floats, nesting at
// most maxUnreadDepth.
func (w *headerWalker) skipItem(depth int) *headerFault {
	if depth > maxUnreadDepth {
		return fault("nesting_too_deep", "more than %d levels", maxUnreadDepth)
	}
	h, f := w.readHead()
	if f != nil {
		return f
	}
	if h.indefinite {
		return fault("indefinite_length", "major type %d", h.major)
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
					return fault("duplicate_key", "a map key appears twice")
				case c > 0:
					return fault("key_order", "map keys are not in bytewise order")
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
func checkSimpleOrFloat(h itemHead) *headerFault {
	switch h.ai {
	case 25:
		bits := uint16(h.arg)
		isNaN := bits&0x7c00 == 0x7c00 && bits&0x03ff != 0
		if isNaN && bits != 0x7e00 {
			return fault("shortest_form", "a half-precision NaN other than f97e00")
		}
	case 26:
		f := math.Float32frombits(uint32(h.arg))
		if f != f {
			return fault("shortest_form", "a single-precision NaN")
		}
		if math.Float32bits(float16.Fromfloat32(f).Float32()) == uint32(h.arg) {
			return fault("shortest_form", "a single-precision float a half holds")
		}
	case 27:
		f := math.Float64frombits(h.arg)
		if f != f {
			return fault("shortest_form", "a double-precision NaN")
		}
		if float64(float32(f)) == f {
			return fault("shortest_form", "a double-precision float a single holds")
		}
	}
	return nil
}
