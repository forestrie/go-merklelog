package massifs

import (
	"bytes"
	"errors"
	"fmt"
	"math"
)

// The protected header walker: the one reader of a receipt's protected header,
// for receipts of inclusion and of consistency alike. It implements protocol
// ADR-0072 D6 as ADR-0075 amends it (the map head and its labels are core
// deterministic CBOR; the value of a label it does not read is stepped over,
// checked only for well-formedness and nesting; the values it reads are read
// by value; crit is honoured) and ADR-0072 D7 (vds required and compared).
//
// The walker serves receipt protected headers only. Proof structures, the
// envelope and statement protected headers have their own, strict decoders.
//
// Conformance is the protected_headers rows of the KAT-39 vectors
// (testdata/checkpoint-receipt-kat39.json); each reject row names the reason
// a headerFault carries.

// maxUnreadDepth is how deep arrays, maps and tags may nest below a label's
// value, the value itself being depth 0 (ADR-0072 D6.3, ADR-0075 D1). An
// indefinite-length array or map counts as one level; string chunks none.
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
// reasons, which match their own sentinels. alg_not_integer also matches
// ErrSealVerifyFailed, so it carries two identities.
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
	case ErrSealVerifyFailed:
		// An alg that is not an integer is not ES256 or any algorithm the
		// verifier holds a key for (ADR-0075 D3).
		return f.reason == "alg_not_integer"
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
	algNotInt    bool // lenient reads only: label 1 is present but not an integer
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
	return parseProtectedHeaderAs(raw, fromTrustedState, checkpointHeader)
}

// headerProfile is how a kind of receipt reads its protected header: the
// labels its crit may list (nil: crit is not checked), whether it reads
// tree-size-2, and whether a label 1 that is not an integer is recorded
// instead of refused. Each follows that kind's reference verifier in
// protocol scripts/check-vectors.py at a81bbd4.
type headerProfile struct {
	crit       [][]byte
	readSize   bool
	lenientAlg bool
}

var (
	// checkpointHeader is a receipt of consistency: crit lists {1, 395,
	// -65933}, tree-size-2 is read. The contract's header walk needs a
	// readable integer label 1.
	checkpointHeader = headerProfile{
		crit:     [][]byte{labelAlg, labelVDS, labelTreeSize2},
		readSize: true,
	}
	// inclusionHeader is a receipt of inclusion: crit lists {1, 4, 395} and
	// tree-size-2 is an unread label, stepped over. It refuses on alg later,
	// in the reference's order.
	inclusionHeader = headerProfile{
		crit:       [][]byte{labelAlg, labelKID, labelVDS},
		lenientAlg: true,
	}
	// peakHeader is a peak receipt: the reference checks no crit and reads
	// no tree-size-2.
	peakHeader = headerProfile{lenientAlg: true}
)

// parseProtectedHeaderAs is parseProtectedHeader under profile.
func parseProtectedHeaderAs(raw []byte, fromTrustedState bool, profile headerProfile) (protectedHeader, error) {
	labels, err := walkProtectedHeader(raw)
	if err != nil {
		return protectedHeader{}, err
	}
	if err := checkVDS(labels[string(labelVDS)], fromTrustedState); err != nil {
		return protectedHeader{}, err
	}
	return readProtectedHeader(labels, profile)
}

// readProtectedHeaderLabels is parseProtectedHeader without the vds check, for
// the readers that only want a label (ProtectedHeaderAlgorithm,
// ProtectedHeaderTreeSize). The header must still pass the D6 walk and crit.
func readProtectedHeaderLabels(raw []byte) (protectedHeader, error) {
	labels, err := walkProtectedHeader(raw)
	if err != nil {
		return protectedHeader{}, err
	}
	return readProtectedHeader(labels, checkpointHeader)
}

// walkProtectedHeader walks raw under D6 as ADR-0075 amends it and returns its labels, keyed by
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

// readProtectedHeader checks crit (D6.4) and reads the labels the package
// uses, each by value whatever its encoding (ADR-0075 D3).
func readProtectedHeader(labels map[string][]byte, profile headerProfile) (protectedHeader, error) {
	var h protectedHeader
	if crit, ok := labels[string(labelCrit)]; ok && profile.crit != nil {
		if err := checkCrit(crit, labels, profile.crit); err != nil {
			return h, err
		}
	}
	if v, ok := labels[string(labelAlg)]; ok {
		alg, ok := readInt64(v)
		if !ok && profile.lenientAlg {
			h.algNotInt = true
		} else if !ok {
			return h, fault("alg_not_integer", "the algorithm is not an integer")
		}
		if ok {
			h.alg, h.hasAlg = alg, true
		}
	}
	if v, ok := labels[string(labelTreeSize2)]; ok && profile.readSize {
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
	labelKID       = []byte{0x04}
)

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
	h, f := w.readHead(false)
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

// checkCrit applies D6.4, with implementedLabels the labels the receipt kind's
// profile lists, to the encoded value of label 2: a non-empty array,
// of definite or indefinite length, of labels. Each integer label is read by
// value and must be present in the header; presence is checked before
// support. A text string names a label no verifier implements: it is
// crit_unsupported, and is never compared with the header's labels
// (ADR-0075 D3). The walk has already stepped over the whole value.
func checkCrit(v []byte, labels map[string][]byte, implementedLabels [][]byte) error {
	r := &headerWalker{b: v}
	h, f := r.readHead(false)
	if f != nil || h.major != 4 || (!h.indefinite && h.arg == 0) {
		return fault("crit_invalid", "crit is not a non-empty array")
	}
	var ints [][]byte // each integer label, in its shortest encoding
	hasText := false
	for i := uint64(0); h.indefinite || i < h.arg; i++ {
		if h.indefinite && v[r.pos] == 0xff {
			if i == 0 {
				return fault("crit_invalid", "crit is not a non-empty array")
			}
			break
		}
		start := r.pos
		eh, f := r.readHead(false)
		if f != nil {
			return f
		}
		switch eh.major {
		case 0, 1:
			if eh.arg > math.MaxInt64 {
				return fault("crit_invalid", "a crit label is beyond int64")
			}
			ints = append(ints, appendHead(nil, eh.major, eh.arg))
		case 3:
			hasText = true
			r.pos = start
			if f := r.skipItem(0); f != nil {
				return f
			}
		default:
			return fault("crit_invalid", "a crit label is neither an integer nor a text string")
		}
	}
	for _, l := range ints {
		if _, ok := labels[string(l)]; !ok {
			return fault("crit_invalid", "crit lists a label the header does not carry")
		}
	}
	if hasText {
		return fault("crit_unsupported", "crit lists a text string, which no verifier implements")
	}
	for _, l := range ints {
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

// appendHead appends the shortest-form head of major type m with argument arg.
func appendHead(b []byte, m byte, arg uint64) []byte {
	m <<= 5
	switch {
	case arg < 24:
		return append(b, m|byte(arg))
	case arg < 1<<8:
		return append(b, m|24, byte(arg))
	case arg < 1<<16:
		return append(b, m|25, byte(arg>>8), byte(arg))
	case arg < 1<<32:
		return append(b, m|26, byte(arg>>24), byte(arg>>16), byte(arg>>8), byte(arg))
	}
	return append(b, m|27, byte(arg>>56), byte(arg>>48), byte(arg>>40),
		byte(arg>>32), byte(arg>>24), byte(arg>>16), byte(arg>>8), byte(arg))
}

// readInt64 reads an encoded item that is exactly an integer in int64, in
// any head length.
func readInt64(v []byte) (int64, bool) {
	w := &headerWalker{b: v}
	h, f := w.readHead(false)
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

// readUint64 reads an encoded item that is exactly an unsigned integer, in
// any head length.
func readUint64(v []byte) (uint64, bool) {
	w := &headerWalker{b: v}
	h, f := w.readHead(false)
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
	// indefinite is set for ai 31 on major types 2 to 5.
	indefinite bool
	// isBreak is set for the break code, major type 7 with ai 31.
	isBreak bool
}

// readHead reads one item head, refusing reserved additional information,
// additional information 31 where it has no meaning, simple values below 32
// in two bytes, and truncation. strict also refuses an argument that is not in
// its shortest form: the map head and the labels are read strict, the values
// are not (ADR-0075 D1, D2).
func (w *headerWalker) readHead(strict bool) (itemHead, *headerFault) {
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
		case 7:
			h.isBreak = true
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
	if strict && !shortest {
		return h, fault("shortest_form", "major %d argument %d is not in its shortest form", h.major, h.arg)
	}
	return h, nil
}

// walkMap walks the header's map. Its major type is checked from its first
// byte, before its head (ADR-0075 D2). The head is definite and shortest;
// labels are integers within int64 or text strings, strictly increasing in
// bytewise order of their encodings; each value is stepped over. It returns
// each label's encoding mapped to the encoding of its value.
func (w *headerWalker) walkMap() (map[string][]byte, *headerFault) {
	if w.pos >= len(w.b) {
		return nil, fault("truncated", "no item at offset %d", w.pos)
	}
	if m := w.b[w.pos] >> 5; m != 5 {
		return nil, fault("malformed", "the header is major type %d, not a map", m)
	}
	h, f := w.readHead(true)
	if f != nil {
		return nil, f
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

// readLabel reads one protected header label and returns its encoding. A
// label's major type is checked from its first byte, before its head; a text
// label has a definite length and is not checked as UTF-8.
func (w *headerWalker) readLabel() ([]byte, *headerFault) {
	if w.pos >= len(w.b) {
		return nil, fault("truncated", "no label at offset %d", w.pos)
	}
	start := w.pos
	if m := w.b[w.pos] >> 5; m != 0 && m != 1 && m != 3 {
		return nil, fault("label_type", "major type %d is neither an integer nor a text string", m)
	}
	h, f := w.readHead(true)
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
		if f := w.skipContent(h); f != nil {
			return nil, f
		}
	}
	return w.b[start:w.pos], nil
}

// skipContent consumes the content of a definite-length byte or text string
// whose head is h.
func (w *headerWalker) skipContent(h itemHead) *headerFault {
	if h.arg > uint64(len(w.b)-w.pos) {
		return fault("truncated", "a string of %d bytes at offset %d", h.arg, w.pos)
	}
	w.pos += int(h.arg)
	return nil
}

// skipItem steps over one item of any type at depth (ADR-0075 D1). It checks
// that the item is well-formed CBOR and nests at most maxUnreadDepth, and
// nothing else: not the form of a head, a length's definiteness, a float,
// UTF-8 or a nested map's key order.
func (w *headerWalker) skipItem(depth int) *headerFault {
	if depth > maxUnreadDepth {
		return fault("nesting_too_deep", "more than %d levels", maxUnreadDepth)
	}
	h, f := w.readHead(false)
	if f != nil {
		return f
	}
	if h.isBreak {
		return fault("malformed", "a break with no indefinite item open")
	}
	switch h.major {
	case 2, 3:
		if h.indefinite {
			return w.skipChunks(h.major)
		}
		return w.skipContent(h)
	case 4:
		if h.indefinite {
			return w.skipIndefinite(depth, 1)
		}
		for i := uint64(0); i < h.arg; i++ {
			if f := w.skipItem(depth + 1); f != nil {
				return f
			}
		}
	case 5:
		if h.indefinite {
			return w.skipIndefinite(depth, 2)
		}
		for i := uint64(0); i < h.arg; i++ {
			if f := w.skipItem(depth + 1); f != nil {
				return f
			}
			if f := w.skipItem(depth + 1); f != nil {
				return f
			}
		}
	case 6:
		// Tags are not interpreted: the content is stepped over as an item.
		return w.skipItem(depth + 1)
	}
	return nil
}

// skipChunks steps over the chunks of an indefinite-length string of the given
// major type, and its break. A chunk's major type and whether it is
// indefinite are checked from its first byte, before its head is read.
func (w *headerWalker) skipChunks(major byte) *headerFault {
	for {
		if w.pos >= len(w.b) {
			return fault("truncated", "no break for an indefinite-length string")
		}
		if w.b[w.pos] == 0xff {
			w.pos++
			return nil
		}
		if w.b[w.pos]>>5 != major || w.b[w.pos]&0x1f == 31 {
			return fault("malformed", "a chunk that is not a definite-length string of major type %d", major)
		}
		h, f := w.readHead(false)
		if f != nil {
			return f
		}
		if f := w.skipContent(h); f != nil {
			return f
		}
	}
}

// skipIndefinite steps over the items of an indefinite-length array (per 1) or
// map (per 2) and its break. A map's break must come between pairs.
func (w *headerWalker) skipIndefinite(depth, per int) *headerFault {
	for {
		if w.pos >= len(w.b) {
			return fault("truncated", "no break for an indefinite-length item")
		}
		if w.b[w.pos] == 0xff {
			w.pos++
			return nil
		}
		for i := 0; i < per; i++ {
			if i > 0 {
				if w.pos >= len(w.b) {
					return fault("truncated", "no break for an indefinite-length item")
				}
				if w.b[w.pos] == 0xff {
					return fault("malformed", "an indefinite-length map with an odd number of items")
				}
			}
			if f := w.skipItem(depth + 1); f != nil {
				return f
			}
		}
	}
}
