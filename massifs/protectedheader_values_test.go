package massifs

import (
	"encoding/hex"
	"errors"
	"testing"
)

// Orderings of verdicts that protocol ADR-0075 fixes and KAT-39 does not pin
// row by row. Each header is {1: -7, 395: 3, -65933: 8} with one label added
// or replaced.
func TestProtectedHeaderValueVerdicts(t *testing.T) {
	// unread builds a header whose label 12 holds the given value.
	unread := func(v string) string { return "a401260c" + v + "19018b033a0001018c08" }
	for _, tc := range []struct {
		name   string
		hex    string
		reason string // empty: accepted
	}{
		{"break with nothing open", unread("ff"), "malformed"},
		{"odd indefinite map at its break", unread("bf01ff"), "malformed"},
		{"chunk of the wrong type", unread("5f6161ff"), "malformed"},
		{"indefinite chunk", unread("5f5fffff"), "malformed"},
		{"wrong-type chunk whose head runs past the end", "a2012619018b" + "5f7a", "malformed"},
		{"missing break", "a2012619018b" + "9f01", "truncated"},
		{"unfinished indefinite string", "a2012619018b5f4101", "truncated"},
		{"empty indefinite string", unread("5fff"), ""},
		{"indefinite map of pairs", unread("bf0102ff"), ""},
		{"text label that is not UTF-8", "a4012619018b033a0001018c0862c32800", ""},
		{"header that is not a map, whatever its head", "9fff", "malformed"},
		{"a label that is not an integer or text, whatever its head", "a1ff", "label_type"},
		{"crit text string beside an absent integer", "a4012602826161187b19018b033a0001018c08", "crit_invalid"},
		{"checkpoint crit lists tree-size-2", "a401260281" + "3a0001018c19018b033a0001018c07", ""},
		{"checkpoint crit lists alg", "a40126028101" + "19018b033a0001018c08", ""},
		{"checkpoint crit lists kid", "a50126028104044101" + "19018b033a0001018c07", "crit_unsupported"},
		{"crit of a text string alone", "a4012602816161" + "19018b033a0001018c08", "crit_unsupported"},
	} {
		raw, err := hex.DecodeString(tc.hex)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_, err = parseProtectedHeader(raw, true)
		var f *headerFault
		switch {
		case tc.reason == "" && err != nil:
			t.Errorf("%s: want accepted, got %v", tc.name, err)
		case tc.reason != "" && (!errors.As(err, &f) || f.reason != tc.reason):
			t.Errorf("%s: want %s, got %v", tc.name, tc.reason, err)
		}
	}
}
