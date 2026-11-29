package detect

import (
	"slices"
	"strings"
	"testing"
)

// These finite vectors cover alphabet endpoints that random addresses rarely hit.
func TestBech32Alphabet(t *testing.T) {
	t.Parallel()
	for n := range 256 {
		b := byte(n)
		if got, want := bech32CharIndex(b), strings.IndexByte("qpzry9x8gf2tvdw0s3jn54khce6mua7l", b); got != want {
			t.Fatalf("bech32 %x: %d != %d", b, got, want)
		}
	}
	for _, s := range []string{"az", "AZ", "aZ", "Az", "09"} {
		if isBech32ConsistentCase(s) != (s == strings.ToLower(s) || s == strings.ToUpper(s)) {
			t.Fatalf("bech32 case %q", s)
		}
	}
}

func TestBech32HRPExpand(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		hrp  string
		want []int
	}{
		{"empty prefix expands to the separator zero", "", []int{0}},
		{"bc expands to high bits, zero and low bits", "bc", []int{3, 3, 0, 2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := bech32HRPExpand(tc.hrp); !slices.Equal(got, tc.want) {
				t.Errorf("bech32HRPExpand(%q) = %v, want %v", tc.hrp, got, tc.want)
			}
		})
	}
}
