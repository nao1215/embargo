package detect

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

// These finite vectors cover alphabet endpoints that random addresses rarely hit.
func TestBase58Alphabet(t *testing.T) {
	t.Parallel()
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	for n := range 256 {
		b := byte(n)
		if got, want := base58CharIndex(b), strings.IndexByte(alphabet, b); got != want {
			t.Fatalf("base58 %x: %d != %d", b, got, want)
		}
		if isBase58Char(b) != strings.ContainsRune(alphabet, rune(b)) {
			t.Fatalf("base58 byte %x", b)
		}
	}
	for _, s := range []string{"0", "O", "I", "l", "!"} {
		if _, ok := base58Decode(s); ok {
			t.Fatalf("invalid base58 %q", s)
		}
	}
}

func TestBase58ChecksumRejectsShortInput(t *testing.T) {
	t.Parallel()
	if validateBase58Checksum([]byte{1, 2, 3, 4}) {
		t.Fatal("short checksum accepted")
	}
}

func TestBase58DecodeKeepsLeadingZeros(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		input string
		want  []byte
	}{
		{"empty input decodes to no bytes", "", []byte{}},
		{"each leading one is a zero byte", "11", []byte{0, 0}},
		{"leading ones precede the decoded value", "112", []byte{0, 0, 1}},
		{"the largest digit is fifty-seven", "z", []byte{57}},
		{"two digits carry into a second byte", "5R", []byte{1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := base58Decode(tc.input)
			if !ok || !bytes.Equal(got, tc.want) {
				t.Errorf("base58Decode(%q) = %v, %v, want %v, true", tc.input, got, ok, tc.want)
			}
		})
	}
}

func TestBase58ChecksumAcceptsOneBytePayload(t *testing.T) {
	t.Parallel()
	// One payload byte followed by its four checksum bytes.
	decoded := make([]byte, 0, 5)
	decoded = append(decoded, 0x2a)
	first := sha256.Sum256(decoded)
	second := sha256.Sum256(first[:])
	decoded = append(decoded, second[:4]...)
	if !validateBase58Checksum(decoded) {
		t.Fatalf("checksum of %x rejected", decoded)
	}
	decoded[len(decoded)-1] ^= 1
	if validateBase58Checksum(decoded) {
		t.Fatalf("altered checksum of %x accepted", decoded)
	}
}
