package detect

import (
	"strings"
	"testing"
)

func TestHighEntropySkipsKubernetesGeneratedNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		text string
		want int
	}{
		{`"name":"my-vault-agent-injector-9d457c8b-5pqfx"`, 0},
		{`"pod-name":["my-vault-agent-injector-9d457c8b-5pqfx"]`, 0},
		// A letter such as y or the digit 1 cannot come from the Kubernetes generator.
		{`"name":"my-vault-agent-injector-9d457c8b-5pqfy"`, 1},
		{`"name":"my-vault-agent-injector-9d457c8b-1pqfx"`, 1},
		// Uppercase letters do not occur in DNS-label resource names.
		{`"name":"my-Vault-agent-injector-9d457c8b-5pqfx"`, 1},
	} {
		if got := (&HighEntropy{}).Scan([]byte(tc.text)); len(got) != tc.want {
			t.Errorf("%q: got %v, want %d findings", tc.text, got, tc.want)
		}
	}
}

func TestKubernetesGeneratedNameNeedsAWord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"my-9d457c8b-5pqfx", true},
		// A one-letter or mixed segment is not a human-chosen word.
		{"q-9d457c8b-5pqfx", false},
		{"q7-9d457c8b-5pqfx", false},
		{"-5pqfx", false},
	} {
		if got := kubernetesGeneratedName([]byte(tc.name)); got != tc.want {
			t.Errorf("%q: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestHighEntropySkipsPaginationCursors(t *testing.T) {
	t.Parallel()
	const cursor = "eyJ2IjoibWV0YS5rOHMuaW8vdjEiLCJydiI6NjU3NzY2Nywic3RhcnQiOiJrdWJlcm5ldGVzLWRhc2hib2FyZCJ9"
	for _, tc := range []struct {
		text string
		want int
	}{
		{"/apis/events.k8s.io/v1/events?continue=" + cursor + "&limit=500", 0},
		{`{"cursor":"` + cursor + `"}`, 0},
		{"next_cursor=" + cursor, 0},
		// The same value under any other key is still an opaque candidate.
		{"/callback?state=" + cursor + "&limit=500", 1},
		{"session=" + cursor, 1},
	} {
		if got := (&HighEntropy{}).Scan([]byte(tc.text)); len(got) != tc.want {
			t.Errorf("%q: got %v, want %d findings", tc.text, got, tc.want)
		}
	}
}

func TestEntropyCandidateLimits(t *testing.T) {
	t.Parallel()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	cycle := strings.Repeat(alphabet, 5)
	for _, tc := range []struct {
		name  string
		value string
		want  bool
	}{
		{"the longest accepted candidate has 256 bytes", cycle[:256], true},
		{"a candidate of 257 bytes is too long", cycle[:257], false},
		// Eight bytes twice and sixteen once score exactly 4.5 bits per byte.
		{"a score equal to the minimum entropy is accepted", "AABBCCDDEEFFGGHHabcdefgh01234567", true},
		{"a score below the minimum entropy is rejected", "AAAABBBBCCCCDDDDabcdefgh01234567", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := entropyCandidate([]byte(tc.value)); got != tc.want {
				t.Errorf("entropyCandidate(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestKubernetesGeneratedNameAcceptsEveryAlphabetByte(t *testing.T) {
	t.Parallel()
	// b is the first byte of the generator alphabet.
	if !kubernetesGeneratedName([]byte("web-9d457c8b-bxk2p")) {
		t.Error("a suffix starting with b was not recognized as generated")
	}
}
