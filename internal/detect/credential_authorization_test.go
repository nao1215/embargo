package detect

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestProxyAuthorizationCredentials(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"Proxy-Authorization", "proxy_authorization", "PROXYAUTHORIZATION"} {
		input := key + ": Basic dXNlcjpodW50ZXIy"
		got := (&Credential{}).Scan([]byte(input))
		if len(got) != 1 || input[got[0].Start:got[0].End] != "dXNlcjpodW50ZXIy" || !SensitiveCredentialKey(key) {
			t.Fatalf("credentials not masked: %v", got)
		}
	}
}

func TestDetectorAuthorizationSchemeProperty(t *testing.T) {
	t.Parallel()
	scanner := &Credential{}
	for n := range 24 {
		secret := fmt.Sprintf("opaqueAuth%02dFixture", n)
		for _, scheme := range []string{tokenSchemeFixture, "Negotiate", "Digest", "AWS4-HMAC-SHA256", bearerSchemeFixture, basicSchemeFixture, "'", "'Quoted'", "`", "`Wrapped`", "'Leading", "`Leading", fmt.Sprintf("Scheme%d!#$%%&'*+-.^_`|~", n)} {
			for _, space := range []string{" ", "\t", "   "} {
				credential := secret
				if scheme == "Digest" {
					credential = `username="fixture", realm="example", response="` + secret + `"`
				}
				if scheme == "AWS4-HMAC-SHA256" {
					credential = "Credential=fixture, SignedHeaders=host, Signature=" + secret
				}
				value := scheme + space + credential
				for count := 1; count <= 3; count++ {
					baseList := strings.TrimSuffix(strings.Repeat(value+", ", count), ", ")
					for _, prefix := range []string{"", "Token [REDACTED], "} {
						list := prefix + baseList
						checkAuthorizationInputs(t, scanner, secret, []string{"Authorization: " + list, "Proxy-Authorization: " + list, `{"msg":` + strconv.Quote("Authorization: "+list) + `}`, fmt.Sprintf("%v", http.Header{authorizationHeaderFixture: {list}}), fmt.Sprintf("%#v", http.Header{authorizationHeaderFixture: {list}})})
					}
				}
			}
		}
	}
}

func TestQuotedAuthorizationExactSpans(t *testing.T) {
	t.Parallel()
	for _, scheme := range []string{bearerSchemeFixture, "bEaReR", basicSchemeFixture, "basic"} {
		for _, space := range []string{" ", "   "} {
			for _, quote := range []string{"\"", "'"} {
				// A quote at the first byte, with no label before it, still opens the value.
				for _, label := range []string{"header=", ""} {
					for _, secret := range []string{"x", "opaqueHeaderFixture"} {
						before := label + quote + scheme + space
						input := before + secret + quote + " public=kept"
						got := (&Credential{}).Scan([]byte(input))
						if len(got) != 1 || got[0].Start != len(before) || got[0].End != len(before)+len(secret) || input[got[0].Start:got[0].End] != secret {
							t.Fatalf("quoted authorization boundary: %q: %+v", input, got)
						}
					}
				}
			}
		}
	}
}

func TestAuthorizationQuotedValueSpans(t *testing.T) {
	t.Parallel()
	for _, quote := range []string{"\"", "'", "`"} {
		for _, scheme := range []string{bearerSchemeFixture, tokenSchemeFixture} {
			for _, value := range []string{"opaqueQuotedFixture", "firstFixture, Basic secondFixture"} {
				before := "Authorization: " + quote + scheme + " "
				input := before + value + quote + " public=kept"
				got := (&Credential{}).Scan([]byte(input))
				if len(got) != 1 || got[0].Start != len(before) || got[0].End != len(before)+len(value) || input[got[0].Start:got[0].End] != value {
					t.Fatalf("quoted authorization consumed public suffix: %q: %+v", input, got)
				}
			}
		}
	}
}

func TestAuthorizationMixedSchemeLists(t *testing.T) {
	t.Parallel()
	for _, first := range []string{tokenSchemeFixture, bearerSchemeFixture, "Negotiate"} {
		for _, next := range []string{"'", "'Quoted'", "`", "`Wrapped`", basicSchemeFixture} {
			for _, separator := range []string{",", ", ", ",\t", ",  \t"} {
				for _, initial := range []string{firstCredentialFixture, credentialMarker} {
					before := "Authorization: " + first + " "
					value := initial + separator + next + " secondFixture"
					input := before + value
					got := (&Credential{}).Scan([]byte(input))
					if len(got) != 1 || got[0].Start != len(before) || got[0].End != len(input) || input[got[0].Start:got[0].End] != value {
						t.Fatalf("mixed authorization list: %q: %+v", input, got)
					}
				}
			}
		}
	}
}

func TestAuthorizationSchemeByteAlphabet(t *testing.T) {
	t.Parallel()
	for n := range 256 {
		b := byte(n)
		want := strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~", rune(b))
		if authSchemeByte(b) != want {
			t.Fatal(n)
		}
	}
}

func checkAuthorizationInputs(t *testing.T, scanner *Credential, secret string, inputs []string) {
	t.Helper()
	for _, input := range inputs {
		findings := scanner.Scan([]byte(input))
		checkCredentialByteCoverage(t, input, secret, findings)
		got := maskCredentialFindings(input, findings)
		if strings.Contains(got, secret) {
			t.Fatalf("credential visible: %q => %q", input, got)
		}
	}
}

func TestAuthorizationSchemeQuote(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data string
		key  string
		end  int
		want bool
	}{
		{"a serialized tab after an Authorization scheme belongs to the decoded view", `'Bearer\tx'`, authorizationKey, 10, true},
		{"a serialized tab does not make another key's quote a scheme quote", `'Bearer\tx'`, passwordKeyFixture, 10, false},
		{"a quote right after the scheme closes the quoted value", `'Token 'x`, authorizationKey, 7, false},
		{"a quote after a list comma that starts another scheme belongs to it", `'Token a, 'Bearer b`, authorizationKey, 10, true},
		{"a quote after a list comma without another scheme closes the value", `'Token a, 'x`, authorizationKey, 10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := authorizationSchemeQuote([]byte(tc.data), 0, tc.end, tc.key); got != tc.want {
				t.Errorf("authorizationSchemeQuote(%q, 0, %d, %q) = %v, want %v", tc.data, tc.end, tc.key, got, tc.want)
			}
		})
	}
}

func TestAuthorizationValueEndStops(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data string
		want int
	}{
		{"a carriage return ends the value", "abc\r\nnext", 3},
		{"a line feed ends the value", "abc\nnext", 3},
		{"a value without a stop runs to the input end", "abc def", 7},
		{"a quote that does not follow an equals sign ends the value", `abc"x`, 3},
		{"a closing parenthesis before a space ends the value", "abc) x", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := authorizationValueEnd([]byte(tc.data), 0); got != tc.want {
				t.Errorf("authorizationValueEnd(%q) = %d, want %d", tc.data, got, tc.want)
			}
		})
	}
}

func TestSerializedAuthorizationEscape(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data string
		end  int
		want bool
	}{
		{"an escaped backslash is serialized", `a\\`, 1, true},
		{"an escaped quote is serialized", `a\"`, 1, true},
		{"an escaped tab is serialized", `a\t`, 1, true},
		{"another escaped letter is not serialized", `a\x`, 1, false},
		{"a backslash at the input end is not serialized", `a\`, 1, false},
		{"a plain byte is not serialized", `ab`, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := serializedAuthorizationEscape([]byte(tc.data), tc.end); got != tc.want {
				t.Errorf("serializedAuthorizationEscape(%q, %d) = %v, want %v", tc.data, tc.end, got, tc.want)
			}
		})
	}
}

func TestAuthorizationListValue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data string
		want int
	}{
		{"a scheme after the comma starts the next list credential", ", Bearer b", len(", Bearer ")},
		{"an auth-param after the comma is not a new credential", ", realm=x", 0},
		{"a serialized tab after the scheme hands the value to the decoded view", `, Bearer\tb`, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := authorizationListValue([]byte(tc.data), 1); got != tc.want {
				t.Errorf("authorizationListValue(%q, 1) = %d, want %d", tc.data, got, tc.want)
			}
		})
	}
}

func TestAuthorizationValueCommaSkipsToTheNextCredential(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		data     string
		wantNext int
		wantStop bool
	}{
		{"a comma before another scheme resumes before its credential", "Basic a, Bearer b", len("Basic a, Bearer"), false},
		{"a comma before an auth-param stays in the value", "Basic a, realm=x", len("Basic a"), false},
		{"a comma before a serialized tab returns the value start", `Basic a, Bearer\tb`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next, stop := authorizationValueComma([]byte(tc.data), 0, len("Basic a"))
			if next != tc.wantNext || stop != tc.wantStop {
				t.Errorf("authorizationValueComma(%q) = %d %v, want %d %v", tc.data, next, stop, tc.wantNext, tc.wantStop)
			}
		})
	}
}
