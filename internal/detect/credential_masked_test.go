package detect

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func TestCredentialPlaceholdersFromOtherMaskersAreAlreadyMasked(t *testing.T) {
	t.Parallel()
	scanner := &Credential{}
	for _, tc := range []struct{ name, input string }{
		{"asterisks", "password=********"},
		{"three asterisks", "password=***"},
		{"quoted asterisks", "password='********'"},
		{"JSON asterisks", `{"password":"********"}`},
		{"YAML asterisks", "password: ********\nuser: bob"},
		{"XML asterisks", "<password>********</password>"},
		{"flag asterisks", "--password ********"},
		{"environment asterisks", "PGPASSWORD=******** psql"},
		{"curl user asterisks", "curl -u alice:******** https://example.com"},
		{"cookie asterisks", "set-cookie: session=********"},
		{"bearer asterisks", "Authorization: Bearer ********"},
		{"Rails filter", "password=[FILTERED]"},
		{"JSON Rails filter", `{"password":"[FILTERED]"}`},
		{"masked word", "api_key=[MASKED]"},
		{"lower-case marker", "password=[redacted]"},
		{"angle marker", "password=<redacted>"},
		{"bare marker word", "password=REDACTED"},
		{"net/url Redacted", "https://alice:xxxxx@example.com/x"},
		{"percent-encoded marker", "password=%5BREDACTED%5D"},
		{"lower-case percent-encoded marker", "password=%5bREDACTED%5d"},
		{"percent-encoded marker in userinfo", "url=https://u:%5BREDACTED%5D@example.com/"},
		{"percent-encoded marker after a scheme", "Authorization: Bearer %5BREDACTED%5D"},
		{"Go struct field holding a marker", "{Password:{Value:[REDACTED]}}"},
		{"Go map holding a marker", "map[password:map[value:[REDACTED]]]"},
		{"JSON object holding a marker", `password={"value":"[REDACTED]"}`},
		{"field named like a placeholder", "password={hidden:[REDACTED]}"},
		{"fields named like placeholders", "{Password:{masked:*** filtered:*** redacted:*** xxx:***}}"},
		{"masked cookie pairs", "Cookie: session=***; csrf=***"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := scanner.Scan([]byte(tc.input)); len(got) != 0 {
				t.Errorf("Scan(%q) = %+v, want no finding for an already masked value", tc.input, got)
			}
		})
	}
}

func TestCredentialPlaceholderLookalikesStayCredentials(t *testing.T) {
	t.Parallel()
	scanner := &Credential{}
	for _, tc := range []struct{ name, input, secret string }{
		{"two asterisks", "password=**", "**"},
		{"asterisks around a value", "password=**" + fixturePassword + "**", fixturePassword},
		{"marker word with a suffix", "password=REDACTED" + fixturePassword, fixturePassword},
		{"marker word with a prefix", "password=" + fixturePassword + "REDACTED", fixturePassword},
		{"bracketed other word", "password=[" + fixturePassword + "]", fixturePassword},
		{"x run with a digit", "password=xxxxx1", "xxxxx1"},
		{"mixed x and asterisks", "password=xx**", "xx**"},
		{"truncated percent escape", "password=%5BREDACTED%5", "%5BREDACTED%5"},
		{"struct with a visible field", "{Credentials:{User:alice Pass:[REDACTED]}}", "alice"},
		{"label outside a container", "token=" + fixturePassword + ":[REDACTED]", fixturePassword},
		{"label value beside a marker", `password={"value":"[REDACTED]","old":"` + fixturePassword + `"}`, fixturePassword},
		{"unclosed container", "password={value:[REDACTED] " + fixturePassword, fixturePassword},
		{"label inside a quoted JSON value", `password={"value":"` + fixturePassword + `:***"}`, fixturePassword},
		{"pair inside a quoted JSON value", `password={"value":"` + fixturePassword + `=***"}`, fixturePassword},
		{"label right after a label", "{Password:{value:" + fixturePassword + ":***}}", fixturePassword},
		{"cookie pair with a visible value", "Cookie: session=***; csrf=" + fixturePassword, fixturePassword},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			at := strings.Index(tc.input, tc.secret)
			covered := false
			for _, f := range scanner.Scan([]byte(tc.input)) {
				covered = covered || f.Start <= at && at+len(tc.secret) <= f.End
			}
			if !covered {
				t.Errorf("Scan(%q) left %q uncovered", tc.input, tc.secret)
			}
		})
	}
}

// The property draws space-separated values from placeholders and
// separators inside an object field, which are already masked, then attaches one letter to a random placeholder,
// which makes the value a credential again.
func TestRedactedCredentialValueProperty(t *testing.T) {
	t.Parallel()
	pieces := []string{"[REDACTED]", "[FILTERED]", "<masked>", "HIDDEN", "***", "xxxxx", "%5BREDACTED%5D", " ", ",", `"`, "[", "]"}
	// #nosec G404 -- Fixed seed for reproducible synthetic tests.
	rng := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		count := 1 + rng.IntN(6)
		parts := make([]string, 0, count+1)
		for range count {
			parts = append(parts, pieces[rng.IntN(len(pieces))])
		}
		parts = append(parts, pieces[rng.IntN(7)])
		value := "{field:" + strings.Join(parts, " ") + "}"
		if !redactedCredentialValue([]byte(value)) {
			t.Fatalf("redactedCredentialValue(%q) = false, want true", value)
		}
		at := rng.IntN(len(parts))
		for at < len(parts) && !slices.Contains(pieces[:7], parts[at]) {
			at++
		}
		if at == len(parts) {
			continue
		}
		parts[at] += "a"
		value = "{field:" + strings.Join(parts, " ") + "}"
		if redactedCredentialValue([]byte(value)) {
			t.Fatalf("redactedCredentialValue(%q) = true, want false", value)
		}
	}
}

func TestRedactedCredentialValueDepthLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		depth int
		want  bool
	}{
		{"at the limit", maxMaskedDepth, true},
		{"past the limit", maxMaskedDepth + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			value := strings.Repeat("{", tc.depth) + "***" + strings.Repeat("}", tc.depth)
			if got := redactedCredentialValue([]byte(value)); got != tc.want {
				t.Errorf("redactedCredentialValue(%d nested objects) = %v, want %v", tc.depth, got, tc.want)
			}
		})
	}
}

func TestRedactedCredentialValueNeedsAPlaceholder(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"", " ", "[]", "{}", `""`, "map[]", "{a=}"} {
		if redactedCredentialValue([]byte(value)) {
			t.Errorf("redactedCredentialValue(%q) = true, want false without a placeholder", value)
		}
	}
}

func TestRedactedCredentialValueGrammar(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"placeholders separated by a space and a comma", "*** ,***", true},
		{"placeholders joined without a separator", "***xxx", false},
		{"a short run after a label", "{a:**}", false},
		{"a run of exactly three after a label", "{a:***}", true},
		{"a label starting with an underscore", "{_a:***}", true},
		{"a label starting with a digit", "{1a:***}", false},
		{"a label with hyphens and dots", "{a-b.c:***}", true},
		{"a quoted label", `{"a":***}`, true},
		{"a label after an unclosed quote is quoted content", `{"a:***}`, false},
		{"a quoted placeholder value", `{"a":"***"}`, true},
		{"a quoted label with a value byte", `{"a"b:***}`, false},
		{"a label at the end", "{a:", false},
		{"a pair outside an object", "a=***", true},
		{"a field after a closed list", "{a:[***] b:***}", true},
		{"a field after a closed map inside a list", "[map[a:***] b:***]", false},
		{"a field after a mismatched closer", "{a:(***] b:***}", false},
		{"an unmatched closer", "]***", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := redactedCredentialValue([]byte(tc.value)); got != tc.want {
				t.Errorf("redactedCredentialValue(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestRedactedCredentialSpanRestoresObjects(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, data string
		start, end int
		want       bool
	}{
		{"struct interior", "{a:***}", 1, 6, true},
		{"map interior", "map[a:***]", 4, 9, true},
		{"map without its closer", "map[a:***", 4, 9, false},
		{"brace without its closer", "{a:***", 1, 6, false},
		{"interior without a container", "a:***", 0, 5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := redactedCredentialSpan([]byte(tc.data), tc.start, tc.end); got != tc.want {
				t.Errorf("redactedCredentialSpan(%q, %d, %d) = %v, want %v", tc.data, tc.start, tc.end, got, tc.want)
			}
		})
	}
}
