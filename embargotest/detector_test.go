package embargotest

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nao1215/embargo"
)

func TestEmptyRegisteredStreamCannotPass(t *testing.T) {
	t.Parallel()
	probe := &probeTB{TB: t}
	recorder := New(probe)
	recorder.Writer("registered")
	recorder.Expect("registered", func([]byte) bool { return true })
	if recorder.Check() {
		t.Fatal("a registered stream without logged bytes passed")
	}
	probe.finish()
}

func TestDetectorPolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		text string
		opts []Option
		pass bool
	}{
		//nolint:goconst // Independent scenarios keep their fixture and expected error literals local.
		{name: "default detects email", text: "alice@example.com"},
		{name: "kind allowance", opts: []Option{WithAllowedKinds(embargo.KindEmail)}, text: "alice@example.com", pass: true},
		{name: "exact value allowance", opts: []Option{WithAllowedValues("alice@example.com")}, text: "alice@example.com", pass: true},
		{name: "an email allowance ignores case", opts: []Option{WithAllowedValues("ALICE@example.com")}, text: "alice@example.com", pass: true},
		{name: "selected scanner", opts: []Option{WithScanner(embargo.NewScanner(embargo.WithKinds(embargo.KindPAN)))}, text: "alice@example.com", pass: true},
		//nolint:goconst // Independent scenarios keep their fixture and expected error literals local.
		{name: "nil scanner", opts: []Option{WithScanner(nil)}, text: "accepted"},
		{name: "empty kind", opts: []Option{WithAllowedKinds("")}, text: "accepted"},
		{name: "empty value", opts: []Option{WithAllowedValues("")}, text: "accepted"},
		{name: "canary cannot be allowed", opts: []Option{WithAllowedValues(defaultCanary)}, text: defaultCanary},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &probeTB{TB: t}
			r := New(p, tc.opts...)
			write(t, r, "private-sink-name", []byte(tc.text))
			r.Expect("private-sink-name", func(data []byte) bool { return string(data) == tc.text })
			if r.Check() != tc.pass {
				t.Fatal("unexpected detector verdict")
			}
			p.finish()
			for _, message := range p.messages {
				if strings.Contains(message, tc.text) {
					t.Fatal("failure reflected captured text")
				}
			}
			if !tc.pass && tc.text != "accepted" && !strings.Contains(strings.Join(p.messages, "\n"), "private-sink-name") {
				t.Fatalf("failure did not name the sink: %q", p.messages)
			}
		})
	}
}

type overlapDetector struct{}

func (overlapDetector) Scan(data []byte) []embargo.Finding {
	return []embargo.Finding{{Kind: "custom", Start: 0, End: len(data), Confidence: 1}}
}

type panicDetector struct{}

func (panicDetector) Scan([]byte) []embargo.Finding { panic("private-panic-text") }

func TestDetectorOverlapAndPanic(t *testing.T) {
	t.Parallel()
	for _, custom := range []embargo.Detector{overlapDetector{}, panicDetector{}} {
		p := &probeTB{TB: t}
		r := New(p, WithScanner(embargo.NewScanner(embargo.WithKinds(embargo.KindEmail), embargo.WithDetector(custom))), WithAllowedKinds(embargo.KindEmail))
		write(t, r, "out", []byte("alice@example.com"))
		r.Expect("out", func([]byte) bool { return true })
		if r.Check() {
			t.Fatal("allowed email hid a different overlapping finding or scanner failure")
		}
		p.finish()
		for _, message := range p.messages {
			if strings.Contains(message, "private-panic-text") {
				t.Fatal("scanner panic leaked")
			}
		}
	}
}

func TestDetectorSeesInformationalHeaders(t *testing.T) {
	t.Parallel()
	p := &probeTB{TB: t}
	r := New(p)
	w := r.HTTP("response")
	w.Header().Set("X-Contact", "alice@example.com")
	w.WriteHeader(http.StatusEarlyHints)
	w.Header().Del("X-Contact")
	w.WriteHeader(http.StatusOK)
	r.Expect("response/status", func(data []byte) bool { return string(data) == "200" })
	if r.Check() {
		t.Fatal("informational header escaped detector check")
	}
	p.finish()
}

func TestInformationalHeadersConsumeTotalBudget(t *testing.T) {
	t.Parallel()
	probe := &probeTB{TB: t}
	recorder := New(probe, WithMaxBytes(256), WithTimeout(time.Second))
	response := recorder.HTTP("response")
	response.Header().Set("X-Result", strings.Repeat("x", 80))
	for range 4 {
		response.WriteHeader(http.StatusEarlyHints)
	}
	response.Header().Del("X-Result")
	response.WriteHeader(http.StatusOK)
	recorder.Expect("response/status", func(data []byte) bool { return string(data) == "200" })
	if recorder.Check() {
		t.Fatal("repeated interim output exceeded the total budget but passed")
	}
	probe.finish()
}

type nilPanicDetector struct{}

//nolint:govet // Exercise pre-Go-1.21 nil-panic recovery under GODEBUG=panicnil=1.
func (nilPanicDetector) Scan([]byte) []embargo.Finding { panic(nil) }

func TestNilPanicCompatibility(t *testing.T) {
	t.Setenv("GODEBUG", "panicnil=1")
	const validator = "validator"
	//nolint:paralleltest // Parent changes process-global GODEBUG; keep these subtests sequential.
	for _, kind := range []string{"scanner", validator} {
		t.Run(kind, func(t *testing.T) {
			probe := &probeTB{TB: t}
			scanner := embargo.NewScanner(embargo.WithKinds())
			if kind == "scanner" {
				scanner = embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(nilPanicDetector{}))
			}
			recorder := New(probe, WithScanner(scanner))
			write(t, recorder, "out", []byte("accepted"))
			recorder.Expect("out", func([]byte) bool {
				if kind == validator {
					panic(nil) //nolint:govet // Verify expectation failure in nil-panic compatibility mode.
				}
				return true
			})
			if recorder.Check() {
				t.Fatal("panic(nil) was accepted as a completed check")
			}
			probe.finish()
			want := "embargotest: scanner failed"
			if kind == validator {
				want = "embargotest: content expectation not met: out"
			}
			if len(probe.messages) != 1 || probe.messages[0] != want {
				t.Fatal("panic(nil) must produce only the fixed failure message")
			}
		})
	}
}

func TestDefaultRecorderExcludesOptInKinds(t *testing.T) {
	t.Parallel()
	const data = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW 123-45-6789"
	for _, all := range []bool{false, true} {
		probe := &probeTB{TB: t}
		var options []Option
		if all {
			options = append(options, WithScanner(embargo.NewScanner(embargo.WithAll())))
		}
		recorder := New(probe, options...)
		write(t, recorder, "defaults", []byte(data))
		recorder.Expect("defaults", func(actual []byte) bool { return string(actual) == data })
		if recorder.Check() == all {
			t.Fatalf("all=%t returned the wrong default verdict", all)
		}
		probe.finish()
	}
}

// otherAddressLine is captured output with an address that differs from the sink name.
const otherAddressLine = "user bob@example.com"

// unprintableSinkFailure is the failure for an email under a rejected sink name.
const unprintableSinkFailure = "embargotest: sensitive data appeared in captured output: a sink with an unprintable name (email at line 1 column 6)"

func TestFailureNamesSinkAndKindWithoutData(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, sink, text, want string
	}{
		{"finding", "app.log", "user alice@example.com", "embargotest: sensitive data appeared in captured output: app.log (email at line 1 column 6)"},
		{"sink name with a finding", "alice@example.com", otherAddressLine, unprintableSinkFailure},
		{"sink name with spaces", "my sink", otherAddressLine, unprintableSinkFailure},
		{"long sink name", strings.Repeat("s", 65), otherAddressLine, unprintableSinkFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &probeTB{TB: t}
			r := New(p)
			write(t, r, tc.sink, []byte(tc.text))
			r.Expect(tc.sink, func([]byte) bool { return true })
			if r.Check() {
				t.Fatal("finding accepted")
			}
			p.finish()
			if len(p.messages) != 1 || p.messages[0] != tc.want {
				t.Fatalf("messages = %q, want %q", p.messages, tc.want)
			}
		})
	}
	t.Run("canary in the sink name", func(t *testing.T) {
		t.Parallel()
		p := &probeTB{TB: t}
		r := New(p)
		sink := string(r.Canary())
		write(t, r, sink, r.Canary())
		r.Expect(sink, func([]byte) bool { return true })
		r.Check()
		p.finish()
		if joined := strings.Join(p.messages, "\n"); strings.Contains(joined, sink) || !strings.Contains(joined, "a sink with an unprintable name") {
			t.Fatalf("messages = %q", p.messages)
		}
	})
}

type spacedKindDetector struct{}

func (spacedKindDetector) Scan(data []byte) []embargo.Finding {
	if string(data) != "opaque fixture" {
		return nil
	}
	return []embargo.Finding{{Kind: "my kind", Start: 0, End: len(data), Confidence: 1}}
}

func TestFailureReplacesAnUnprintableKind(t *testing.T) {
	t.Parallel()
	p := &probeTB{TB: t}
	r := New(p, WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(spacedKindDetector{}))))
	write(t, r, "app.log", []byte("opaque fixture"))
	r.Expect("app.log", func([]byte) bool { return true })
	r.Check()
	p.finish()
	if want := "embargotest: sensitive data appeared in captured output: app.log (custom kind at line 1 column 1)"; len(p.messages) != 1 || p.messages[0] != want {
		t.Fatalf("messages = %q, want %q", p.messages, want)
	}
}

// namedKindDetector reports the opaque fixture under its own kind.
type namedKindDetector embargo.Kind

func (d namedKindDetector) Scan(data []byte) []embargo.Finding {
	if string(data) != "opaque fixture" {
		return nil
	}
	return []embargo.Finding{{Kind: embargo.Kind(d), Start: 0, End: len(data), Confidence: 1}}
}

func TestFailureKindLengthLimitIsInclusive(t *testing.T) {
	t.Parallel()
	longest := strings.Repeat("k", 64)
	for _, tc := range []struct {
		name, kind, want string
	}{
		{name: "a 64-byte kind is printed", kind: longest, want: longest + " at line 1 column 1"},
		{name: "a 65-byte kind is replaced", kind: longest + "k", want: "custom kind at line 1 column 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &probeTB{TB: t}
			r := New(p, WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(namedKindDetector(tc.kind)))))
			write(t, r, "app.log", []byte("opaque fixture"))
			r.Expect("app.log", func([]byte) bool { return true })
			r.Check()
			p.finish()
			if want := "embargotest: sensitive data appeared in captured output: app.log (" + tc.want + ")"; len(p.messages) != 1 || p.messages[0] != want {
				t.Fatalf("messages = %q, want %q", p.messages, want)
			}
		})
	}
}

func TestFailureLocatesFindingsByLineAndColumn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, text, want string
	}{
		{"one finding on the first line", "user alice@example.com", "app.log (email at line 1 column 6)"},
		{"findings on later lines", "start\nuser alice@example.com\ncard 4111111111111111 ok", "app.log (email at line 2 column 6; pan at line 3 column 6)"},
		{"many findings of one kind", "a@example.com b@example.com\nc@example.com\nd@example.com e@example.com", "app.log (email at line 1 column 1, line 1 column 15, line 2 column 1 and 2 more)"},
		{"canary in a line", "token " + defaultCanary + "\n", ""},
		{"canary at the start", defaultCanary + " was logged", "line 1 column 1"},
		{"canary percent-encoded on a later line", "start\nnext=" + percentEveryByte(defaultCanary) + "\n", "line 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &probeTB{TB: t}
			r := New(p)
			write(t, r, "app.log", []byte(tc.text))
			r.Expect("app.log", func([]byte) bool { return true })
			if r.Check() {
				t.Fatal("finding accepted")
			}
			p.finish()
			want := "embargotest: sensitive data appeared in captured output: " + tc.want
			switch tc.want {
			case "":
				want = "embargotest: the fake secret appeared in captured output: app.log at line 1 column 7"
			case "line 2", "line 1 column 1":
				want = "embargotest: the fake secret appeared in captured output: app.log at " + tc.want
			}
			if !slices.Contains(p.messages, want) {
				t.Errorf("messages = %q, want one of them %q", p.messages, want)
			}
		})
	}
}

func TestAllowedValuesIgnoreCaseOnlyWhereKindsDo(t *testing.T) {
	t.Parallel()
	const checksummed = "0x52908400098527886E0F7030069857D2E4169EE7"
	for _, tc := range []struct {
		name, allowed, output string
		pass                  bool
	}{
		{"EIP-55 address allowed by its lower-case form", strings.ToLower(checksummed), "payout " + checksummed, true},
		{"lower-case address allowed by its EIP-55 form", checksummed, "payout " + strings.ToLower(checksummed), true},
		{"email domain in another case", "alice@example.com", "user Alice@Example.COM", true},
		{"email with the last letter of the alphabet in upper case", "zoe@example.com", "user ZOE@example.com", true},
		{"IPv6 address in another case", "2001:db8::abcd", "peer 2001:DB8::ABCD", true},
		{"IBAN in lower case", "DE89370400440532013000", "iban de89370400440532013000", true},
		{"BIC in lower case", "DEUTDEFF", "bic deutdeff", true},
		{"credential differing only in case stays a finding", "password=Hunter2abc", "password=hunter2abc", false},
		{"a non-ASCII letter that lowers to ASCII is not folded", "\u212Aate@example.com", "user kate@example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &probeTB{TB: t}
			r := New(p, WithScanner(embargo.NewScanner(embargo.WithAll())), WithAllowedValues(tc.allowed))
			write(t, r, "app.log", []byte(tc.output))
			r.Expect("app.log", func([]byte) bool { return true })
			if got := r.Check(); got != tc.pass {
				t.Errorf("Check() = %v, want %v; messages %q", got, tc.pass, p.messages)
			}
			p.finish()
		})
	}
}

// percentEveryByte escapes every byte, as a character-by-character encoder does.
func percentEveryByte(text string) string {
	escaped := make([]string, 0, len(text))
	for i := range len(text) {
		escaped = append(escaped, fmt.Sprintf("%%%02X", text[i]))
	}
	return strings.Join(escaped, "")
}

func TestFailurePositionsStayFastForManyFindings(t *testing.T) {
	t.Parallel()
	line := "a@example.com\n"
	output := []byte(strings.Repeat(line, int(defaultMaxBytes)/len(line)))
	p := &probeTB{TB: t}
	r := New(p)
	write(t, r, "app.log", output)
	r.Expect("app.log", func([]byte) bool { return true })
	r.Check()
	p.finish()
	want := "embargotest: sensitive data appeared in captured output: app.log (email at line 1 column 1, line 2 column 1, line 3 column 1 and " + strconv.Itoa(len(output)/len(line)-3) + " more)"
	if !slices.Contains(p.messages, want) {
		t.Errorf("messages = %q, want %q", p.messages, want)
	}
}

// pseudonym accepts the keyed-hash pseudonyms an application writes for a
// session ID, h: and eight hex digits, which change every run.
func pseudonym(_ embargo.Kind, value string) bool {
	return len(value) == len("h:00000000") && strings.HasPrefix(value, "h:") && strings.Trim(value[2:], "0123456789abcdef") == ""
}

func TestAllowedValueFunc(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, output string
		opts         []Option
		pass         bool
	}{
		{"a pseudonym under a credential key", "session_id=h:3fa9c2d1", []Option{WithAllowedValueFunc(pseudonym)}, true},
		{"a real session value", "session_id=q7Zp2LmX9vR4tY8w", []Option{WithAllowedValueFunc(pseudonym)}, false},
		{"without the option", "session_id=h:3fa9c2d1", nil, false},
		{"a predicate never allows the canary", "session_id=" + defaultCanary, []Option{WithAllowedValueFunc(func(embargo.Kind, string) bool { return true })}, false},
		{"predicates accumulate", "session_id=h:3fa9c2d1 email=alice@example.com", []Option{WithAllowedValueFunc(pseudonym), WithAllowedValueFunc(func(kind embargo.Kind, _ string) bool { return kind == embargo.KindEmail })}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &probeTB{TB: t}
			r := New(p, tc.opts...)
			write(t, r, "app.log", []byte(tc.output))
			r.Expect("app.log", func([]byte) bool { return true })
			if got := r.Check(); got != tc.pass {
				t.Errorf("Check() = %v, want %v; messages %q", got, tc.pass, p.messages)
			}
			p.finish()
		})
	}
}

func TestAllowedValueFuncRejectsNilAndContainsPanics(t *testing.T) {
	t.Parallel()
	p := &probeTB{TB: t}
	New(p, WithAllowedValueFunc(nil)).Check()
	p.finish()
	if len(p.messages) == 0 || p.messages[0] != "embargotest: invalid options: WithAllowedValueFunc" {
		t.Errorf("nil predicate messages = %q", p.messages)
	}
	p = &probeTB{TB: t}
	r := New(p, WithAllowedValueFunc(func(embargo.Kind, string) bool { panic("private-panic-text") }))
	write(t, r, "app.log", []byte("user alice@example.com"))
	r.Expect("app.log", func([]byte) bool { return true })
	if r.Check() {
		t.Error("a panicking predicate passed")
	}
	p.finish()
	if !slices.Contains(p.messages, "embargotest: scanner failed") || strings.Contains(strings.Join(p.messages, "\n"), "private-panic-text") {
		t.Errorf("panicking predicate messages = %q", p.messages)
	}
}
