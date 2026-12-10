package embargotest

import (
	"bytes"
	"html"
	"io"
	"slices"
	"testing"

	"github.com/nao1215/embargo"
)

func TestGuardWithholdReplacesOnlyLeakingLines(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, input, want string
		kinds             []string
		lines             int
	}{
		{
			name:  "clean output is replayed unchanged",
			input: "=== RUN   TestClean\nhello\n--- PASS: TestClean (0.00s)\n",
			want:  "=== RUN   TestClean\nhello\n--- PASS: TestClean (0.00s)\n",
		},
		{
			name:  "unrelated failure and framing survive an email",
			input: "    x_test.go:5: got alice@example.com\n    x_test.go:9: unrelated failure\n--- FAIL: TestX (0.00s)\nFAIL\n",
			want:  "    [embargotest: withheld line: email]\n    x_test.go:9: unrelated failure\n--- FAIL: TestX (0.00s)\nFAIL\n",
			kinds: []string{string(embargo.KindEmail)},
			lines: 1,
		},
		{
			name:  "canary and email on one line name both kinds",
			input: "token " + defaultCanary + " for alice@example.com\nnext\n",
			want:  "[embargotest: withheld line: email, fake secret]\nnext\n",
			kinds: []string{"email", "fake secret"},
			lines: 1,
		},
		{
			name:  "a private key withholds every line it covers",
			input: "before\n-----BEGIN PRIVATE KEY-----\nMIIEfake\n-----END PRIVATE KEY-----\nafter\n",
			want:  "before\n[embargotest: withheld line: private_key_pem]\n[embargotest: withheld line: private_key_pem]\n[embargotest: withheld line: private_key_pem]\nafter\n",
			kinds: []string{"private_key_pem"},
			lines: 3,
		},
		{
			name:  "CRLF ending and final line without newline are kept",
			input: "a\r\n\talice@example.com\r\nb\nalice@example.com",
			want:  "a\r\n\t[embargotest: withheld line: email]\r\nb\n[embargotest: withheld line: email]",
			kinds: []string{string(embargo.KindEmail)},
			lines: 2,
		},
		{
			name:  "test2json framing around a withheld line stays",
			input: "\x16=== RUN   TestJSON\n    j_test.go:3: alice@example.com\n\x16--- PASS: TestJSON (0.00s)\n",
			want:  "\x16=== RUN   TestJSON\n    [embargotest: withheld line: email]\n\x16--- PASS: TestJSON (0.00s)\n",
			kinds: []string{string(embargo.KindEmail)},
			lines: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := guardWithhold([]byte(tc.input), guardPolicy(nil))
			if got.failed || got.whole || string(got.data) != tc.want || !slices.Equal(got.kinds, tc.kinds) || got.lines != tc.lines {
				t.Fatalf("got %+v (%q), want %q kinds %v lines %d", got, got.data, tc.want, tc.kinds, tc.lines)
			}
		})
	}
}

func TestGuardWithholdEscapedCanaryAcrossLines(t *testing.T) {
	t.Parallel()
	const canary = "fake+'\"-secret\n-0123456789"
	escaped := html.EscapeString(canary)
	policy := guardPolicy([]Option{WithCanary([]byte(canary)), WithScanner(embargo.NewScanner(embargo.WithKinds()))})
	got := guardWithhold([]byte("before\n"+escaped+"\nafter\n"), policy)
	want := "before\n[embargotest: withheld line: fake secret]\n[embargotest: withheld line: fake secret]\nafter\n"
	if string(got.data) != want || got.lines != 2 || got.whole {
		t.Fatalf("got %q", got.data)
	}
}

// markerDetector reports every "line" substring, the marker's own included.
type markerDetector struct{}

func (markerDetector) Scan(data []byte) []embargo.Finding {
	var findings []embargo.Finding
	for offset := 0; ; {
		index := bytes.Index(data[offset:], []byte("line"))
		if index < 0 {
			return findings
		}
		offset += index
		findings = append(findings, embargo.Finding{Kind: "marker_word", Start: offset, End: offset + 4, Confidence: 1})
		offset += 4
	}
}

func TestGuardWithholdWholeStreamOrFailure(t *testing.T) {
	t.Parallel()
	policy := guardPolicy([]Option{WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(markerDetector{})))})
	got := guardWithhold([]byte("a line\nsafe\n"), policy)
	if !got.whole || got.data != nil || !slices.Equal(got.kinds, []string{"marker_word"}) || got.lines != 1 {
		t.Fatalf("a marker that still leaks must withhold the stream: %+v", got)
	}
	policy.scanner = embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(&panickingGuardDetector{}))
	if got := guardWithhold([]byte("safe\n"), policy); !got.failed || got.data != nil {
		t.Fatalf("scanner failure must withhold the stream: %+v", got)
	}
}

// lineCountDetector reports "first", and "second" only once a marker is in the
// output, as context a detector reads across a withheld line would.
type lineCountDetector struct{}

func (lineCountDetector) Scan(data []byte) []embargo.Finding {
	var findings []embargo.Finding
	if index := bytes.Index(data, []byte("first")); index >= 0 {
		findings = append(findings, embargo.Finding{Kind: "alpha_kind", Start: index, End: index + 5, Confidence: 1})
	}
	if bytes.Contains(data, []byte("[embargotest")) {
		if index := bytes.Index(data, []byte("second")); index >= 0 {
			findings = append(findings, embargo.Finding{Kind: "beta_kind", Start: index, End: index + 6, Confidence: 1})
		}
	}
	return findings
}

func TestGuardWithholdChecksTheReplayAgain(t *testing.T) {
	t.Parallel()
	policy := guardPolicy([]Option{WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(lineCountDetector{})))})
	got := guardWithhold([]byte("first\nsecond\nthird\n"), policy)
	want := "[embargotest: withheld line: alpha_kind]\n[embargotest: withheld line: beta_kind]\nthird\n"
	if string(got.data) != want || got.lines != 2 || !slices.Equal(got.kinds, []string{"alpha_kind", "beta_kind"}) || len(got.leaks) != 1 {
		t.Fatalf("got %+v (%q)", got, got.data)
	}
}

// boomDetector panics on input holding "boom", so only that stream fails.
type boomDetector struct{}

func (boomDetector) Scan(data []byte) []embargo.Finding {
	if bytes.Contains(data, []byte("boom")) {
		panic("scanner failure")
	}
	return nil
}

func TestGuardReplayKeepsTheOtherStream(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		detector embargo.Detector
		name     string
		stdout   string
	}{
		{boomDetector{}, "a scanner failure on stdout", "boom\n"},
		{markerDetector{}, "a leak that withheld lines cannot isolate", "a line\nsafe\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			capture := &guardCapture{data: [2][]byte{[]byte(tc.stdout), []byte("safe diagnostic\n")}}
			policy := guardPolicy([]Option{WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(tc.detector)))})
			var stdout, stderr bytes.Buffer
			if code := guardReplay(capture, policy, [2]io.Writer{&stdout, &stderr}, false); code != 1 || stdout.Len() != 0 || stderr.String() != "safe diagnostic\n" {
				t.Fatalf("code %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestGuardReplayWithholdsTheUnfinishedLineOfACutStream(t *testing.T) {
	t.Parallel()
	// A card number cut off at the limit is no finding, but its start must
	// not be replayed either.
	capture := &guardCapture{data: [2][]byte{[]byte("complete line\ncard 4111 1111"), []byte("done\n")}}
	for _, tc := range []struct {
		name   string
		stdout string
		cut    bool
	}{
		{"cut", "complete line\n" + guardCutMarker, true},
		{"finished", "complete line\ncard 4111 1111", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			if code := guardReplay(capture, guardPolicy(nil), [2]io.Writer{&stdout, &stderr}, tc.cut); code != 0 || stdout.String() != tc.stdout || stderr.String() != "done\n" {
				t.Fatalf("code %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
		})
	}
	var stdout, stderr bytes.Buffer
	leaking := &guardCapture{data: [2][]byte{[]byte(defaultCanary + "\npartial"), nil}}
	if code := guardReplay(leaking, guardPolicy(nil), [2]io.Writer{&stdout, &stderr}, true); code != 1 || stdout.String() != "[embargotest: withheld line: fake secret]\n"+guardCutMarker {
		t.Fatalf("code %d, stdout %q", code, stdout.String())
	}
}

func TestGuardReplayHidesPassingLogsOnStdoutOnly(t *testing.T) {
	t.Parallel()
	line := "    a_test.go:1: note\n"
	capture := &guardCapture{data: [2][]byte{[]byte(line), []byte(line)}}
	capture.logs.hidden = []guardRange{{0, len(line)}}
	var stdout, stderr bytes.Buffer
	if code := guardReplay(capture, guardPolicy(nil), [2]io.Writer{&stdout, &stderr}, false); code != 0 || stdout.Len() != 0 || stderr.String() != line {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

// joinDetector reports "alpha\nbeta" only when the two lines are adjacent.
type joinDetector struct{}

func (joinDetector) Scan(data []byte) []embargo.Finding {
	if i := bytes.Index(data, []byte("alpha\nbeta")); i >= 0 {
		return []embargo.Finding{{Start: i, End: i + len("alpha\nbeta"), Kind: "join_word", Confidence: 1}}
	}
	return nil
}

func TestGuardReplayKeepsLogsWhenHidingThemJoinsALeak(t *testing.T) {
	t.Parallel()
	data := "alpha\n    a_test.go:1: safe\nbeta\n"
	capture := &guardCapture{data: [2][]byte{[]byte(data), nil}}
	capture.logs.hidden = []guardRange{{6, 27}}
	policy := guardPolicy([]Option{WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(joinDetector{})))})
	var stdout, stderr bytes.Buffer
	if code := guardReplay(capture, policy, [2]io.Writer{&stdout, &stderr}, false); code != 0 || stdout.String() != data {
		t.Fatalf("code %d, stdout %q", code, stdout.String())
	}
}
