package embargotest

import (
	"bytes"
	"slices"
	"testing"
)

func TestGuardLogHeader(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"    doc_test.go:78: safe output\n", true},
		{"    x.go:1: \n", true},
		{"        doc_test.go:78: nested\n", false},
		{"doc_test.go:78: no indent\n", false},
		{"    .go:78: no file\n", false},
		{"    my file.go:78: space\n", false},
		{"    doc_test.go:: no line\n", false},
		{"    doc_test.go:78 no colon\n", false},
		{"    plain output\n", false},
	} {
		if got := guardLogHeader([]byte(tc.line)); got != tc.want {
			t.Errorf("guardLogHeader(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestGuardLogsSettleByResult(t *testing.T) {
	t.Parallel()
	var logs guardLogs
	logs.line([]byte("    a.go:1: before any test\n"), 0, 10)
	logs.frame(guardFrameStart, "TestPass")
	logs.line([]byte("    a.go:2: message\n"), 10, 20)
	logs.line([]byte("        second line\n"), 20, 30)
	logs.line([]byte("direct output\n"), 30, 40)
	logs.line([]byte("        not a continuation\n"), 40, 50)
	logs.frame(guardFrameStart, "TestFail")
	logs.line([]byte("    a.go:3: failure\n"), 50, 60)
	logs.frame(guardFrameName, "  TestPass")
	logs.line([]byte("    a.go:4: late\n"), 60, 70)
	logs.frame(guardFrameStop, "TestPass")
	logs.frame(guardFrameFail, "TestFail")
	logs.frame(guardFrameDone, "TestPass")
	want := []guardRange{{10, 20}, {20, 30}, {60, 70}}
	if !slices.Equal(logs.hidden, want) || len(logs.pending) != 0 {
		t.Fatalf("hidden %v, pending %v, want %v", logs.hidden, logs.pending, want)
	}
}

func TestGuardHide(t *testing.T) {
	t.Parallel()
	data := []byte("keep\n    a.go:1: hide\n    a.go:2: leak\nend")
	rendered := []byte("keep\n    a.go:1: hide\n[embargotest: withheld line: email]\nend")
	hidden := []guardRange{{5, 22}, {22, 40}}
	if got := string(guardHide(data, rendered, hidden)); got != "keep\n[embargotest: withheld line: email]\nend" {
		t.Errorf("guardHide = %q", got)
	}
	if got := guardHide(data, rendered, nil); !bytes.Equal(got, rendered) {
		t.Errorf("guardHide without ranges = %q", got)
	}
	if got := guardHide(data, []byte("one line"), hidden); string(got) != "one line" {
		t.Errorf("guardHide on a replay of another shape = %q", got)
	}
}
