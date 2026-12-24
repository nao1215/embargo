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

// testing writes a message line by line, so a parallel test can print between
// two lines of it; === NAME then returns to the interrupted message.
func TestGuardLogsResumeInterruptedMessage(t *testing.T) {
	t.Parallel()
	var logs guardLogs
	logs.frame(guardFrameStart, "TestA")
	logs.line([]byte("    a.go:1: first line\n"), 0, 10)
	logs.frame(guardFrameName, "  TestB")
	logs.line([]byte("    b.go:1: other test\n"), 10, 20)
	logs.line([]byte("direct output\n"), 20, 30)
	logs.frame(guardFrameDone, "TestB")
	logs.line([]byte("        not after a name frame\n"), 30, 40)
	logs.frame(guardFrameName, "  TestA")
	logs.line([]byte("        second line\n"), 40, 50)
	logs.frame(guardFrameDone, "TestA")
	logs.frame(guardFrameStart, "TestA")
	logs.line([]byte("        a new run has no message yet\n"), 50, 60)
	logs.frame(guardFrameDone, "TestA")
	logs.frame(guardFrameName, "  TestC")
	logs.line([]byte("        no message was interrupted\n"), 60, 70)
	logs.frame(guardFrameDone, "TestC")
	want := []guardRange{{10, 20}, {0, 10}, {40, 50}}
	if !slices.Equal(logs.hidden, want) || len(logs.pending) != 0 || len(logs.interrupted) != 0 {
		t.Fatalf("hidden %v, pending %v, interrupted %v, want %v", logs.hidden, logs.pending, logs.interrupted, want)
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

func TestGuardLogHeaderFullPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"    /tmp/dir with spaces/probe_test.go:6: safe\n", true},
		{`    C:\dir with spaces\probe_test.go:6: safe` + "\n", true},
		{"    C:/dir with spaces/probe_test.go:6: safe\n", true},
		{"    C:.go:6: drive only\n", true},
		{"    C: x.go:6: drive and space\n", false},
		{"    some words then probe_test.go:6: text\n", false},
		{"     /tmp/extra indent_test.go:6: text\n", false},
	} {
		if got := guardLogHeader([]byte(tc.line)); got != tc.want {
			t.Errorf("guardLogHeader(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestGuardCaptureStopsRecordingLogsAtOverflow(t *testing.T) {
	t.Parallel()
	capture := &guardCapture{policy: guardPolicy(nil), maxBytes: 64, strip: true}
	stdout := &guardStream{capture: capture, index: 0}
	for _, line := range []string{"=== RUN   TestF\n", "    a_test.go:1: kept\n", "    a_test.go:2: past the limit, long enough\n", "    a_test.go:3: dropped\n"} {
		if _, err := stdout.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(capture.logs.pending["TestF"]); got != 1 || !capture.overflow {
		t.Fatalf("pending ranges %d, overflow %v; want 1 and true", got, capture.overflow)
	}
}
