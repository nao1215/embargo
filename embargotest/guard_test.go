package embargotest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nao1215/embargo"
)

//nolint:goconst // Keep child modes and their expected diagnostics together.
func TestPackageGuard(t *testing.T) {
	t.Parallel()
	binary := filepath.Join(t.TempDir(), "guard.test.exe")
	// #nosec G204 -- Fixed Go command and test package, output path from TempDir.
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", binary, "./testdata/guard")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, output)
	}
	for _, mode := range []string{"safe", "many", "stdout", "stderr", "slog", "tlog", "detector", "subtest", "panic", "subprocess", "unrelated", "overflow", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			args := []string{}
			if mode == "stdout" {
				args = append(args, "-test.run=^TestPackageOutput$")
			}
			// #nosec G204 -- The binary is built above; arguments select a fixed fixture test.
			cmd := exec.CommandContext(t.Context(), binary, args...)
			cmd.Env = append(os.Environ(), "GUARD_CASE="+mode)
			output, err := cmd.CombinedOutput()
			if (err == nil) != (mode == "safe" || mode == "many") {
				t.Fatalf("wrong verdict: %v %s", err, output)
			}
			if bytes.Contains(output, []byte(defaultCanary)) {
				t.Fatal("guard repeated the canary")
			}
			checkGuardMode(t, mode, output)
		})
	}
	testGuardArguments(t, binary)
	testGuardJSON(t, binary)
}

// checkGuardMode checks the diagnosis and the replay one fixture mode expects.
func checkGuardMode(t *testing.T, mode string, output []byte) {
	t.Helper()
	var want []string
	switch mode {
	case "safe", "many":
		if bytes.Contains(output, []byte("=== RUN")) || bytes.Contains(output, []byte("embargotest:")) {
			t.Fatalf("non-verbose safe run printed framing or a diagnosis: %s", output)
		}
		return
	case "overflow":
		want = []string{guardCutMarker, "embargotest: package output exceeded 128 bytes; output past the limit withheld"}
	case "timeout":
		want = []string{"fast done\n", "embargotest: package timed out after 1s; active tests: TestPackageOutput"}
		if runtime.GOOS != "windows" {
			want = append(want, "SIGQUIT", "guard_test.TestPackageOutput(")
		}
	case "unrelated":
		want = []string{"[embargotest: withheld line: fake secret]\n", "unrelated failure: expected 3 items, got 2", "--- FAIL: TestUnrelatedFailure", "embargotest: leak on stdout (fake secret); withheld 1 line; active tests:"}
	case "subprocess", "detector":
		want = []string{"[embargotest: withheld line: credential]", "embargotest: leak on stdout (credential)"}
	case "subtest":
		want = []string{"TestPackageOutput/leaking_child"}
	case "stdout":
		checkGuardSnapshot(t, output)
	}
	for _, w := range want {
		if !bytes.Contains(output, []byte(w)) {
			t.Fatalf("missing %q in %s", w, output)
		}
	}
	if mode != "overflow" && mode != "timeout" && (!bytes.Contains(output, []byte("active tests:")) || !bytes.Contains(output, []byte("[embargotest: withheld line: "))) {
		t.Fatalf("missing withheld line or diagnosis: %s", output)
	}
}

func testGuardArguments(t *testing.T, binary string) {
	t.Helper()
	for _, tc := range []struct {
		arg     string
		framing bool
	}{{"positional", false}, {verboseFlag, true}, {"-test.v=test2json", true}} {
		t.Run(tc.arg, func(t *testing.T) {
			t.Parallel()
			// #nosec G204 -- Built test fixture, fixed case arguments, no shell.
			cmd := exec.CommandContext(t.Context(), binary, tc.arg)
			cmd.Env = append(os.Environ(), "GUARD_CASE=safe")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child failed: %v %s", err, out)
			}
			if bytes.Contains(out, []byte("=== RUN")) != tc.framing {
				t.Errorf("framing kept = %v, want %v: %s", !tc.framing, tc.framing, out)
			}
			// go test prints the t.Log output of passing tests only with -v.
			for _, logged := range []string{"safe output", "second safe line", "parallel output"} {
				if bytes.Contains(out, []byte(logged)) != tc.framing {
					t.Errorf("passing log %q shown = %v, want %v: %s", logged, !tc.framing, tc.framing, out)
				}
			}
			if tc.arg == "-test.v=test2json" && !bytes.Contains(out, []byte{0x16}) {
				t.Error("test2json framing was lost")
			}
		})
	}
}

// testEvent is the part of a test2json event these tests read.
//
//nolint:tagliatelle // test2json field names are the external schema.
type testEvent struct {
	Action string `json:"Action"`
	Test   string `json:"Test"`
	Output string `json:"Output"`
}

// testGuardJSON runs the fixture as go test -json does and checks that every
// converted line is a JSON event and the unrelated failure keeps its event.
func testGuardJSON(t *testing.T, binary string) {
	t.Helper()
	t.Run("test2json", func(t *testing.T) {
		t.Parallel()
		// #nosec G204 -- Fixed Go tool, the fixture built above and fixed arguments.
		cmd := exec.CommandContext(t.Context(), "go", "tool", "test2json", "-p", "guard", binary, "-test.v=test2json")
		cmd.Env = append(os.Environ(), "GUARD_CASE=unrelated")
		out, err := cmd.Output()
		if err == nil || bytes.Contains(out, []byte(defaultCanary)) {
			t.Fatalf("verdict %v or canary in %s", err, out)
		}
		failed, withheld := false, false
		for line := range bytes.Lines(out) {
			var event testEvent
			if err := json.Unmarshal(line, &event); err != nil {
				t.Fatalf("invalid JSON event %q: %v", line, err)
			}
			failed = failed || (event.Action == "fail" && event.Test == "TestUnrelatedFailure")
			withheld = withheld || strings.Contains(event.Output, "[embargotest: withheld line: fake secret]")
		}
		if !failed || !withheld {
			t.Fatalf("fail event %v, withheld output %v: %s", failed, withheld, out)
		}
	})
}

func checkGuardSnapshot(t *testing.T, output []byte) {
	t.Helper()
	for line := range bytes.SplitSeq(output, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("embargotest: leak")) {
			continue
		}
		want, err := os.ReadFile("testdata/guard-failure.golden")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(append(bytes.Clone(line), '\n'), want) {
			t.Fatal("Guard diagnostic snapshot changed")
		}
		return
	}
	t.Fatal("Guard diagnostic missing")
}

func TestGuardForgedTestNamesNeverReachDiagnostics(t *testing.T) {
	t.Parallel()
	const attacker = "opaque-private-value-not-known-to-detectors"
	for _, prefix := range []string{"=== RUN   ", "\x16=== RUN   "} {
		data := []byte(prefix + attacker + "\n" + defaultCanary)
		got := guardTests(guardCaptured(t, data), 0, []embargo.Finding{{Start: len(prefix) + len(attacker) + 1, End: len(data)}}, guardPolicy([]Option{WithCanary([]byte(attacker))}))
		if strings.Contains(got, attacker) {
			t.Fatal("untrusted stream framing echoed input into a Guard diagnostic")
		}
	}
}

//nolint:goconst // Child modes match the independent supervisor cases below.
func TestGuardCaptureChild(t *testing.T) {
	t.Parallel()
	mode := os.Getenv("EMBARGO_CAPTURE_CHILD")
	switch mode {
	case "safe":
		if _, err := fmt.Fprintln(os.Stdout, "public output"); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintln(os.Stderr, "public diagnostic"); err != nil {
			t.Fatal(err)
		}
	case "leak":
		if _, err := fmt.Fprintln(os.Stdout, defaultCanary); err != nil {
			t.Fatal(err)
		}
	case "overflow":
		if _, err := fmt.Fprintln(os.Stdout, strings.Repeat("public output", 512)); err != nil {
			t.Fatal(err)
		}
	case "failure":
		t.Error("intentional child failure")
	case "wait":
		<-t.Context().Done()
	}
}

type rejectedReplay struct{}

func (rejectedReplay) Write([]byte) (int, error) { return 0, errors.New("sink closed") }

func TestGuardCaptureAndReplay(t *testing.T) {
	t.Parallel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"safe", "leak", "overflow", "failure", "wait", "start-failure", "write-failure", "scanner-failure"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			policy := guardPolicy(nil)
			policy.maxBytes = 1024
			ctx := t.Context()
			if mode == "wait" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			binary := executable
			if mode == "start-failure" {
				binary = executable + ".missing"
			}
			// #nosec G204 -- The executable is this test binary, or its deliberately nonexistent sibling.
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestGuardCaptureChild$", "-test.v")
			cmd.Env = append(os.Environ(), "EMBARGO_CAPTURE_CHILD="+mode)
			if mode == "scanner-failure" {
				policy.scanner = embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(&panickingGuardDetector{}))
			}
			var stdout, stderr bytes.Buffer
			var code int
			if mode == "write-failure" {
				code = guardCommand(ctx, cmd, policy, false, rejectedReplay{}, &stderr)
			} else {
				code = guardCommand(ctx, cmd, policy, false, &stdout, &stderr)
			}
			if (code == 0) != (mode == "safe") {
				t.Fatalf("unexpected exit %d", code)
			}
			if mode == "safe" && (!strings.Contains(stdout.String(), "public output") || !strings.Contains(stderr.String(), "public diagnostic")) {
				t.Fatal("safe output was lost")
			}
			if strings.Contains(stdout.String(), defaultCanary) {
				t.Fatal("leak was replayed")
			}
		})
	}
}

type panickingGuardDetector struct{}

func (*panickingGuardDetector) Scan([]byte) []embargo.Finding { panic("must not escape") }

func TestGuardNamesAndPolicy(t *testing.T) {
	t.Parallel()
	policy := guardPolicy([]Option{nil, WithMaxBytes(16), WithTimeout(time.Second)})
	if policy.invalid || policy.maxBytes != 16 || policy.timeout != time.Second {
		t.Fatal("guard options lost")
	}
	if !guardPolicy([]Option{WithMaxBytes(-1)}).invalid {
		t.Fatal("invalid guard option accepted")
	}
}

func TestGuardSharedOutputLimit(t *testing.T) {
	t.Parallel()
	capture := &guardCapture{maxBytes: 64}
	writers := [2]*guardStream{{capture: capture, index: 0}, {capture: capture, index: 1}}
	var wg sync.WaitGroup
	for _, writer := range writers {
		wg.Go(func() {
			for range 10 {
				n, err := writer.Write([]byte("abcdefgh"))
				if n != 8 || err != nil {
					t.Error("short capture write")
				}
			}
		})
	}
	wg.Wait()
	if !capture.overflow || capture.retained != 64 || len(capture.data[0])+len(capture.data[1]) != 64 {
		t.Fatal("shared byte limit was lost")
	}
}

func modelTraces[T any](t *testing.T, name string) [][]T {
	t.Helper()
	// #nosec G304 -- Only the two fixed local model names are passed by these tests.
	data, err := os.ReadFile("../tests/models/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Traces [][]T `json:"traces"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Traces) != 64 {
		t.Fatal("missing model traces")
	}
	return fixture.Traces
}

type recorderState struct {
	Op       string `json:"op"`
	Writers  []int  `json:"writers"`
	Expected []int  `json:"expected"`
	Size     int    `json:"size"`
	Checked  bool   `json:"checked"`
	Failed   bool   `json:"failed"`
	Reported bool   `json:"reported"`
	Errors   int    `json:"errors"`
	Which    int    `json:"which"`
}

func TestGuardModelChild(t *testing.T) {
	t.Parallel()
	raw := os.Getenv("EMBARGO_MODEL_CHILD")
	if raw == "" {
		return
	}
	var trace []guardState
	if err := json.Unmarshal([]byte(raw), &trace); err != nil {
		os.Exit(9)
	}
	for _, state := range trace {
		chunk := []byte("public-model-output-padding-0000\n")
		if state.Op == "leak" {
			chunk = []byte(defaultCanary + "\n")
		}
		if state.Op == "safe" || state.Op == "leak" {
			var out io.Writer = os.Stdout
			if state.Which == 1 {
				out = os.Stderr
			}
			if _, err := out.Write(chunk); err != nil {
				os.Exit(8)
			}
		}
		if state.Op == "timeout" {
			// Ignore every signal that can be ignored, SIGQUIT included, and
			// wait for the kill that bounds Guard, so no goroutine dump
			// changes the modeled stderr size.
			signal.Ignore()
			// Tell the parent the modeled output is written, so its deadline
			// does not race with this process starting on a slow runner.
			// #nosec G703 -- The parent test names a file in its own temporary directory.
			if err := os.WriteFile(os.Getenv("EMBARGO_MODEL_READY"), nil, 0o600); err != nil {
				os.Exit(6)
			}
			// Bounded, so a child whose parent was killed (for example by a
			// mutation timeout) exits.
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			<-ctx.Done()
			cancel()
			os.Exit(7)
		}
		if state.Op == "exitFailure" {
			os.Exit(2)
		}
	}
	os.Exit(0)
}

// deadlineAfterFile returns a context that ends once path exists, as Guard's
// deadline would after the child wrote its output, or after ten seconds.
func deadlineAfterFile(t *testing.T, path string) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	go func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := os.Stat(path); err == nil {
					cancel()
					return
				}
			}
		}
	}()
	return ctx
}

//nolint:gocognit,paralleltest,tparallel // Replay each trace sequentially; child timing and process-wide pipes are part of the model.
func TestQuintGuardReplay(t *testing.T) {
	t.Parallel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for i, trace := range modelTraces[guardState](t, "guard") {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			capture := &guardCapture{maxBytes: 4 * int64(modelChunk)}
			var last guardState
			for _, state := range trace {
				if state.Op == "safe" || state.Op == "leak" {
					writer := &guardStream{capture: capture, index: state.Which}
					if _, err := writer.Write(bytes.Repeat([]byte("x"), modelChunk)); err != nil {
						t.Fatal(err)
					}
				}
				if capture.retained != int64((state.Sizes[0]+state.Sizes[1])*modelChunk) || capture.overflow != state.Overflow {
					t.Fatal("capture differs from model")
				}
				last = state
			}
			if last.Phase != 2 {
				return
			} // Finite trace ended before the child exited.
			//nolint:errchkjson // Keep marshal errors explicit under errcheck if serialized types evolve.
			raw, err := json.Marshal(trace)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			ready := filepath.Join(t.TempDir(), "ready")
			if last.Timeout {
				ctx = deadlineAfterFile(t, ready)
			}
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestGuardModelChild$")
			cmd.Env = append(os.Environ(), "EMBARGO_MODEL_CHILD="+string(raw), "EMBARGO_MODEL_READY="+ready)
			policy := guardPolicy([]Option{WithMaxBytes(4 * int64(modelChunk)), WithTimeout(time.Second)})
			if last.ScannerFailed {
				policy.scanner = embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(&panickingGuardDetector{}))
			}
			var stdout, stderr bytes.Buffer
			code := guardCommand(ctx, cmd, policy, false, &stdout, &stderr)
			if code != last.Code {
				t.Fatalf("exit %d != %d", code, last.Code)
			}
			for stream, output := range [][]byte{stdout.Bytes(), stderr.Bytes()} {
				checkModelReplay(t, &last, stream, output)
			}
		})
	}
}

// modelChunk is the size of one modeled write: a line of the canary or of
// public output, newline included.
const modelChunk = len(defaultCanary) + 1

// checkModelReplay checks one replayed stream against the final model state:
// one line per retained chunk, where the leaking ones of a withheld stream are
// markers.
func checkModelReplay(t *testing.T, last *guardState, stream int, output []byte) {
	t.Helper()
	if bytes.Contains(output, []byte(defaultCanary)) {
		t.Fatalf("stream %d: the canary was replayed", stream)
	}
	if !slices.Contains(last.Replay, stream) {
		if len(output) != 0 {
			t.Fatalf("stream %d: replayed %q, want nothing", stream, output)
		}
		return
	}
	lines := slices.Collect(bytes.Lines(output))
	const leakMarker = "[embargotest: withheld line: fake secret]\n"
	for i, line := range lines {
		cut := i == len(lines)-1 && string(line) == guardCutMarker
		if bytes.Contains(line, []byte("embargo-fake")) || (len(line) != modelChunk && string(line) != leakMarker && !cut) {
			t.Fatalf("stream %d: line %q is neither a retained chunk nor a marker", stream, line)
		}
	}
	// Past the limit, the order in which the two pipes reach the capture
	// decides which writes it retains, so only the safety properties above
	// hold. Otherwise each retained chunk is one line.
	if last.Overflow {
		return
	}
	marked := slices.ContainsFunc(lines, func(line []byte) bool { return string(line) == leakMarker })
	if len(lines) != last.Sizes[stream] || marked != slices.Contains(last.Withheld, stream) {
		t.Fatalf("stream %d: replay %q differs from model %+v", stream, output, last)
	}
}

func TestGuardParentAndInvalidAPI(t *testing.T) {
	t.Parallel()
	if Guard(nil) != 1 {
		t.Fatal("nil test runner accepted")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"safe", "leak"} {
		var out, diagnostic bytes.Buffer
		code := guardParent(executable, []string{"-test.run=^TestGuardParentChild$", "-test.v", "--", mode}, guardPolicy(nil), false, &out, &diagnostic)
		if (code == 0) != (mode == "safe") || strings.Contains(out.String(), defaultCanary) || strings.Contains(diagnostic.String(), defaultCanary) {
			t.Fatalf("supervisor verdict=%d out=%s diagnostic=%s", code, out.String(), diagnostic.String())
		}
		if mode == "safe" && !strings.Contains(out.String(), "public supervisor output") {
			t.Fatal("safe child output was lost")
		}
	}
}

func TestGuardParentChild(t *testing.T) {
	t.Parallel()
	if os.Getenv("EMBARGO_PACKAGE_GUARD") != "child" {
		return
	}
	message := "public supervisor output"
	if os.Args[len(os.Args)-1] == "leak" {
		message = defaultCanary
	}
	if _, err := fmt.Fprintln(os.Stdout, message); err != nil {
		t.Fatal(err)
	}
}

func TestGuardWithoutExecutable(t *testing.T) {
	t.Parallel()
	unavailable := func() (string, error) { return "", errors.New("no executable") }
	if code := guardSupervise(&testing.M{}, unavailable, nil); code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
}

// verboseFlag is the flag go test -v passes to a test binary.
const verboseFlag = "-test.v"

func TestGuardParseFlags(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		args    []string
		verbose bool
		timeout time.Duration
	}{
		{"no flags", nil, false, 0},
		{"bare -test.v", []string{verboseFlag}, true, 0},
		{"explicit true", []string{"-test.v=true"}, true, 0},
		{"go test -json", []string{"--test.v=test2json"}, true, 0},
		{"last occurrence wins", []string{"-test.v=true", "-test.v=false"}, false, 0},
		{"value of a string flag is not a flag", []string{"-test.run", verboseFlag}, false, 0},
		{"timeout with equals", []string{"-test.timeout=2m"}, false, 2 * time.Minute},
		{"timeout as next argument", []string{"-test.timeout", "3m", verboseFlag}, true, 3 * time.Minute},
		{"invalid timeout", []string{"-test.timeout=soon"}, false, 0},
		{"timeout without value", []string{"-test.timeout"}, false, 0},
		{"positional argument ends flags", []string{"positional", verboseFlag}, false, 0},
		{"double dash ends flags", []string{"--", verboseFlag}, false, 0},
		{"single dash ends flags", []string{"-", verboseFlag}, false, 0},
		{"unknown flag ends flags", []string{"-unknown.flag", verboseFlag}, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := guardParseFlags(tc.args, flag.CommandLine.Lookup)
			if got.verbose != tc.verbose || got.timeout != tc.timeout {
				t.Fatalf("got %+v, want verbose %v timeout %v", got, tc.verbose, tc.timeout)
			}
		})
	}
}

func TestGuardDefaultTimeoutFollowsTestTimeout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		test, got time.Duration
	}{
		{"no -test.timeout", 0, 5 * time.Minute},
		{"negative", -time.Second, 5 * time.Minute},
		{"one minute margin", 2 * time.Minute, 3 * time.Minute},
		{"go test default", 10 * time.Minute, 11 * time.Minute},
		{"saturates", math.MaxInt64 - time.Second, math.MaxInt64},
		{"maximum", math.MaxInt64, math.MaxInt64},
	} {
		if got := guardDefaultTimeout(tc.test); got != tc.got {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.got)
		}
	}
	if got := newPolicy(guardDefaultTimeout(time.Minute), []Option{WithTimeout(time.Second)}).timeout; got != time.Second {
		t.Fatalf("WithTimeout lost to -test.timeout: %v", got)
	}
}

func TestGuardStripsOnlyItsOwnFraming(t *testing.T) {
	t.Parallel()
	capture := &guardCapture{policy: guardPolicy(nil), maxBytes: 160, strip: true}
	stdout := &guardStream{capture: capture, index: 0}
	write := func(data string) {
		t.Helper()
		if _, err := stdout.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	for range 1000 {
		write("=== RUN   TestMany/case\n    --- PASS: TestMany/case (0.00s)\n=== NAME  TestMany\n")
	}
	write("=== RUN   TestOut\nout\n=== PAUSE TestOut\n=== CONT  TestOut\n--- SKIP: TestSkip (0.00s)\n")
	write("=== RUN   TestOut/alice@example.com\n--- FAIL: TestOut (0.00s)\n    failure detail\n=== RU")
	write("N   TestSplit\n")
	want := "out\n=== RUN   TestOut/alice@example.com\n--- FAIL: TestOut (0.00s)\n    failure detail\n"
	if capture.overflow || string(capture.data[0]) != want || capture.retained != int64(len(want)) {
		t.Fatalf("overflow %v, retained %d, capture %q", capture.overflow, capture.retained, capture.data[0])
	}
	// TestOut ran around "out" and, resumed, around the kept frame of its subtest.
	if len(capture.spans) != 2 || slices.ContainsFunc(capture.spans, func(span guardSpan) bool { return span.name != "TestOut" }) {
		t.Fatalf("spans without output were kept: %+v", capture.spans)
	}
	if got := guardTests(capture, 0, []embargo.Finding{{Start: 0, End: 3}}, guardPolicy(nil)); got != "TestOut" {
		t.Fatalf("attribution after stripping: %q", got)
	}
	if got := guardNames(capture.open, guardPolicy(nil)); got != "TestSplit, [redacted test name]" {
		t.Fatalf("open tests: %q", got)
	}
}

func TestGuardParseFlagsWithShortBooleanFlag(t *testing.T) {
	t.Parallel()
	short := flag.NewFlagSet("short", flag.ContinueOnError)
	short.Bool("x", false, "a one-letter boolean flag")
	short.Bool("test.v", false, "verbose")
	if got := guardParseFlags([]string{"-x", verboseFlag}, short.Lookup); !got.verbose {
		t.Fatal("a two-byte flag ended parsing")
	}
}

func TestGuardEmptyStderrWriteIsNotOutput(t *testing.T) {
	t.Parallel()
	capture := &guardCapture{maxBytes: 64}
	stdout := &guardStream{capture: capture, index: 0}
	stderr := &guardStream{capture: capture, index: 1}
	for _, step := range []struct {
		stream *guardStream
		data   string
	}{{stdout, "=== RUN   TestQuiet\n"}, {stderr, ""}, {stdout, "--- PASS: TestQuiet (0.00s)\n"}} {
		if _, err := step.stream.Write([]byte(step.data)); err != nil {
			t.Fatal(err)
		}
	}
	if len(capture.stderrWrites) != 0 || len(capture.spans) != 0 {
		t.Fatalf("an empty write kept state: writes %v, spans %v", capture.stderrWrites, capture.spans)
	}
}

func TestGuardKeepsFramingWhenTheCanarySpansLines(t *testing.T) {
	t.Parallel()
	canary := "=== RUN   Secret\nvalue-tail-0123456"
	policy := guardPolicy([]Option{WithCanary([]byte(canary))})
	capture := newGuardCapture(policy, true)
	if _, err := (&guardStream{capture: capture, index: 0}).Write([]byte(canary + "\n")); err != nil {
		t.Fatal(err)
	}
	if !containsCanary(capture.data[0], policy.needles) {
		t.Errorf("stripping a frame line removed the start of a canary: %q", capture.data[0])
	}
}
