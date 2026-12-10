package embargotest

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Guard runs a package under an output supervisor. Use
// os.Exit(embargotest.Guard(m)) as the body of TestMain. The child keeps the
// process environment, default slog logger and stdout/stderr descriptors; the
// parent captures their real output, including t.Log, panics and inherited child
// descriptors. No process-global writers or loggers are replaced.
//
// Options use the Recorder policy, but Guard needs no expectations. Total
// retained output is 1 MiB. The deadline is one minute past a nonzero
// -test.timeout, so go test's own timeout reports the running tests first, or
// 5 minutes without one; WithTimeout replaces it. Output is replayed only after
// checking: each line holding the fake canary or a detector finding, and every
// line a multi-line finding covers, is replaced by a fixed marker such as
// "[embargotest: withheld line: email]", and other lines, failures and go test
// framing are kept, so test2json and go test -json still parse them. A leak
// fails the package with a summary naming the stream, the kinds and the tests
// active in observed Go framing at the leak, after checking each name for
// canaries, detector findings and permitted characters. Parallel tests and
// independently drained pipes prevent exact attribution to a writer.
//
// A scanner failure withholds that whole stream, as does a leak that markers
// cannot isolate to lines. Output over the limit or a test binary that does not
// exit cleanly fails the package; the output retained before that is checked
// and replayed in the same way. At the deadline the child gets SIGQUIT, so the
// Go runtime prints the running goroutines, or is killed on Windows and Plan 9;
// the output is then checked and replayed and the active tests are named. In
// all three cases the last line of each stream may be unfinished, and a value
// it begins cannot be checked, so it is replaced by
// "[embargotest: withheld line: cut off]". Each case has its own message.
//
// Guard passes -test.v=true to the child to observe framing. Without -test.v
// on the command line, the === RUN, === PAUSE, === CONT, === NAME, --- PASS
// and --- SKIP lines this adds are dropped before replay and do not count
// toward the limit; --- FAIL lines stay. The t.Log output of tests that pass or
// skip is still checked but, as go test does without -v, not replayed, unless
// a line of it was withheld. Test names in the framing are scanned
// like any output, so a subtest named after a fixture email or card number
// fails the package: allow the value with WithAllowedValues or use a neutral
// name. Explicit -test.v=false suppresses passing t.Log output; test2json
// framing is preserved. Independently redirected subprocess output and output
// before TestMain are outside this boundary. Fixtures must use the configured
// public fake canary. The default scanner omits unlabelled entropy tokens;
// supply a scanner with WithAll to include them. Allowances can exempt
// intentional public values. The internal supervisor environment variable is
// reserved and must not be set.
func Guard(m *testing.M, opts ...Option) int {
	if os.Getenv(guardChildEnv) == "child" {
		return m.Run()
	}
	return guardSupervise(m, os.Executable, opts)
}

// guardChildEnv marks a process that Guard, or Run, already supervises, so a
// TestMain Guard in it runs the tests directly.
const guardChildEnv = "EMBARGO_PACKAGE_GUARD"

// guardSupervise starts the parent side of Guard; executable locates the test
// binary to rerun.
func guardSupervise(m *testing.M, executable func() (string, error), opts []Option) int {
	flags := guardParseFlags(os.Args[1:], flag.CommandLine.Lookup)
	policy := newPolicy(guardDefaultTimeout(flags.timeout), opts)
	if m == nil || policy.invalid {
		guardMessage("embargotest: invalid package guard options")
		return 1
	}
	path, err := executable()
	if err != nil {
		guardMessage("embargotest: guard executable unavailable")
		return 1
	}
	args := append([]string{"-test.v=true"}, os.Args[1:]...)
	return guardParent(path, args, policy, !flags.verbose, os.Stdout, os.Stderr)
}

// guardFlags are the test flags of the original command line that change
// what Guard does.
type guardFlags struct {
	timeout time.Duration
	verbose bool
}

// guardParseFlags reads -test.v and -test.timeout from args as the flag
// package will parse them in the child: parsing stops at the first non-flag
// argument, at "--" and at a flag lookup does not know, and a flag that is not
// boolean takes the next argument when it has no "=". The last occurrence
// wins. A -test.v without a value, or with one strconv.ParseBool does not read
// as false, such as test2json, asks for verbose output.
func guardParseFlags(args []string, lookup func(string) *flag.Flag) guardFlags {
	var flags guardFlags
	for rest := args; ; {
		name, value, hasValue, next, ok := guardNextFlag(rest, lookup)
		if !ok {
			return flags
		}
		switch name {
		case "test.v":
			enabled, err := strconv.ParseBool(value)
			flags.verbose = !hasValue || err != nil || enabled
		case "test.timeout":
			if timeout, err := time.ParseDuration(value); err == nil {
				flags.timeout = timeout
			}
		}
		rest = next
	}
}

// guardNextFlag splits the first flag off args with its value, if any, and
// returns the arguments after it; ok is false where parsing stops.
func guardNextFlag(args []string, lookup func(string) *flag.Flag) (name, value string, hasValue bool, rest []string, ok bool) {
	if len(args) == 0 || len(args[0]) < 2 || args[0][0] != '-' || args[0] == "--" {
		return "", "", false, nil, false
	}
	name, value, hasValue = strings.Cut(strings.TrimPrefix(args[0][1:], "-"), "=")
	defined := lookup(name)
	if defined == nil {
		return "", "", false, nil, false
	}
	if boolean, isBool := defined.Value.(interface{ IsBoolFlag() bool }); hasValue || (isBool && boolean.IsBoolFlag()) {
		return name, value, hasValue, args[1:], true
	}
	if len(args) == 1 {
		return "", "", false, nil, false
	}
	return name, args[1], true, args[2:], true
}

// guardDefaultTimeout is the deadline of Guard without WithTimeout: one minute
// past a positive -test.timeout, so that the testing package's own timeout,
// which prints the running tests, fires first, and 5 minutes otherwise.
func guardDefaultTimeout(testTimeout time.Duration) time.Duration {
	const fallback, margin = 5 * time.Minute, time.Minute
	if testTimeout <= 0 {
		return fallback
	}
	return testTimeout + min(margin, math.MaxInt64-testTimeout)
}

func guardParent(executable string, args []string, policy *policy, strip bool, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), policy.timeout)
	defer cancel()
	// #nosec G204 G702 -- The parent supplies its own executable and test arguments, never a shell.
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = append(os.Environ(), guardChildEnv+"=child")
	return guardCommand(ctx, cmd, policy, strip, stdout, stderr)
}

// guardCommand owns capture and replay; tests exercise it with real child pipes
// while keeping the test runner's process globals unchanged. strip drops the
// framing that only the forced -test.v=true produced.
func guardCommand(ctx context.Context, cmd *exec.Cmd, policy *policy, strip bool, stdout, stderr io.Writer) int {
	capture := newGuardCapture(policy, strip)
	cmd.Stdout = &guardStream{capture: capture, index: 0}
	cmd.Stderr = &guardStream{capture: capture, index: 1}
	cmd.WaitDelay = childWaitDelay
	cmd.Cancel = func() error { return guardInterrupt(cmd.Process) }
	runErr := cmd.Run()
	timedOut := ctx.Err() != nil
	var exitError *exec.ExitError
	unclean := !timedOut && runErr != nil && !errors.As(runErr, &exitError)
	code := guardReplay(capture, policy, [2]io.Writer{stdout, stderr}, capture.overflow || timedOut || unclean)
	if capture.overflow {
		guardMessage("embargotest: package output exceeded " + strconv.FormatInt(policy.maxBytes, 10) + " bytes; output past the limit withheld")
	}
	if unclean {
		guardMessage("embargotest: package test binary did not run to a clean exit")
	}
	if timedOut {
		guardMessage("embargotest: package timed out after " + policy.timeout.String() + "; active tests: " + guardNames(capture.open, policy))
	}
	if capture.overflow || timedOut || runErr != nil {
		return 1
	}
	return code
}

// guardPolicy is the policy of Guard without a -test.timeout, whose deadline
// covers the whole test binary rather than one child process.
func guardPolicy(opts []Option) *policy {
	return newPolicy(guardDefaultTimeout(0), opts)
}

// newGuardCapture returns an empty capture under policy's byte limit.
//
// A frame line is never stripped when the canary contains a newline: such a
// canary can begin inside a line shaped like a frame, and stripping that line
// would hide its start. Test names hold no spaces or newlines, so no other
// finding can begin in a frame line and continue on the next one.
func newGuardCapture(policy *policy, strip bool) *guardCapture {
	return &guardCapture{policy: policy, maxBytes: policy.maxBytes, strip: strip && !bytes.Contains(policy.canary, []byte{'\n'})}
}

type guardCapture struct {
	policy       *policy
	open         map[string]guardMark
	spans        []guardSpan
	stderrWrites []guardWrite
	data         [2][]byte
	logs         guardLogs
	mu           sync.Mutex
	retained     int64
	maxBytes     int64
	lineStart    int
	seq          int
	lastStderr   int
	overflow     bool
	strip        bool
}
type guardStream struct {
	capture *guardCapture
	index   int
}

// Write drains the child while retaining at most the shared capture limit.
// Stdout is followed line by line so that test frames update the spans used
// for attribution; a complete frame line that is stripped never counts, and
// only the part of a line written before its newline can reach the limit.
func (w *guardStream) Write(data []byte) (int, error) {
	c := w.capture
	c.mu.Lock()
	defer c.mu.Unlock()
	if w.index == 1 {
		c.keep(1, data)
		return len(data), nil
	}
	for rest := data; len(rest) > 0; {
		end := bytes.IndexByte(rest, '\n') + 1
		if end == 0 {
			c.keep(0, rest)
			break
		}
		c.endLine(rest[:end])
		rest = rest[end:]
	}
	return len(data), nil
}

// keep retains data on one stream up to the shared limit. A stderr write is
// numbered in the same sequence as test frames.
func (c *guardCapture) keep(index int, data []byte) {
	n := min(int64(len(data)), c.maxBytes-c.retained)
	if index == 1 && n > 0 {
		c.seq++
		c.lastStderr = c.seq
		c.stderrWrites = append(c.stderrWrites, guardWrite{start: len(c.data[1]), end: len(c.data[1]) + int(n), seq: c.seq})
	}
	c.data[index] = append(c.data[index], data[:n]...)
	c.retained += n
	c.overflow = c.overflow || n < int64(len(data))
}

func guardMessage(message string) {
	// Guard already returns failure; a failed diagnostic cannot change the result.
	if _, err := os.Stderr.WriteString(message + "\n"); err != nil {
		return
	}
}
