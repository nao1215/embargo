package embargotest

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// Run executes a named top-level Test helper in the current test executable and
// appends its output to the stdout and stderr sinks. Unexpected exits, timeouts
// and incomplete output fail Check; returned errors never contain child output.
// See the package Child processes section for the required helper guard and
// environment protocol.
func (r *Recorder) Run(ctx context.Context, helper string, wantExit int) error {
	executable, err := os.Executable()
	if err != nil {
		return r.runFailure("embargotest: executable unavailable")
	}
	return r.run(ctx, executable, helper, wantExit)
}

func (r *Recorder) run(ctx context.Context, executable, helper string, wantExit int) error {
	if !validChildRequest(ctx, helper, wantExit) {
		return r.runFailure("embargotest: invalid child request")
	}
	r.mu.Lock()
	if r.checked || r.running != 0 {
		r.problems |= problemRun
		r.mu.Unlock()
		return errors.New("embargotest: child execution unavailable")
	}
	r.running++
	stdout, stderr := r.writer("stdout"), r.writer("stderr")
	start := len(stdout.data)
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.running--; r.mu.Unlock() }()
	bounded, cancel := context.WithTimeout(ctx, r.policy.timeout)
	defer cancel()
	cmd, stdoutCopy, stderrCopy := r.childCommand(bounded, executable, helper, stdout, stderr)
	if err := cmd.Start(); err != nil {
		if bounded.Err() != nil {
			r.markFailed()
			return bounded.Err()
		}
		return r.runFailure("embargotest: child start failed")
	}
	waitErr := cmd.Wait()
	if bounded.Err() != nil {
		r.markFailed()
		return bounded.Err()
	}
	// Wait reports an ExitError in preference to ErrWaitDelay, so a pipe
	// that WaitDelay cut off is detected from the copies themselves.
	var exitErr *exec.ExitError
	if (waitErr != nil && !errors.As(waitErr, &exitErr)) || !stdoutCopy.complete || !stderrCopy.complete {
		return r.runFailure("embargotest: child output incomplete")
	}
	return r.childResult(stdout, start, helper, cmd.ProcessState.ExitCode(), wantExit)
}

// childResult checks that the helper's start marker follows offset start in
// stdout and that the child exited with wantExit, naming whichever failed.
func (r *Recorder) childResult(stdout *stream, start int, helper string, code, wantExit int) error {
	r.mu.Lock()
	started := bytes.Contains(stdout.data[start:], []byte("=== RUN   "+helper+"\n"))
	r.mu.Unlock()
	if !started {
		// helper passed validHelper, so it holds only ASCII letters, digits and _.
		return r.runFailure("embargotest: helper " + helper + " did not run")
	}
	if code != wantExit {
		// An exit code is a number chosen by the child; it cannot carry output.
		return r.runFailure("embargotest: child exited with code " + strconv.Itoa(code) + ", want " + strconv.Itoa(wantExit))
	}
	return nil
}

// childOutput records whether os/exec copied a child pipe up to EOF. os/exec
// copies with io.Copy, which uses ReadFrom; complete stays false when the copy
// ends with an error, such as WaitDelay closing a pipe that is still held open.
// Wait joins the copying goroutine before complete is read.
type childOutput struct {
	stream   *stream
	complete bool
}

// Write captures child output under the shared limit.
func (c *childOutput) Write(p []byte) (int, error) { return c.stream.Write(p) }

// ReadFrom drains the child reader through the same bounded capture path.
func (c *childOutput) ReadFrom(src io.Reader) (int64, error) {
	var total int64
	//nolint:mnd // This bound follows HTTP sniffing, JSON nesting, metadata encoding, or child-name limits.
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			written, _ := c.Write(buf[:n]) //nolint:errcheck // childOutput.Write only calls stream.Write, which always consumes the full input without an error.
			total += int64(written)
		}
		if errors.Is(err, io.EOF) {
			c.complete = true
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// validChildRequest rejects a nil context, an unsafe helper name, an exit code
// outside 0-255 and nested execution from inside a child helper.
func validChildRequest(ctx context.Context, helper string, wantExit int) bool {
	return ctx != nil && validHelper(helper) && wantExit >= 0 && wantExit <= 255 && os.Getenv("EMBARGO_TEST_CHILD") == ""
}

func validHelper(name string) bool {
	if !strings.HasPrefix(name, "Test") || len(name) <= 4 || len(name) > maxNameBytes {
		return false
	}
	for _, ch := range name {
		if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '_' {
			return false
		}
	}
	return true
}

func (r *Recorder) markFailed()                     { r.mu.Lock(); r.problems |= problemRun; r.mu.Unlock() }
func (r *Recorder) runFailure(message string) error { r.markFailed(); return errors.New(message) }

// childCommand configures isolation and complete-output observers before execution.
func (r *Recorder) childCommand(ctx context.Context, executable, helper string, stdout, stderr *stream) (cmd *exec.Cmd, stdoutCopy, stderrCopy *childOutput) {
	// The executable comes from os.Executable; the helper is an escaped test name.
	cmd = exec.CommandContext(ctx, executable, "-test.run=^"+regexp.QuoteMeta(helper)+"$", "-test.v", "-test.count=1") // #nosec G204 -- current test executable, never a shell command.
	// A package Guard in TestMain must not supervise the helper again: the
	// Recorder checks this output with its own options.
	cmd.Env = []string{"EMBARGO_TEST_CHILD=" + helper, "EMBARGO_TEST_CANARY=" + base64.StdEncoding.EncodeToString(r.policy.canary), "EMBARGO_PACKAGE_GUARD=child"}
	// Toolchain settings, not application environment: Windows needs
	// SystemRoot, -race honors GORACE and -cover writes to GOCOVERDIR.
	for _, name := range []string{"SystemRoot", "GORACE", "GOCOVERDIR"} {
		if value := os.Getenv(name); value != "" {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	if coverDir := flag.Lookup("test.gocoverdir"); coverDir != nil && coverDir.Value.String() != "" {
		cmd.Args = append(cmd.Args, "-test.gocoverdir="+coverDir.Value.String())
	}
	// The helper starts in the package directory, as go test starts the
	// parent, so it reads testdata/ by relative path; temporary files go to
	// a directory removed with the test.
	if wd, err := os.Getwd(); err == nil {
		cmd.Dir = wd
	}
	temp := r.tb.TempDir()
	cmd.Env = append(cmd.Env, "TMPDIR="+temp, "TMP="+temp, "TEMP="+temp)
	stdoutCopy, stderrCopy = &childOutput{stream: stdout}, &childOutput{stream: stderr}
	cmd.Stdout, cmd.Stderr = stdoutCopy, stderrCopy
	cmd.Cancel = func() error { return cmd.Process.Kill() }
	cmd.WaitDelay = childWaitDelay
	return cmd, stdoutCopy, stderrCopy
}
