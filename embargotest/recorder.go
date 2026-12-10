package embargotest

import (
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nao1215/embargo"
)

const (
	defaultCanary         = "embargo-fake-secret-0123456789ab"
	defaultMaxBytes int64 = 1 << 20
	defaultTimeout        = 5 * time.Second
	maxSinks              = 64
	maxNameBytes          = 128
	childWaitDelay        = 250 * time.Millisecond
)

// Recorder captures bounded output and checks both secret absence and expected
// content. Writers support concurrent calls. Stop producers before Check.
// Every recorder must be checked; Cleanup reports missing checks and late writes.
type Recorder struct {
	policy *policy
	tb     testing.TB
	// metadataKinds and metadataLeaks hold what HTTP header checks found,
	// keyed by the sink they are reported under.
	metadataKinds map[string]map[embargo.Kind]bool
	metadataLeaks map[string]bool
	sinks         map[string]*stream
	expectations  []expectation
	responses     []*response
	// httpReused holds HTTP names passed twice, reported by Check.
	httpReused    []string
	retained      int64
	running       int
	mu            sync.Mutex
	problems      problem
	scannerFailed bool
	checked       bool
	reported      bool
}

type stream struct {
	recorder *Recorder
	data     []byte
}
type expectation struct {
	validate func([]byte) bool
	name     string
}

// policy is the checking configuration that options set. Recorder and Guard
// share it; Guard has no capture lifecycle of its own.
type policy struct {
	allowedKinds  map[embargo.Kind]bool
	allowedValues map[string]bool
	// allowedFolded holds the lower-case allowed values for kinds that
	// ignore case.
	allowedFolded map[string]bool
	allowedFuncs  []valueFunc
	scanner       *embargo.Scanner
	needles       [][]byte
	// invalidNames names the options that were rejected or contradict
	// another; invalid is set whenever it is nonempty.
	invalidNames []string
	canary       []byte
	maxBytes     int64
	timeout      time.Duration
	minFragment  int
	invalid      bool
}

// newPolicy applies opts over the defaults; nil options do nothing.
func newPolicy(timeout time.Duration, opts []Option) *policy {
	p := &policy{scanner: embargo.NewScanner(), canary: []byte(defaultCanary), maxBytes: defaultMaxBytes, timeout: timeout, allowedKinds: map[embargo.Kind]bool{}, allowedValues: map[string]bool{}, allowedFolded: map[string]bool{}, allowedFuncs: nil, needles: nil, minFragment: 0, invalidNames: nil, invalid: false}
	for _, o := range opts {
		if o != nil && !o.apply(p) {
			p.reject(optionName(o))
		}
	}
	p.configureNeedles()
	return p
}

// reject records an invalid option by name.
func (p *policy) reject(name string) {
	p.invalid = true
	p.invalidNames = append(p.invalidNames, name)
}

// optionName names the constructor of a rejected option for the failure
// message; the option's argument is never printed.
func optionName(o Option) string {
	switch o.(type) {
	case canaryOption:
		return "WithCanary"
	case maxBytesOption:
		return "WithMaxBytes"
	case timeoutOption:
		return "WithTimeout"
	case scannerOption:
		return "WithScanner"
	case kindsOption:
		return "WithAllowedKinds"
	case valuesOption:
		return "WithAllowedValues"
	case valueFunc:
		return "WithAllowedValueFunc"
	default:
		return "WithCanaryFragments"
	}
}

// Option configures the checks of New and Guard without exposing mutable configuration.
type (
	Option         interface{ apply(*policy) bool }
	canaryOption   []byte
	maxBytesOption int64
	timeoutOption  time.Duration
)

// WithCanary copies a fake secret of 16 through 1024 bytes. Never use a real
// credential: test inputs and shrinking counterexamples may appear in logs. Use
// distinctive bytes: a mostly zero canary has a short decimal form, such as 0,
// that matches unrelated output.
func WithCanary(canary []byte) Option { return canaryOption(append([]byte(nil), canary...)) }

func (c canaryOption) apply(p *policy) bool {
	if len(c) < 16 || len(c) > 1024 {
		return false
	}
	p.canary = append([]byte(nil), c...)
	return true
}

// WithMaxBytes sets a positive bound on the bytes retained across all sinks,
// 1 MiB by default; output past it fails Check. It bounds retained bytes, not
// bytes an encoder allocates before a Write, so MarshalJSON, LogValue, String
// and Error stay unbounded. Prefer Secret or a LogValuer returning a bounded value.
func WithMaxBytes(n int64) Option { return maxBytesOption(n) }

func (o maxBytesOption) apply(p *policy) bool {
	if o < 1 {
		return false
	}
	p.maxBytes = int64(o)
	return true
}

// WithTimeout sets a positive bound on each Run child process, 5 seconds by
// default, and on the whole test binary under Guard, by default one minute past
// a nonzero -test.timeout or 5 minutes without one. Run
// also stops at its context's deadline when that comes first. It does not
// interrupt in-process encoding or scanner callbacks.
func WithTimeout(d time.Duration) Option { return timeoutOption(d) }

func (o timeoutOption) apply(p *policy) bool {
	if o <= 0 {
		return false
	}
	p.timeout = time.Duration(o)
	return true
}

// New creates a Recorder with a public 32-byte fake canary, 1 MiB total retained
// output, a 5 second run limit, 64 sinks and 250 ms child WaitDelay. Nil options
// do nothing. The default scanner omits unlabelled entropy tokens; use WithScanner to choose kinds. Invalid options fail the test and leave Check unable to succeed.
func New(tb testing.TB, opts ...Option) *Recorder {
	tb.Helper()
	r := &Recorder{policy: newPolicy(defaultTimeout, opts), scannerFailed: false, responses: nil, mu: sync.Mutex{}, retained: 0, expectations: nil, checked: false, problems: 0, httpReused: nil, reported: false, running: 0, metadataKinds: map[string]map[embargo.Kind]bool{}, metadataLeaks: map[string]bool{}, tb: tb, sinks: make(map[string]*stream)}
	if r.policy.invalid {
		r.fail(problemInvalidOptions)
		tb.Error("embargotest: invalid options: " + sortedNames(slices.Clone(r.policy.invalidNames)))
	}
	tb.Cleanup(func() {
		r.mu.Lock()
		for _, response := range r.responses {
			if response.trailersChanged() {
				r.fail(problemTrailers)
			}
		}
		checked, running, late := r.checked, r.running != 0, r.problems != 0 && !r.reported
		r.mu.Unlock()
		switch {
		case !checked:
			tb.Error("embargotest: Check was not called")
		case running:
			tb.Error("embargotest: a Run was still active at cleanup")
		case late:
			tb.Error("embargotest: output or registration changed after Check")
		}
	})
	return r
}

// Canary returns a copy of the fake secret to insert into the tested path.
func (r *Recorder) Canary() []byte { return append([]byte(nil), r.policy.canary...) }

// Writer returns the named stream; repeated calls append to the same capture.
// Names must have 1 through 128 bytes. Failure messages print a name only when
// it has at most 64 bytes of ASCII letters, digits and _ . / : -, so prefer
// names such as app.log or payment/audit over "payment service". Writes after Check and truncated output
// cause a sticky failure. Excess output is discarded while writes still drain.
func (r *Recorder) Writer(name string) io.Writer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.writer(name)
}

func (r *Recorder) writer(name string) *stream {
	switch {
	case r.checked:
		r.fail(problemLate)
		return &stream{recorder: r}
	case name == "" || len(name) > maxNameBytes:
		r.fail(problemInvalidName)
		return &stream{recorder: r}
	}
	if s, ok := r.sinks[name]; ok {
		return s
	}
	if len(r.sinks) >= maxSinks {
		r.fail(problemSinkLimit)
		return &stream{recorder: r}
	}
	s := &stream{recorder: r}
	r.sinks[name] = s
	return s
}

// Write appends to this sink; late or truncated writes make Check fail.
func (s *stream) Write(p []byte) (int, error) {
	r := s.recorder
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.checked {
		r.fail(problemLate)
		return len(p), nil
	}
	return r.capture(s, p), nil
}

// capture appends while the caller holds mu.
func (r *Recorder) capture(s *stream, p []byte) int {
	remaining := r.policy.maxBytes - r.retained
	keep := len(p)
	if int64(keep) > remaining {
		keep = int(remaining)
		r.fail(problemTruncated)
	}
	s.data = append(s.data, p[:keep]...)
	r.retained += int64(keep)
	return len(p)
}

// Expect registers a synchronous, terminating validator for a copy of a sink's
// bytes. Check names the sink of a validator that fails and, separately, an
// expectation whose sink no Writer, HTTP or Run created, which is usually a
// typo. Panics fail without printing the panic value. Join producers first;
// validators must not call back into or write to this Recorder.
func (r *Recorder) Expect(name string, validate func([]byte) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.checked {
		r.fail(problemLate)
		return
	}
	if validate == nil || name == "" || len(name) > maxNameBytes {
		r.fail(problemInvalidName)
		return
	}
	r.expectations = append(r.expectations, expectation{name: name, validate: validate})
}

// Check scans every capture for the canary and non-allowed detector findings, then evaluates expectations.
// It never waits for producers. Missing sinks, no expectations, incomplete runs,
// truncation and failed validators report fixed test errors naming the cause
// and return false. A leak names the sinks and, for findings, their kinds and
// the 1-based line and byte column of up to three findings per kind, such as
// "sensitive data appeared in captured output: app.log (email at line 3
// column 6)"; the canary is located the same way. Captured bytes never appear. A sink name that is longer than 64 bytes, uses bytes
// other than ASCII letters, digits and _ . / : -, or has a finding or the
// canary of its own is written as "a sink with an unprintable name".
func (r *Recorder) Check() bool {
	r.tb.Helper()
	r.mu.Lock()
	for _, response := range r.responses {
		if response.trailersChanged() {
			r.fail(problemTrailers)
		}
		response.finalize()
	}
	r.checked = true
	// Reasons name sinks and finding kinds; captured bytes never reach the
	// test log.
	var reasons []string
	interim := make([][]byte, 0, len(r.responses))
	for _, response := range r.responses {
		interim = append(interim, append([]byte(nil), response.interim.data...))
	}
	reasons = append(reasons, r.problemReasons()...)
	if r.running != 0 {
		reasons = append(reasons, "a Run is still active")
	}
	if len(r.sinks) == 0 || len(r.expectations) == 0 {
		reasons = append(reasons, "no output or no content expectation was registered")
	}
	captures := make(map[string][]byte, len(r.sinks))
	observed := r.copyCaptures(captures)
	if !observed && len(r.sinks) > 0 && len(r.expectations) > 0 {
		reasons = append(reasons, "no output was captured")
	}
	expectations := append([]expectation(nil), r.expectations...)
	// Copy the nested sets too: cleanup can still observe trailers.
	metadataKinds := make(map[string]map[embargo.Kind]bool, len(r.metadataKinds))
	for sink, kinds := range r.metadataKinds {
		metadataKinds[sink] = maps.Clone(kinds)
	}
	metadataLeaks, scannerFailed := maps.Clone(r.metadataLeaks), r.scannerFailed
	r.mu.Unlock()
	reasons = append(reasons, r.contentReasons(captures, interim, metadataLeaks, metadataKinds, scannerFailed)...)
	reasons = append(reasons, r.expectationReasons(captures, expectations)...)

	valid, reasons := r.finishCheck(reasons)
	for _, reason := range reasons {
		r.tb.Error("embargotest: " + reason)
	}
	return valid
}

func validate(f func([]byte) bool, data []byte) (valid bool) {
	defer func() {
		if recover() != nil {
			valid = false
		}
	}()
	return f(data)
}

// expectationReasons runs every validator and names, through the printable
// sink rule, the sinks whose validator failed and the names that no Writer,
// HTTP or Run created, which is usually a typo.
func (r *Recorder) expectationReasons(captures map[string][]byte, expectations []expectation) []string {
	var unmet, missing []string
	for _, e := range expectations {
		data, exists := captures[e.name]
		switch {
		case !exists:
			missing = append(missing, r.policy.printableSinkName(e.name))
		case !validate(e.validate, append([]byte(nil), data...)):
			unmet = append(unmet, r.policy.printableSinkName(e.name))
		}
	}
	var reasons []string
	if len(missing) > 0 {
		reasons = append(reasons, "an expectation names a sink with no output: "+sortedNames(missing))
	}
	if len(unmet) > 0 {
		reasons = append(reasons, "content expectation not met: "+sortedNames(unmet))
	}
	return reasons
}

// sortedNames joins names in sorted order without repeats.
func sortedNames(names []string) string {
	slices.Sort(names)
	return strings.Join(slices.Compact(names), ", ")
}

// finishCheck reconciles observations with writes or registration during validation.
func (r *Recorder) finishCheck(reasons []string) (valid bool, failures []string) {
	r.mu.Lock()
	if len(reasons) > 0 {
		r.fail(problemReported)
	}
	valid = r.problems == 0
	if !valid && len(reasons) == 0 {
		reasons = append(reasons, "observation incomplete: output or registration changed during Check")
	}
	r.reported = !valid
	r.mu.Unlock()
	return valid, reasons
}

// copyCaptures snapshots each sink while the caller holds r.mu.
func (r *Recorder) copyCaptures(captures map[string][]byte) bool {
	observed := false
	for name, s := range r.sinks {
		captures[name] = append([]byte(nil), s.data...)
		observed = observed || len(s.data) > 0
	}
	return observed
}

// problem records why an observation is incomplete. Each bit has one fixed
// message, so a failure says what went wrong without repeating captured bytes.
type problem uint16

const (
	problemInvalidOptions problem = 1 << iota
	problemInvalidName
	problemSinkLimit
	problemHTTPLimit
	problemHTTPReused
	problemTruncated
	problemHeaderEncoding
	problemTrailers
	problemRun
	problemLate
	// problemReported marks a Check that failed for a reported reason, so
	// cleanup does not report the same failure as a late change.
	problemReported
)

// fail records a problem while the caller holds mu.
func (r *Recorder) fail(p problem) { r.problems |= p }

// problemReasons renders the recorded problems while the caller holds mu.
func (r *Recorder) problemReasons() []string {
	messages := []struct {
		text string
		bit  problem
	}{
		{"invalid options", problemInvalidOptions},
		{"an empty or over 128-byte sink name, or a nil validator", problemInvalidName},
		{"more than " + strconv.Itoa(maxSinks) + " sinks", problemSinkLimit},
		{"more than " + strconv.Itoa(maxSinks/httpSinks) + " HTTP responses", problemHTTPLimit},
		{"output exceeded WithMaxBytes (" + strconv.FormatInt(r.policy.maxBytes, 10) + " bytes)", problemTruncated},
		{"HTTP headers could not be encoded", problemHeaderEncoding},
		{"HTTP trailers changed after they were recorded", problemTrailers},
		{"a Run did not complete; its returned error says why", problemRun},
		{"output or registration after Check", problemLate},
	}
	var reasons []string
	for _, m := range messages {
		if r.problems&m.bit != 0 {
			reasons = append(reasons, "observation incomplete: "+m.text)
		}
	}
	if r.problems&problemHTTPReused != 0 {
		names := make([]string, 0, len(r.httpReused))
		for _, name := range r.httpReused {
			names = append(names, r.policy.printableSinkName(name))
		}
		reasons = append(reasons, "observation incomplete: HTTP name used twice: "+sortedNames(names))
	}
	return reasons
}
