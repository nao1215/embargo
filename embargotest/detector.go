package embargotest

import (
	"bytes"
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/nao1215/embargo"
)

type (
	scannerOption struct{ scanner *embargo.Scanner }
	kindsOption   []embargo.Kind
	valuesOption  []string
	valueFunc     func(kind embargo.Kind, value string) bool
)

// WithScanner replaces the default 19 built-ins at minimum confidence 0.
// One country's formats and entropy are opt-in; NewScanner(WithAll()) selects all 39.
// Nil fails the test.
func WithScanner(scanner *embargo.Scanner) Option { return scannerOption{scanner: scanner} }

func (o scannerOption) apply(p *policy) bool {
	if o.scanner == nil {
		return false
	}
	p.scanner = o.scanner
	return true
}

// WithAllowedKinds allows fixture findings of these nonempty kinds, including custom kinds.
// Allowances accumulate; canary checks are never disabled. The slice is copied.
func WithAllowedKinds(kinds ...embargo.Kind) Option { return append(kindsOption(nil), kinds...) }

func (o kindsOption) apply(p *policy) bool {
	for _, kind := range o {
		if kind == "" {
			return false
		}
		p.allowedKinds[kind] = true
	}
	return true
}

// WithAllowedValues allows exact nonempty values in original captured bytes, across kinds.
// Matching is case-sensitive, without decoding or normalization, except for
// kinds whose values mean the same in any ASCII case: eth (an EIP-55 checksum
// address and its lower-case form), email, ipaddr, iban and swiftbic, which
// compare case-insensitively. The slice is copied. Allowances accumulate and
// do not bypass canary checks.
func WithAllowedValues(values ...string) Option { return append(valuesOption(nil), values...) }

func (o valuesOption) apply(p *policy) bool {
	for _, value := range o {
		if value == "" {
			return false
		}
		p.allowedValues[value] = true
		p.allowedFolded[asciiLower(value)] = true
	}
	return true
}

// caseInsensitiveKind reports kinds whose values are the same in any ASCII
// case, so an allowed value matches every spelling of it.
func caseInsensitiveKind(kind embargo.Kind) bool {
	return kind == embargo.KindETH || kind == embargo.KindEmail || kind == embargo.KindIPAddr || kind == embargo.KindIBAN || kind == embargo.KindSWIFTBIC
}

// WithAllowedValueFunc allows findings for which allow returns true, given
// the finding's kind and its original captured bytes. Use it for values an
// application derives at run time, such as keyed-hash pseudonyms that change
// every run, which WithAllowedValues cannot list. Predicates accumulate with
// the other allowances, never exempt the canary and are called while Check
// scans, so they must be safe for concurrent use and return. A panic fails
// Check as "scanner failed" without printing the panic value. Nil fails the
// test.
func WithAllowedValueFunc(allow func(kind embargo.Kind, value string) bool) Option {
	return valueFunc(allow)
}

func (o valueFunc) apply(p *policy) bool {
	if o == nil {
		return false
	}
	p.allowedFuncs = append(p.allowedFuncs, o)
	return true
}

// asciiLower lowers only A to Z. Unicode case mapping would also fold
// non-ASCII letters, such as the Kelvin sign into k, and so allow a different
// address than the one listed.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// allowed reports whether a finding's value is allowed by kind or value.
func (p *policy) allowed(kind embargo.Kind, value string) bool {
	if p.allowedKinds[kind] || p.allowedValues[value] || caseInsensitiveKind(kind) && p.allowedFolded[asciiLower(value)] {
		return true
	}
	return slices.ContainsFunc(p.allowedFuncs, func(allow valueFunc) bool { return allow(kind, value) })
}

func (p *policy) scan(data []byte) (found, failed bool) {
	findings, failed := p.scanFindings(data)
	return len(findings) > 0, failed
}

func (p *policy) scanFindings(data []byte) (findings []embargo.Finding, failed bool) {
	failed = true
	defer func() {
		if failed {
			_ = recover() //nolint:errcheck // Discard panic values, including panic(nil) compatibility mode.
		}
	}()
	all := p.scanner.Scan(data)
	findings = all[:0]
	for _, f := range all {
		if !p.allowed(f.Kind, string(data[f.Start:f.End])) {
			findings = append(findings, f)
		}
	}
	return findings, false
}

// observeMetadata checks one HTTP header key or value while the recorder lock
// is held and attributes what it finds to sink: name/headers or name/trailers
// for recorded fields, so one value is reported once, and "observed HTTP
// headers" for interim responses that no sink keeps.
func (r *Recorder) observeMetadata(sink string, data []byte) {
	if containsCanary(data, r.policy.needles) {
		r.metadataLeaks[sink] = true
	}
	findings, failed := r.policy.scanFindings(data)
	for _, f := range findings {
		if r.metadataKinds[sink] == nil {
			r.metadataKinds[sink] = map[embargo.Kind]bool{}
		}
		r.metadataKinds[sink][f.Kind] = true
	}
	r.scannerFailed = r.scannerFailed || failed
}

// contentReasons names the sinks where the canary or a finding appeared, the
// finding kinds and where they start, never the captured bytes. Transient HTTP
// header values and interim responses are reported as "observed HTTP headers"
// without positions.
func (r *Recorder) contentReasons(captures map[string][]byte, interim [][]byte, metadataLeaks map[string]bool, metadataKinds map[string]map[embargo.Kind]bool, scannerFailed bool) []string {
	found := sinkFindings{leaked: map[string]position{}, kinds: map[string]map[embargo.Kind][]findingAt{}, failed: scannerFailed}
	for sink, kinds := range metadataKinds {
		name := r.metadataSinkName(sink)
		if found.kinds[name] == nil {
			found.kinds[name] = map[embargo.Kind][]findingAt{}
		}
		for kind := range kinds {
			found.kinds[name][kind] = append(found.kinds[name][kind], findingAt{})
		}
	}
	for sink := range metadataLeaks {
		found.leaked[r.metadataSinkName(sink)] = position{}
	}
	for _, capture := range interim {
		r.observeSink(&found, httpHeadersSink, nil, capture)
	}
	for _, name := range slices.Sorted(maps.Keys(captures)) {
		r.observeSink(&found, r.policy.printableSinkName(name), captures[name], captures[name])
	}
	return found.reasons(r)
}

// metadataSinkName applies the printable sink rule to an HTTP sink name.
func (r *Recorder) metadataSinkName(sink string) string {
	if sink == httpHeadersSink {
		return sink
	}
	return r.policy.printableSinkName(sink)
}

// sinkFindings collects, per printable sink name, where the canary appeared and
// where each finding kind starts.
type sinkFindings struct {
	kinds  map[string]map[embargo.Kind][]findingAt
	leaked map[string]position
	failed bool
}

// findingAt is the start offset of a finding in its capture, or a nil data
// for a finding whose capture is not located. Offsets become lines and
// columns only for the few positions a message shows, so a capture with many
// findings is not rescanned for each of them.
type findingAt struct {
	data   []byte
	offset int
}

// position is a 1-based line and byte column in a capture. A zero line means
// the position is unknown and a zero column that only the line is known.
// Neither number can carry captured bytes.
type position struct{ line, column int }

// String renders a known position as "line L column C" or "line L".
func (p position) String() string {
	text := "line " + strconv.Itoa(p.line)
	if p.column > 0 {
		text += " column " + strconv.Itoa(p.column)
	}
	return text
}

// maxPositions bounds the positions listed for one kind in one sink.
const maxPositions = 3

// observeSink scans one capture into found. located is the capture whose
// positions are reported, or nil when positions would not help the reader.
func (r *Recorder) observeSink(found *sinkFindings, name string, located, capture []byte) {
	if containsCanary(capture, r.policy.needles) {
		if found.leaked[name].line == 0 {
			found.leaked[name] = canaryPosition(located, r.policy.needles)
		}
	}
	findings, failed := r.policy.scanFindings(capture)
	found.failed = found.failed || failed
	for _, f := range findings {
		if found.kinds[name] == nil {
			found.kinds[name] = map[embargo.Kind][]findingAt{}
		}
		found.kinds[name][f.Kind] = append(found.kinds[name][f.Kind], findingAt{data: located, offset: f.Start})
	}
}

// reasons renders the collected sinks in sorted order.
func (found *sinkFindings) reasons(r *Recorder) []string {
	var reasons []string
	if len(found.leaked) > 0 {
		parts := make([]string, 0, len(found.leaked))
		for _, name := range slices.Sorted(maps.Keys(found.leaked)) {
			part := name
			if at := found.leaked[name]; at.line > 0 {
				part += " at " + at.String()
			}
			parts = append(parts, part)
		}
		reasons = append(reasons, "the fake secret appeared in captured output: "+strings.Join(parts, ", "))
	}
	if len(found.kinds) > 0 {
		parts := make([]string, 0, len(found.kinds))
		for _, name := range slices.Sorted(maps.Keys(found.kinds)) {
			parts = append(parts, name+" ("+kindPositions(r, found.kinds[name])+")")
		}
		reasons = append(reasons, "sensitive data appeared in captured output: "+strings.Join(parts, "; "))
	}
	if found.failed {
		reasons = append(reasons, "scanner failed")
	}
	return reasons
}

// kindPositions renders each printable kind with up to maxPositions known
// positions. Kinds that print the same, such as two custom kinds, merge.
func kindPositions(r *Recorder, kinds map[embargo.Kind][]findingAt) string {
	byName := map[string][]findingAt{}
	for kind, starts := range kinds {
		name := r.policy.printableKind(kind)
		byName[name] = append(byName[name], starts...)
	}
	parts := make([]string, 0, len(byName))
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		known := slices.DeleteFunc(slices.Clone(byName[name]), func(f findingAt) bool { return f.data == nil })
		slices.SortFunc(known, func(a, b findingAt) int { return cmp.Compare(a.offset, b.offset) })
		known = slices.CompactFunc(known, func(a, b findingAt) bool { return a.offset == b.offset })
		part := name
		if len(known) > 0 {
			texts := make([]string, 0, maxPositions)
			for _, f := range known[:min(len(known), maxPositions)] {
				texts = append(texts, linePosition(f.data, f.offset, true).String())
			}
			part += " at " + strings.Join(texts, ", ")
			if extra := len(known) - len(texts); extra > 0 {
				part += " and " + strconv.Itoa(extra) + " more"
			}
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

// linePosition returns the line of offset in data and, when column is set,
// its byte column.
func linePosition(data []byte, offset int, column bool) position {
	at := position{line: bytes.Count(data[:offset], []byte{'\n'}) + 1}
	if column {
		at.column = offset - bytes.LastIndexByte(data[:offset], '\n')
	}
	return at
}

// canaryPosition locates the earliest raw canary representation, or else the
// first line that holds the canary only after decoding. The position stays
// unknown for interim HTTP headers, whose capture is not located.
func canaryPosition(located []byte, needles [][]byte) position {
	at := position{}
	if raw := guardRawCanaryRanges(located, needles); len(raw) > 0 {
		first := slices.MinFunc(raw, func(a, b embargo.Finding) int { return cmp.Compare(a.Start, b.Start) })
		at = linePosition(located, first.Start, true)
	} else if lines := guardDecodedCanaryLines(located, needles, nil); len(lines) > 0 {
		at = linePosition(located, lines[0].Start, false)
	}
	return at
}

// httpHeadersSink names transient header values and interim responses.
const httpHeadersSink = "observed HTTP headers"

// printableSinkName returns a sink name for a failure message. Names come
// from test code, but one built from data could carry the value under test,
// so a name that is long, uses bytes outside letters, digits and _ . / : -,
// contains the canary or has a finding of its own is replaced.
func (p *policy) printableSinkName(name string) string {
	if printableLabel(name) && !containsCanary([]byte(name), p.needles) {
		if findings, failed := p.scanFindings([]byte(name)); len(findings) == 0 && !failed {
			return name
		}
	}
	return "a sink with an unprintable name"
}

// printableKind applies the same rule to a custom detector's kind.
func (p *policy) printableKind(kind embargo.Kind) string {
	if printableLabel(string(kind)) && !containsCanary([]byte(kind), p.needles) {
		return string(kind)
	}
	return "custom kind"
}

func printableLabel(name string) bool {
	const maxLabel = 64
	return name != "" && len(name) <= maxLabel && strings.Trim(name, printableLabelBytes) == ""
}

// printableLabelBytes are the bytes a sink name or kind may use in a failure.
const printableLabelBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:-"
