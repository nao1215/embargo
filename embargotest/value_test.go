package embargotest

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/nao1215/embargo"
)

type valueProbe struct {
	testing.TB

	messages []string
}

func (p *valueProbe) Error(args ...any) { p.messages = append(p.messages, fmt.Sprint(args...)) }
func (p *valueProbe) Helper()           {}

type incompletePassword string

func (incompletePassword) String() string { return "hidden" }

//nolint:govet // The case table keeps names first for readability.
func TestCheckValue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		build func(string) any
		safe  bool
	}{
		{"secret", func(s string) any { return embargo.NewSecret(s) }, true},
		{"input", func(s string) any {
			var v embargo.Input[string]
			if err := v.UnmarshalText([]byte(s)); err != nil {
				panic("fixture failed")
			}
			return v
		}, true},
		{"raw", func(s string) any { return s }, false},
		{"stringer-only", func(s string) any { return incompletePassword(s) }, false},
		{"constructor-panic", func(string) any { panic("must not print") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &valueProbe{TB: t}
			if CheckValue(p, tc.build) != tc.safe {
				t.Fatal("wrong formatter verdict", p.messages)
			}
			if !tc.safe && len(p.messages) == 0 {
				t.Fatal("missing failure")
			}
			for _, message := range p.messages {
				if strings.Contains(message, "must not print") {
					t.Fatal("panic was printed")
				}
			}
		})
	}
}

type panickingPassword struct{ embargo.Secret[string] }

func (panickingPassword) Format(fmt.State, rune) { panic("formatter failed") }

func TestCheckValueRejectsFormattingPanic(t *testing.T) {
	t.Parallel()
	p := &valueProbe{TB: t}
	if CheckValue(p, func(s string) any { return panickingPassword{embargo.NewSecret(s)} }) {
		t.Fatal("fmt recovered a formatter panic but the contract passed")
	}
	if !strings.Contains(strings.Join(p.messages, "\n"), "fmt/%#v") {
		t.Fatal("missing exact failing formatter path")
	}
}

type panickingLogValue struct{ embargo.Secret[string] }

func (panickingLogValue) LogValue() slog.Value { panic("log value failed") }
func TestCheckValueRejectsLogValuePanic(t *testing.T) {
	t.Parallel()
	p := &valueProbe{TB: t}
	if CheckValue(p, func(s string) any { return panickingLogValue{embargo.NewSecret(s)} }) {
		t.Fatal("slog panic accepted")
	}
	if !strings.Contains(strings.Join(p.messages, "\n"), "slog/json") {
		t.Fatal("missing exact failing slog path")
	}
}

type nestedPanicLogValue struct{ embargo.Secret[string] }

func (v nestedPanicLogValue) LogValue() slog.Value {
	return slog.GroupValue(slog.Any("child", panickingLogValue(v)))
}

type cyclicLogValue struct{ embargo.Secret[string] }

func (v cyclicLogValue) LogValue() slog.Value { return slog.GroupValue(slog.Any("cycle", v)) }

type groupedLogValue struct{ embargo.Secret[string] }

func (v groupedLogValue) LogValue() slog.Value {
	return slog.GroupValue(slog.Group("nested", slog.Any("secret", v.Secret)))
}

func TestCheckValueAcceptsNestedSlogValue(t *testing.T) {
	t.Parallel()
	if !CheckValue(t, func(s string) any { return groupedLogValue{embargo.NewSecret(s)} }) {
		t.Fatal("safe nested group rejected")
	}
}

type failedJSONValue struct{}

func (failedJSONValue) MarshalJSON() ([]byte, error) { return nil, errors.New("json failed") }

type failedJSONLogValue struct{ embargo.Secret[string] }

func (failedJSONLogValue) LogValue() slog.Value { return slog.AnyValue(failedJSONValue{}) }
func TestCheckValueRejectsNestedSlogFailures(t *testing.T) {
	t.Parallel()
	for _, build := range []func(string) any{
		func(s string) any { return nestedPanicLogValue{embargo.NewSecret(s)} },
		func(s string) any { return failedJSONLogValue{embargo.NewSecret(s)} },
		func(s string) any { return cyclicLogValue{embargo.NewSecret(s)} },
	} {
		p := &valueProbe{TB: t}
		if CheckValue(p, build) {
			t.Error("failed nested slog value was accepted")
		}
		if !strings.Contains(strings.Join(p.messages, "\n"), "slog/json") {
			t.Error("missing exact failing path")
		}
	}
}

func TestCheckValueNamesUnexportedFieldLeak(t *testing.T) {
	t.Parallel()
	probe := &valueProbe{TB: t}
	CheckValue(probe, func(s string) any { return incompletePassword(s) })
	if !strings.Contains(strings.Join(probe.messages, "\n"), "fmt/unexported/%v") {
		t.Fatal("missing unexported field diagnostic", probe.messages)
	}
}

type maskedError struct{ embargo.Secret[string] }

func (maskedError) Error() string { return "[REDACTED]" }

func TestCheckValueAcceptsMaskedError(t *testing.T) {
	t.Parallel()
	if !CheckValue(t, func(canary string) any { return maskedError{embargo.NewSecret(canary)} }) {
		t.Fatal("safe error failed formatting and wrapping checks")
	}
}

func TestUnknownValuePathFails(t *testing.T) {
	t.Parallel()
	if data, valid := formatValue("unsupported", "public"); valid || data != nil {
		t.Fatal("unsupported formatter succeeded")
	}
}

func TestValueSlogGroupDepthBoundary(t *testing.T) {
	t.Parallel()
	for _, depth := range []int{62, 63, 64, 65} {
		value := slog.StringValue("retained")
		for range depth {
			value = slog.GroupValue(slog.Any("child", value))
		}
		for _, path := range []string{valueSlogText, valueSlogJSON} {
			data, ok := formatValue(path, value)
			if ok != (depth < 64) {
				t.Fatalf("depth %d on %s: accepted=%v", depth, path, ok)
			}
			if ok && !bytes.Contains(data, []byte("retained")) {
				t.Fatal("accepted nested value disappeared from output")
			}
		}
	}
}

// pointerPassword masks only through its pointer method set, so a copy of the
// value held in a struct or logged directly prints the field.
type pointerPassword struct{ value string }

func (*pointerPassword) String() string               { return injectedMarker }
func (*pointerPassword) LogValue() slog.Value         { return slog.StringValue(injectedMarker) }
func (*pointerPassword) MarshalJSON() ([]byte, error) { return []byte(`"` + injectedMarker + `"`), nil }
func (*pointerPassword) MarshalText() ([]byte, error) { return []byte(injectedMarker), nil }

// exportedPassword exposes its value in an exported field and masks it only
// through the pointer method set.
type exportedPassword struct{ Value string }

func (*exportedPassword) String() string       { return injectedMarker }
func (*exportedPassword) LogValue() slog.Value { return slog.StringValue(injectedMarker) }
func (*exportedPassword) MarshalJSON() ([]byte, error) {
	return []byte(`"` + injectedMarker + `"`), nil
}
func (*exportedPassword) MarshalText() ([]byte, error) { return []byte(injectedMarker), nil }

func TestCheckValueTriesThePointee(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		build func(string) any
		paths []string
	}{
		{"pointer methods over an unexported field", func(s string) any { return &pointerPassword{s} }, []string{"pointee/fmt/%v", "pointee/slog/text", "pointee/field/fmt/%v", "pointee/field/slog/text"}},
		{"pointer methods over an exported field", func(s string) any { return &exportedPassword{s} }, []string{"pointee/json", "pointee/slog/json", "pointee/field/json", "pointee/field/slog/json", "pointee/field/fmt/%+v"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &valueProbe{TB: t}
			if CheckValue(p, tc.build) {
				t.Fatal("a mask on the pointer method set only was accepted")
			}
			messages := strings.Join(p.messages, "\n")
			for _, path := range tc.paths {
				if !strings.Contains(messages, "leaked through "+path+"\n") && !strings.HasSuffix(messages, "leaked through "+path) {
					t.Errorf("missing %s in %s", path, messages)
				}
			}
		})
	}
}

//nolint:govet // The case table keeps names first for readability.
func TestCheckValueAcceptsPointersToSafeValues(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		build func(string) any
	}{
		{"pointer to Secret", func(s string) any {
			v := embargo.NewSecret(s)
			return &v
		}},
		{"pointer to Input", func(s string) any {
			var v embargo.Input[string]
			if err := v.UnmarshalText([]byte(s)); err != nil {
				panic("fixture failed")
			}
			return &v
		}},
		{"Secret in a struct", func(s string) any { return maskedError{embargo.NewSecret(s)} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &valueProbe{TB: t}
			if !CheckValue(p, tc.build) {
				t.Fatal("safe value rejected", p.messages)
			}
		})
	}
}

func TestCheckValueTriesAnExportedStructField(t *testing.T) {
	t.Parallel()
	p := &valueProbe{TB: t}
	CheckValue(p, func(s string) any { return s })
	messages := strings.Join(p.messages, "\n")
	for _, path := range []string{"field/json", "field/slog/text", "field/slog/json", "field/fmt/%v", "field/fmt/%+v"} {
		if !strings.Contains(messages, "leaked through "+path) {
			t.Errorf("missing %s in %s", path, messages)
		}
	}
}

// cardNumber accepts only digits, so CheckValue's canary cannot be stored in
// it; its methods print the number, as a careless card type would.
type cardNumber struct{ digits string }

func (c cardNumber) String() string               { return "card " + c.digits }
func (c cardNumber) MarshalText() ([]byte, error) { return []byte(c.digits), nil }

func TestCheckValueDetectsAValueThatIsNotTheCanary(t *testing.T) {
	t.Parallel()
	p := &valueProbe{TB: t}
	safe := CheckValue(p, func(string) any { return cardNumber{digits: "4111111111111111"} })
	if safe {
		t.Fatal("a card type that prints its number passed")
	}
	if !slices.Contains(p.messages, "embargotest: value leaked through fmt/%v (pan)") {
		t.Errorf("messages = %q, want the fmt/%%v path with kind pan", p.messages)
	}
}

func TestValueLeakReportsAFailedScanner(t *testing.T) {
	t.Parallel()
	policy := newPolicy(defaultTimeout, []Option{WithScanner(embargo.NewScanner(embargo.WithKinds(), embargo.WithDetector(panicDetector{})))})
	leaked, kinds := valueLeak([]byte("opaque output"), policy, nil)
	if !leaked || kinds != " (scanner failed)" {
		t.Errorf("valueLeak with a panicking detector = %v, %q, want true, \" (scanner failed)\"", leaked, kinds)
	}
}

// pointerFields masks every output method and holds credential-named fields
// whose fmt rendering, with output methods bypassed, is an address or a type.
type pointerFields struct {
	embargo.Secret[string]

	Password *string
	Token    func()
	Key      chan int
	APIKey   map[string]int
	Secret2  any
}

func TestCheckValueAcceptsPointerRenderingsOfUnexportedFields(t *testing.T) {
	t.Parallel()
	p := &valueProbe{TB: t}
	if !CheckValue(p, func(s string) any {
		held := "public"
		return pointerFields{Secret: embargo.NewSecret(s), Password: &held, Token: func() {}, Key: make(chan int), APIKey: map[string]int{}, Secret2: &held}
	}) {
		t.Fatal("addresses and type names were reported as leaks", p.messages)
	}
}

// maskedCard masks every output method, but its unexported field holds a card
// number the canary cannot become.
type maskedCard struct {
	embargo.Secret[string]

	number string
}

func TestCheckValueScansUnexportedFields(t *testing.T) {
	t.Parallel()
	p := &valueProbe{TB: t}
	if CheckValue(p, func(s string) any { return maskedCard{embargo.NewSecret(s), "4111111111111111"} }) {
		t.Fatal("a card number in an unexported field was accepted")
	}
	messages := strings.Join(p.messages, "\n")
	for _, path := range []string{"fmt/unexported/%v", "fmt/unexported/%+v", "fmt/unexported/%#v"} {
		if !strings.Contains(messages, "leaked through "+path+" (pan)") {
			t.Errorf("missing %s in %s", path, messages)
		}
	}
}

type internalsLeaf int

type internalsNode struct {
	next    *internalsNode
	convert func(int) (string, error)
	items   [1][]chan *int
}

func TestPrintedInternalsEndsOnCyclesAndDepth(t *testing.T) {
	t.Parallel()
	cyclic := &internalsNode{convert: func(int) (string, error) { return "", nil }}
	cyclic.next = cyclic
	cyclic.items[0] = []chan *int{make(chan *int)}
	internals := printedInternals(cyclic)
	for _, want := range []string{"*embargotest.internalsNode", "func(int) (string, error)", "[1][]chan *int", "*int", "error", fmt.Sprintf("%p", cyclic)} {
		if !slices.Contains(internals, want) {
			t.Errorf("internals miss %q: %q", want, internals)
		}
	}
	self := map[string]any{"key": uintptr(1)}
	self["self"] = self
	if mapped := printedInternals(self); !slices.Contains(mapped, "map[string]interface {}") || !slices.Contains(mapped, "uintptr") {
		t.Errorf("map internals = %q", mapped)
	}
	// Each *any adds a pointer and an interface level, so 32 of them put the
	// leaf at the last depth walked and a struct around them one past it.
	var chain any = internalsLeaf(1)
	for range maxInternalsDepth / 2 {
		inner := chain
		chain = &inner
	}
	if !slices.Contains(printedInternals(chain), "embargotest.internalsLeaf") {
		t.Error("the walk stopped before its depth limit")
	}
	if slices.Contains(printedInternals(struct{ v any }{chain}), "embargotest.internalsLeaf") {
		t.Error("the walk went past its depth limit")
	}
	if !slices.IsSortedFunc(internals, func(a, b string) int { return len(b) - len(a) }) {
		t.Error("internals are not longest first", internals)
	}
}

func TestOnlyInternals(t *testing.T) {
	t.Parallel()
	internals := []string{"*embargo.sealed[string]", "0xc000012345", "string"}
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"0xc000012345", true},
		{"value:0xc000012345", true},
		{"value:(*embargo.sealed[string])(0xc000012345)", true},
		{"{Password:(string)}", true},
		{"value:mystringpass", false},
		{"0xc000012346", false},
		{"pass word:0xc000012345", false},
		{":0xc000012345", false},
		{"hunter2", false},
	} {
		if got := onlyInternals(tc.text, internals); got != tc.want {
			t.Errorf("onlyInternals(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}
