package embargotest

import (
	"bytes"
	"cmp"
	"encoding"
	"encoding/json"
	"encoding/xml"
	"fmt"
	htmltemplate "html/template"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	texttemplate "text/template"
)

const (
	valueSlogText = "slog/text"
	valueSlogJSON = "slog/json"
)

// CheckValue exercises a constructed canary value through fmt, JSON, XML, TextMarshaler, templates, slog and wrapped errors. Reports identify the leaking path without printing the value. Each path's output is searched for the canary and scanned with the default detectors that New uses, so a type that cannot hold the canary, such as a card number that accepts only digits, still fails as "value leaked through fmt/%v (pan)" when it prints what it holds. A finding that is only fmt's rendering of an address or a type the value holds, such as Password:0xc000012345 for a pointer field, is not a leak.
//
// Direct fmt checks use %v, %+v, %#v, %s, %q and %x; an unexported-field check uses the three v forms, where fmt bypasses output methods. The value is also placed in an exported struct field and written through JSON, slog and fmt %v and %+v, as a logged request or record would hold it; these paths are named field/. When the constructed value is a non-nil pointer, the value it points to goes through every path as well, named pointee/, because a copy of that value, such as a struct field or a direct log argument, does not have the pointer method set. A mask defined only on pointer receivers therefore fails. Missing TextMarshaler, serializer errors and panics fail because an unsupported path provides no evidence of safe output.
//
// Diagnostic output containing %! or !ERROR: and slog groups deeper than 64 fail conservatively. Constructors must terminate. Use this for an application-owned password type, Secret or initialized Input; it checks formatting, not Reveal or memory secrecy.
func CheckValue(tb testing.TB, construct func(canary string) any) (safe bool) {
	tb.Helper()
	safe = true
	completed := false
	defer func() {
		if !completed {
			_ = recover() //nolint:errcheck // Discard panic contents.
			tb.Error("embargotest: value constructor failed")
			safe = false
		}
	}()
	value := construct(defaultCanary)
	completed = true
	// The default policy holds the canary representations and the scanner
	// New uses, so a type that cannot hold the canary, such as a card number
	// that accepts only digits, still fails when it prints what it holds.
	policy := newPolicy(defaultTimeout, nil)
	safe = checkValuePaths(tb, "", value, policy)
	// Only one level is followed: a pointer to a pointer already fails the
	// direct fmt paths, which print an address diagnostic.
	if pointer := reflect.ValueOf(value); pointer.Kind() == reflect.Pointer && !pointer.IsNil() {
		safe = checkValuePaths(tb, "pointee/", pointer.Elem().Interface(), policy) && safe
	}
	return safe
}

// checkValuePaths writes value through every path and reports each failure
// with prefix before the path name.
func checkValuePaths(tb testing.TB, prefix string, value any, policy *policy) bool {
	tb.Helper()
	// A field/ path wraps the value in an exported struct field first. The
	// field holds a copy, as a struct literal or a log argument would.
	internals := printedInternals(value)
	paths := [...]string{"fmt/%v", "fmt/%+v", "fmt/%#v", "fmt/%s", "fmt/%q", "fmt/%x", "fmt/unexported/%v", "fmt/unexported/%+v", "fmt/unexported/%#v", "json", "xml", "text", "text/template", "html/template", valueSlogText, valueSlogJSON, "error/%v", "error/%w", "field/json", "field/" + valueSlogText, "field/" + valueSlogJSON, "field/fmt/%v", "field/fmt/%+v"}
	safe := true
	for _, path := range paths {
		name, subject := prefix+path, value
		if rest, field := strings.CutPrefix(path, "field/"); field {
			path, subject = rest, struct{ Value any }{Value: value}
		}
		data, ok := formatValue(path, subject)
		if !ok {
			tb.Error("embargotest: unsupported or failed value path: " + name)
			safe = false
			continue
		}
		if leaked, kinds := valueLeak(data, policy, internals); leaked {
			tb.Error("embargotest: value leaked through " + name + kinds)
			safe = false
		}
	}
	return safe
}

// valueLeak reports whether data holds the canary or a detector finding that
// is not only fmt's rendering of internals (see onlyInternals). For findings, kinds is " (" plus their sorted
// printable kinds and ")"; the canary needs no kind, and a failed scan is
// reported as "scanner failed".
func valueLeak(data []byte, policy *policy, internals []string) (leaked bool, kinds string) {
	if containsCanary(data, policy.needles) {
		return true, ""
	}
	findings, failed := policy.scanFindings(data)
	if failed {
		return true, " (scanner failed)"
	}
	names := make([]string, 0, len(findings))
	for _, f := range findings {
		if !onlyInternals(string(data[f.Start:f.End]), internals) {
			names = append(names, policy.printableKind(f.Kind))
		}
	}
	if len(names) == 0 {
		return false, ""
	}
	return true, " (" + sortedNames(names) + ")"
}

// maxInternalsDepth bounds the walk over values that fmt would print.
const maxInternalsDepth = 64

// onlyInternals reports whether text, a finding, is nothing but a field label
// and fmt's rendering of internals: removing each internal string, longest
// first, leaves at most a leading "name:" and brackets. Content the value
// holds, even when it contains a type name, leaves letters or digits behind.
func onlyInternals(text string, internals []string) bool {
	for _, internal := range internals {
		text = strings.ReplaceAll(text, internal, "")
	}
	text = strings.TrimLeft(text, "{( ")
	if name, rest, labeled := strings.Cut(text, ":"); labeled && name != "" && strings.TrimLeft(name, "_.0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" {
		text = rest
	}
	return strings.Trim(text, "(){}[]*&, ") == ""
}

// printedInternals returns the addresses and type names fmt prints for value
// and the values it holds, such as "0xc000012345" for a pointer field or
// "*string" in a %#v rendering, longest first. With output methods bypassed,
// as on the fmt/unexported paths, a credential field holding a pointer prints
// its address, which is not held content.
func printedInternals(value any) []string {
	w := internalsWalker{out: map[string]bool{}, types: map[reflect.Type]bool{}, pointers: map[uintptr]bool{}}
	w.value(reflect.ValueOf(value), 0)
	internals := slices.Collect(maps.Keys(w.out))
	slices.SortFunc(internals, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return internals
}

type internalsWalker struct {
	out      map[string]bool
	types    map[reflect.Type]bool
	pointers map[uintptr]bool
}

func (w *internalsWalker) value(v reflect.Value, depth int) {
	if !v.IsValid() || depth > maxInternalsDepth {
		return
	}
	w.typeNames(v.Type())
	for _, child := range w.children(v) {
		w.value(child, depth+1)
	}
}

// children returns the values fmt prints inside v. A non-nil reference
// records the address fmt prints for it, and its target is followed only once.
func (w *internalsWalker) children(v reflect.Value) []reflect.Value {
	var out []reflect.Value
	switch v.Kind() { //nolint:exhaustive // Other kinds hold no values.
	case reflect.Chan, reflect.Func, reflect.UnsafePointer, reflect.Pointer, reflect.Map:
		return w.referenced(v)
	case reflect.Interface:
		out = append(out, v.Elem())
	case reflect.Struct:
		for _, field := range v.Fields() {
			out = append(out, field)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			out = append(out, v.Index(i))
		}
	}
	return out
}

// referenced returns what the reference v points to or holds. A map can hold
// itself, so its address ends cycles too.
func (w *internalsWalker) referenced(v reflect.Value) []reflect.Value {
	if v.IsNil() || !w.address(v.Pointer()) {
		return nil
	}
	var out []reflect.Value
	switch v.Kind() { //nolint:exhaustive // Channels, functions and unsafe pointers print only their address.
	case reflect.Pointer:
		out = append(out, v.Elem())
	case reflect.Map:
		for iter := v.MapRange(); iter.Next(); {
			out = append(out, iter.Key(), iter.Value())
		}
	}
	return out
}

// address records the rendering fmt gives the address p and reports whether
// p was not seen before, so cycles end.
func (w *internalsWalker) address(p uintptr) bool {
	w.out["0x"+strconv.FormatUint(uint64(p), 16)] = true
	if w.pointers[p] {
		return false
	}
	w.pointers[p] = true
	return true
}

// typeNames records the name of t and of every type it is built from, which
// %#v prints as conversions such as (*string)(0xc000012345) and in composite
// literals such as map[string]int{}.
func (w *internalsWalker) typeNames(t reflect.Type) {
	if w.types[t] {
		return
	}
	w.types[t] = true
	w.out[t.String()] = true
	switch t.Kind() { //nolint:exhaustive // Other kinds are built from no other type.
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan:
		w.typeNames(t.Elem())
	case reflect.Map:
		w.typeNames(t.Key())
		w.typeNames(t.Elem())
	case reflect.Struct:
		for field := range t.Fields() {
			w.typeNames(field.Type)
		}
	case reflect.Func:
		for in := range t.Ins() {
			w.typeNames(in)
		}
		for out := range t.Outs() {
			w.typeNames(out)
		}
	}
}

func formatValue(path string, value any) (data []byte, ok bool) {
	defer func() {
		if !ok {
			_ = recover() //nolint:errcheck // Discard panic contents.
		}
	}()
	if path == valueSlogText || path == valueSlogJSON {
		resolved, valid := resolveCheckValue(slog.AnyValue(value), 0)
		if !valid {
			return nil, false
		}
		value = resolved
	}
	if format, nested := strings.CutPrefix(path, "fmt/unexported/"); nested {
		data = []byte(fmt.Sprintf(format, struct{ value any }{value: value}))
		return data, !bytes.Contains(data, []byte("%!"))
	}
	data, supported, err := renderValue(path, value)
	if !supported {
		return nil, false
	}
	// fmt recovers formatter panics internally and emits a diagnostic instead.
	// Such output is not a successful implementation of the formatting contract.
	return data, err == nil && !bytes.Contains(data, []byte("%!")) && !bytes.Contains(data, []byte("!ERROR:"))
}

// renderValue writes value through the named output path. supported is false
// for an unknown path or a value without the TextMarshaler the path requires.
func renderValue(path string, value any) (data []byte, supported bool, err error) {
	var buf bytes.Buffer
	switch path {
	case "fmt/%v", "fmt/%+v", "fmt/%#v", "fmt/%s", "fmt/%q", "fmt/%x":
		data = []byte(fmt.Sprintf(path[len("fmt/"):], value))
	case "json":
		data, err = json.Marshal(value)
	case "xml":
		data, err = xml.Marshal(struct {
			Value   any      `xml:"value"`
			XMLName xml.Name `xml:"valuecheck"`
		}{Value: value})
	case "text":
		marshaler, implements := value.(encoding.TextMarshaler)
		if !implements {
			return nil, false, nil
		}
		data, err = marshaler.MarshalText()
	case "text/template":
		err = texttemplate.Must(texttemplate.New("value").Parse("{{.}}")).Execute(&buf, value)
		data = buf.Bytes()
	case "html/template":
		err = htmltemplate.Must(htmltemplate.New("value").Parse("{{.}}")).Execute(&buf, value)
		data = buf.Bytes()
	case valueSlogText:
		slog.New(slog.NewTextHandler(&buf, nil)).Info("check", slog.Any("value", value))
		data = buf.Bytes()
	case valueSlogJSON:
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("check", slog.Any("value", value))
		data = buf.Bytes()
	case "error/%v":
		data = []byte(fmt.Errorf("outer: %v", value).Error())
	case "error/%w":
		inner, implements := value.(error)
		if !implements {
			inner = fmt.Errorf("%v", value)
		}
		data = []byte(fmt.Errorf("outer: %w", inner).Error())
	default:
		return nil, false, nil
	}
	return data, true, err
}

// Freeze nested LogValuers too: handlers resolve group children themselves and
// convert failures to output instead of returning an error to their caller.
func resolveCheckValue(value slog.Value, depth int) (slog.Value, bool) {
	const maxGroupDepth = 64
	if depth >= maxGroupDepth {
		return slog.Value{}, false
	}
	value = value.Resolve()
	if value.Kind() == slog.KindAny {
		_, failed := value.Any().(error)
		return value, !failed
	}
	if value.Kind() == slog.KindGroup {
		attrs := slices.Clone(value.Group())
		for i := range attrs {
			resolved, valid := resolveCheckValue(attrs[i].Value, depth+1)
			if !valid {
				return slog.Value{}, false
			}
			attrs[i].Value = resolved
		}
		value = slog.GroupValue(attrs...)
	}
	return value, true
}
