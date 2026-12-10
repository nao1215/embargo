package embargotest

import (
	"bytes"
	"encoding"
	"encoding/json"
	"encoding/xml"
	"fmt"
	htmltemplate "html/template"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	texttemplate "text/template"
)

const (
	valueSlogText = "slog/text"
	valueSlogJSON = "slog/json"
)

// CheckValue exercises a constructed canary value through fmt, JSON, XML, TextMarshaler, templates, slog and wrapped errors. Reports identify the leaking path without printing the value. Each path's output is searched for the canary and, except on the fmt/unexported paths that print internal pointers, scanned with the default detectors that New uses, so a type that cannot hold the canary, such as a card number that accepts only digits, still fails as "value leaked through fmt/%v (pan)" when it prints what it holds.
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
		// fmt/unexported paths bypass output methods and print internal
		// pointers, such as a Secret's sealed value, so only the canary is
		// searched there.
		if leaked, kinds := valueLeak(data, policy, !strings.HasPrefix(path, "fmt/unexported/")); leaked {
			tb.Error("embargotest: value leaked through " + name + kinds)
			safe = false
		}
	}
	return safe
}

// valueLeak reports whether data holds the canary or, when scan is set, a
// detector finding. For
// findings, kinds is " (" plus their sorted printable kinds and ")"; the
// canary needs no kind, and a failed scan is reported as "scanner failed".
func valueLeak(data []byte, policy *policy, scan bool) (leaked bool, kinds string) {
	if containsCanary(data, policy.needles) {
		return true, ""
	}
	if !scan {
		return false, ""
	}
	findings, failed := policy.scanFindings(data)
	if failed {
		return true, " (scanner failed)"
	}
	if len(findings) == 0 {
		return false, ""
	}
	names := make([]string, 0, len(findings))
	for _, f := range findings {
		names = append(names, policy.printableKind(f.Kind))
	}
	return true, " (" + sortedNames(names) + ")"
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
