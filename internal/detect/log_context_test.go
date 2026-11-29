package detect

import (
	"testing"
)

func TestEntropyPunctuationAndModuleBoundaries(t *testing.T) {
	t.Parallel()
	// #nosec G101 -- Synthetic mixed-alphabet input for the entropy boundary test.
	const token = "q8V2m0NxK7bJ3wTaZ9cF6rHsL5dY1pUg"
	for _, tc := range []struct {
		text string
		want int
	}{
		{"." + token, 1},
		{token + ".", 1},
		{"[." + token + ".]", 1},
		{"a." + token, 0},
		{token + ".a", 0},
	} {
		if got := (&HighEntropy{}).Scan([]byte(tc.text)); len(got) != tc.want {
			t.Errorf("punctuation versus module component %q: %v", tc.text, got)
		}
	}
}

func TestNumberHostnameAndSentenceBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		text string
		want int
	}{
		{"1.111111111118", 0},
		{"No.111111111118", 1},
		{"_-111111111118", 0},
		{"111111111118.example.test", 0},
		{"111111111118-a.example.test", 0},
		{"111111111118.", 1},
		{"111111111118. end", 1},
		{"111111111118-host!.text", 1},
		{"111111111118-note", 1},
	} {
		if got := NewMyNumber().Scan([]byte(tc.text)); len(got) != tc.want {
			t.Errorf("numeric context %q: %v", tc.text, got)
		}
	}
}

func TestJavaIdentityTokenBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		text string
		want int
	}{
		{"token=A@a", 0},
		{"token=Z@1234567890abcdef", 0},
		{"token=A@1234567890abcdef0", 1},
		{`token="A@a"`, 1},
		{`token='Z@a'`, 1},
		{"token=a@a", 1},
		{"token=@a", 1},
	} {
		if got := (&Credential{}).Scan([]byte(tc.text)); len(got) != tc.want {
			t.Errorf("Java identity versus opaque string %q: %v", tc.text, got)
		}
	}
}

func TestLogContextPreservesStandaloneValues(t *testing.T) {
	t.Parallel()
	for _, text := range []string{`token=Example@zz`, `token="Example@a"`, `token=Example@12345678901234567`, `token=example@a`, `token=Foo!@a`, `token=@a`, `token=Example@`} {
		if len((&Credential{}).Scan([]byte(text))) != 1 {
			t.Errorf("string token lost: %s", text)
		}
	}
	for _, text := range []string{"111111111118", "111111111118-note", "111111111118-", "111111111118;"} {
		if len(NewMyNumber().Scan([]byte(text))) != 1 {
			t.Errorf("standalone number lost: %s", text)
		}
	}
}

func TestUUIDGroupsAreNotIdentifiers(t *testing.T) {
	t.Parallel()
	detectors := map[DetectorName]Detector{NamePAN: NewPAN(), NameMyNumber: NewMyNumber(), aadhaarName: NewCountry(aadhaarName), NameSWIFTBIC: NewSWIFTBIC()}
	for _, tc := range []struct {
		detector DetectorName
		text     string
		want     int
	}{
		{NamePAN, `"auditID":"41111111-1111-1111-a8d9-745602ee7096"`, 0},
		{NamePAN, `"auditID":"41111111-1111-1111"`, 1},
		{NameMyNumber, `"eventID":"ea7648f5-850d-44c4-8e60-111111111118"`, 0},
		{NameMyNumber, `"eventID":"508C931C-1111-1111-1118-E2B14B46B2F7"`, 0},
		{NameMyNumber, `req-ea7648f5-850d-44c4-8e60-111111111118-retry`, 0},
		{NameMyNumber, `"eventID":"ea7648f-850d-44c4-8e60-111111111118"`, 1},
		{NameMyNumber, `"eventID":"8e60-111111111118"`, 1},
		{aadhaarName, `"requestID":"1f41f897-dafe-427b-af4e-234567890124"`, 0},
		{aadhaarName, `"aadhaar":"234567890124"`, 1},
		{aadhaarName, `"requestID":"234567890124"`, 0},
		{NameSWIFTBIC, `"auditID":"abcdca12-5186-4865-bead-87b827e025f7"`, 0},
		{NameSWIFTBIC, `"auditID":"abcdca12-5186"`, 1},
	} {
		if got := detectors[tc.detector].Scan([]byte(tc.text)); len(got) != tc.want {
			t.Errorf("%s %q: got %v, want %d findings", tc.detector, tc.text, got, tc.want)
		}
	}
}

func TestCanonicalUUIDLayout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"ea7648f5-850d-44c4-8e60-111111111118", true},
		{"ea7648f5-850d-44c4-8e60-11111111111", false},
		{"xea7648f5-850d-44c4-8e60-111111111118", false},
		{"ea7648f5-850d-44c4-8e60-111111111118x", false},
		{"ea7648f5x850d-44c4-8e60-111111111118", false},
		{"ea7648g5-850d-44c4-8e60-111111111118", false},
	} {
		at := 0
		if tc.text[0] == 'x' {
			at = 1
		}
		if got := canonicalUUID([]byte(tc.text), at); got != tc.want {
			t.Errorf("%q at %d: got %v, want %v", tc.text, at, got, tc.want)
		}
	}
}

func TestHostnameComponentScansFromTheLetterAfterTheHyphen(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		text string
		end  int
		want bool
	}{
		{"a fresh context scans a suffix at offset zero that reaches a dot", "-a.example", 0, true},
		{"a fresh context scans a suffix at offset zero without a dot", "-ab", 0, false},
		{"bytes before the candidate end do not stop the suffix scan", "!1-a.example", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var c numericLogContext
			if got := c.hostnameComponent([]byte(tc.text), tc.end); got != tc.want {
				t.Errorf("hostnameComponent(%q, %d) = %v, want %v", tc.text, tc.end, got, tc.want)
			}
		})
	}
}

func TestOperationalNumberContextKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		text  string
		start int
		want  bool
	}{
		{"an operational key assigns the number", "lock=021000021", len("lock="), true},
		{"a minus sign between the operational key and the number is skipped", "lock=-021000021", len("lock=-"), true},
		{"a colon is not an assignment", "lock:021000021", len("lock:"), false},
		{"another key does not name an operational number", "routing=021000021", len("routing="), false},
		{"a number at the start has no key", "021000021", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := operationalNumberContext([]byte(tc.text), tc.start); got != tc.want {
				t.Errorf("operationalNumberContext(%q, %d) = %v, want %v", tc.text, tc.start, got, tc.want)
			}
		})
	}
}

func TestObjectReferenceAtInputStart(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		text string
		want bool
	}{
		{"a class name and hex identity at offset zero is an object reference", "Example@1a2b", true},
		{"a lower-case name at offset zero is not a class", "example@1a2b", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := objectReference([]byte(tc.text), 0, len(tc.text)); got != tc.want {
				t.Errorf("objectReference(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

func TestInvalidUserSlotLabelBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		text string
		want bool
	}{
		{"a label after a space names the user slot", "sshd: Invalid user ABCDUS33", true},
		{"a label that starts the input names the user slot", "invalid user ABCDUS33", true},
		{"a label glued to a token byte is another word", "xinvalid user ABCDUS33", false},
		{"text without the label is not a user slot", "valid name ABCDUS33", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := len(tc.text) - len("ABCDUS33")
			if got := invalidUserSlot([]byte(tc.text), start); got != tc.want {
				t.Errorf("invalidUserSlot(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

func TestExceptionCounterNeedsSeparatingSpace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		text string
		want bool
	}{
		{"a space before the unit makes the number a counter", "1 double-hummer alignment exceptions", true},
		{"a unit glued to the number is not a counter", "1double-hummer alignment exceptions", false},
		{"a unit continued by a token byte is another word", "1 double-hummer alignment exceptionsX", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := exceptionCounter([]byte(tc.text), 1); got != tc.want {
				t.Errorf("exceptionCounter(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

func TestLogSequencePrefixBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		text  string
		start int
		want  bool
	}{
		{"a log prefix at the input start names a sequence", "log.021000021", len("log."), true},
		{"a log prefix after a space names a sequence", "see log.021000021", len("see log."), true},
		{"a log prefix glued to a word is another name", "catalog.021000021", len("catalog."), false},
		{"a number without the prefix is not a sequence", "021000021", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := logSequence([]byte(tc.text), tc.start); got != tc.want {
				t.Errorf("logSequence(%q, %d) = %v, want %v", tc.text, tc.start, got, tc.want)
			}
		})
	}
}

func TestARNAccountFields(t *testing.T) {
	t.Parallel()
	const account = "123456789012"
	for _, tc := range []struct {
		name   string
		prefix string
		want   bool
	}{
		{"an ARN after a space owns its account", " arn:aws:iam::", true},
		{"an ARN after a hyphen owns its account", "-arn:aws:iam::", true},
		{"an ARN glued to a letter is another word", "xarn:aws:iam::", false},
		{"an ARN without a service has no account field", "arn:aws:::", false},
		{"an assignment inside the ARN ends the walk", "arn:aws:iam:=:", false},
		{"a bracket inside the ARN ends the walk", "arn:aws:iam:[:", false},
		{"a quote inside the ARN ends the walk", "arn:aws:iam:\":", false},
		{"an account at the input start has no ARN", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			text := tc.prefix + account + ":role/example"
			if got := arnAccount([]byte(text), len(tc.prefix), len(tc.prefix)+len(account)); got != tc.want {
				t.Errorf("arnAccount(%q) = %v, want %v", text, got, tc.want)
			}
		})
	}
}
