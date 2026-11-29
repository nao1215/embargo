package detect

import "testing"

func TestXMLElementCredentials(t *testing.T) {
	t.Parallel()
	scanner := &Credential{}
	for _, tc := range []struct{ text, want string }{
		{`<auth><password>opaque12</password></auth>`, `<auth><password>********</password></auth>`},
		{"<apiToken>\n    opaque12\n</apiToken>", "<apiToken>\n    ********\n</apiToken>"},
		{`<wsse:Password Type="PasswordText">opaque12</wsse:Password>`, `<wsse:Password Type="PasswordText">********</wsse:Password>`},
		{`<client_secret>opaque12</client_secret><user>alice</user>`, `<client_secret>********</client_secret><user>alice</user>`},
	} {
		if got := maskCredentialFindings(tc.text, scanner.Scan([]byte(tc.text))); got != tc.want {
			t.Errorf("Scan(%q) masked to %q, want %q", tc.text, got, tc.want)
		}
	}
}

func TestXMLElementCredentialsKeepNonValues(t *testing.T) {
	t.Parallel()
	scanner := &Credential{}
	for _, text := range []string{
		`<password></password>`,
		`<password/>`,
		`<password>[REDACTED]</password>`,
		`<password><hash>abc</hash></password>`,
		`<password>opaque12</secret>`,
		`<username>alice</username>`,
		`<1password>opaque12</1password>`,
		`a < password > b`,
		`<password>opaque12`,
		`<password type="text"`,
		`<password />`,
	} {
		if got := scanner.Scan([]byte(text)); len(got) != 0 {
			t.Errorf("Scan(%q) = %+v, want none", text, got)
		}
	}
}

func TestXMLElementCredentialsElementSequences(t *testing.T) {
	t.Parallel()
	scanner := &Credential{}
	for _, tc := range []struct {
		name string
		text string
		want string
	}{
		{"an element right after a credential element is also checked", `<password>opaque12</password><token>opaque34</token>`, `<password>********</password><token>********</token>`},
		{"a namespace prefix is removed before the key check", `<ns:token>opaque12</ns:token>`, `<ns:token>********</ns:token>`},
		{"blank content between the tags is not a value", `<password>   </password>`, `<password>   </password>`},
		{"an opening tag name that reaches the input end is not a tag", `x <password`, `x <password`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := maskCredentialFindings(tc.text, scanner.xmlElementCredentials([]byte(tc.text))); got != tc.want {
				t.Errorf("xmlElementCredentials(%q) masked to %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}
