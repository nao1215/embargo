package detect

import (
	"strings"
	"testing"
)

func TestCredentialQuotedArgumentsAndSubscripts(t *testing.T) {
	t.Parallel()
	d := &Credential{}
	for input, want := range map[string]string{
		`System.setProperty("db.password", "` + fixturePassword + `")`: fixturePassword,
		`props.put('javax.net.ssl.keyStorePassword' , 'changeit')`:     "changeit",
		`Map.of("user", "bob", "api_key", "k-123")`:                    "k-123",
		`{"secret", "s3"}`: "s3",
		`headers.set("Authorization", "Bearer bearer-token")`:   "bearer-token",
		`os.environ["DB_PASSWORD"] = "` + fixturePassword + `"`: fixturePassword,
		`ENV['SECRET_KEY']='s-key'`:                             "s-key",
		`f("password", "a\"b")`:                                 `a\"b`,
		`log("password", "[REDACTED]") then f("token", "t-1")`:  "t-1",
		`setProperty("password",` + "\n" + `"next-line")`:       "",
		`f("password" + "x")`:                                   "",
		`f("password", x)`:                                      "",
		`f("password", "")`:                                     "",
		`x"password", "y"`:                                      "",
		`["password", "token"]`:                                 "",
		`f("username", "bob")`:                                  "",
		`env[""] = "x"`:                                         "",
		`f("password", "unterminated`:                           "unterminated",
		`f("unterminated`:                                       "",
		`"note", Map.of("password", "first-quote")`:             "first-quote",
	} {
		got := make([]string, 0, 1)
		for _, f := range d.Scan([]byte(input)) {
			got = append(got, input[f.Start:f.End])
		}
		if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("Scan(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNextQuote(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		data string
		from int
		want int
	}{
		{`"a"`, 0, 0},
		{`'a'`, 0, 0},
		{`ab"c'd`, 0, 2},
		{`ab'c"d`, 0, 2},
		{`ab"c'd`, 3, 4},
		{`xyz`, 0, -1},
		{`a"`, 2, -1},
		{`a"`, 3, -1},
	} {
		if got := nextQuote([]byte(tt.data), tt.from); got != tt.want {
			t.Errorf("nextQuote(%q, %d) = %d, want %d", tt.data, tt.from, got, tt.want)
		}
	}
}

func TestArgumentListItemSkipsBlanks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data string
		want bool
	}{
		{"a quote after an opening parenthesis is an item", `f('x'`, true},
		{"a tab between the parenthesis and the quote is skipped", "f(\t'x'", true},
		{"a space between the comma and the quote is skipped", `a, 'x'`, true},
		{"a quote after a word is not an item", `f x 'x'`, false},
		{"a quote at the input start is not an item", `'x'`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			open := strings.IndexByte(tc.data, '\'')
			if got := argumentListItem([]byte(tc.data), open); got != tc.want {
				t.Errorf("argumentListItem(%q, %d) = %v, want %v", tc.data, open, got, tc.want)
			}
		})
	}
}
