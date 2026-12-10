// Package embargotest records application outputs and checks them for a fake
// secret, configured detector findings and expected content.
//
// Create a Recorder with New, connect its writers (Writer, HTTP, Run) to the code
// under test, then call Check: it fails the test when the canary, or a value a
// configured detector finds, appears in any recorded output.
//
// # Canary representations
//
// Check finds the canary as raw bytes, lower and upper case hex, padded and
// unpadded standard and URL base64 at every byte alignment inside a larger blob,
// JSON with and without HTML escaping, Go
// quoting with and without ASCII escaping (%q and %+q), a decimal byte slice and
// a big-endian decimal integer, also when it is split across writes. Each of
// these is also found after one layer of JSON \u escapes, one layer of HTML
// character references and one layer of percent escapes, with + read both
// ways, are decoded from the output in that order, so url.QueryEscape,
// url.PathEscape, html/template, html.EscapeString and character-by-character
// escaping are leaks. Guard applies the same decoding to package output. WithCanaryFragments opts into raw contiguous pieces of at least 16
// bytes. MIME-wrapped base64 is not matched; decode it before recording.
// Smaller or derived values, deeper encoding layers and compressed or binary
// exports also need explicit decoding.
//
// The Recorder does not sanitize captured data. Connect every relevant output,
// stop producers and flush SDKs before calling Check.
//
// # HTTP
//
// Recorder.HTTP returns a bounded ResponseWriter with Flusher support. It starts no
// handler or goroutine. Stop the handler before Check; Header has the usual
// http.ResponseWriter map concurrency rules. Expect uses name/body, /headers,
// /trailers and /status. Headers and trailers are JSON objects of string arrays;
// status is decimal text. Each response uses four of the 64 sinks, so one
// Recorder holds 16 responses; give each a distinct name. The status and an
// empty trailer object do not count against WithMaxBytes.
// Hijacker and Pusher are intentionally absent. This records handler output,
// not a server's wire encoding or arbitrary middleware outside this writer.
//
// A finding in final headers or trailers is reported under name/headers or
// name/trailers; "observed HTTP headers" names interim 1xx responses only.
// When a response must carry a credential, such as a login Set-Cookie or a
// CSRF token, record the response with its own Recorder and
// WithAllowedKinds(embargo.KindCredential), and the handler's logs with
// another, so the allowance does not reach the logs.
//
// # Child processes
//
// Recorder.Run executes a named top-level Test helper in the current test executable.
// The helper must guard its body with EMBARGO_TEST_CHILD == its name; the fake
// canary is base64 in EMBARGO_TEST_CANARY. No parent application environment is
// inherited; the toolchain settings SystemRoot, GORACE and GOCOVERDIR and the
// -test.gocoverdir flag are passed on, so -race and -cover work in helpers. A
// package Guard in TestMain does not supervise the helper again. The helper
// starts in the package directory, so it reads testdata/ by relative path,
// and TMPDIR, TMP and TEMP name a directory removed with the test. Output
// appends to stdout and stderr sinks, including -test.v's start marker, which
// proves a matching test ran. Set content expectations too.
//
// The earlier of ctx's deadline and the WithTimeout bound supervises the child.
// Cancel kills the direct child; Wait joins os/exec's pipe-copy and watcher
// goroutines before return. WaitDelay bounds pipes held open after child exit.
// Helpers must not create unmanaged descendants. Cancellation, timeouts,
// unexpected exits and incomplete pipes fail Check. Returned errors are fixed
// messages or context sentinels; they never carry child output.
package embargotest
