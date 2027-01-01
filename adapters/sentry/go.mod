module github.com/nao1215/embargo/adapters/sentry

go 1.26.12

replace github.com/nao1215/embargo => ../..

require (
	github.com/getsentry/sentry-go v0.50.1
	github.com/nao1215/embargo v0.23.1
)

require (
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
)
