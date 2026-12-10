//go:build plan9 || windows

package embargotest

import "os"

// guardInterrupt kills the child at the Guard deadline where the platform has
// no SIGQUIT to make the Go runtime print the running goroutines.
func guardInterrupt(process *os.Process) error { return process.Kill() }
