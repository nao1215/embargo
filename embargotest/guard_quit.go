//go:build !plan9 && !windows

package embargotest

import (
	"os"
	"syscall"
)

// guardInterrupt stops the child at the Guard deadline with SIGQUIT: the Go
// runtime then prints every goroutine, whose stacks name the running test
// functions, and exits. WaitDelay still kills a child that ignores it.
func guardInterrupt(process *os.Process) error { return process.Signal(syscall.SIGQUIT) }
