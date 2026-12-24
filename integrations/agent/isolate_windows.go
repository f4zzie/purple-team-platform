//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

func isolate(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

// isRoot is not evaluated on Windows; run the service under a restricted account.
func isRoot() bool { return false }
