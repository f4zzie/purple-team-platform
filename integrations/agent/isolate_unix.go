//go:build unix

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// isolate puts the test into its own process group, so that a timeout also stops its children.
func isolate(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGKILL) }
}

func isRoot() bool { return os.Geteuid() == 0 }
