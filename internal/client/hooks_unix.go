//go:build !windows

package client

import (
	"os/exec"
	"syscall"
)

// configureHookProcessGroup isolates the hook shell and all child pipeline
// processes in their own process group so timeout/signal cancellation terminates
// the entire process tree immediately instead of leaving orphan child processes.
func configureHookProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
