//go:build windows

package client

import "os/exec"

func configureHookProcessGroup(cmd *exec.Cmd) {
	// Default exec.CommandContext termination applies on Windows.
}
