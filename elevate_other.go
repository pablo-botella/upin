//go:build !windows

package upin

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// IsElevated reports whether the process runs with administrator
// privileges: an elevated token on Windows, root on other systems. It only
// looks; it never asks for them.
func IsElevated() bool {
	return os.Geteuid() == 0
}

// RunElevated runs a program with administrator privileges, waits for it
// and returns its exit status. The system asks the user: the consent prompt
// on Windows, sudo on other systems, which needs a terminal. Here the
// program shares the standard input and output of this one.
func RunElevated(exe string, args ...string) (exitCode int, err error) {
	cmd := exec.Command("sudo", append([]string{"--", exe}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 0, fmt.Errorf("running %s elevated: %w", exe, err)
	}
	return 0, nil
}
