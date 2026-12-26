//go:build !windows && !linux && !darwin

package upin

import (
	"fmt"
	"runtime"
)

func listSystemRoots() (*CertList, error) {
	return nil, fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
}
