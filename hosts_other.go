//go:build !windows

package upin

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// SystemHostsPath returns the path of the hosts file of the system.
func SystemHostsPath() string { return "/etc/hosts" }

// swapFile puts temp in the place of path, with the mode and the owner of
// the file that was there, or readable by everybody when there was none.
func swapFile(temp, path string) error {
	mode := fs.FileMode(0644)
	info, err := os.Stat(path)
	switch {
	case err == nil:
		mode = info.Mode().Perm()
		if st, ok := info.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
			if err := os.Chown(temp, int(st.Uid), int(st.Gid)); err != nil {
				return err
			}
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := os.Chmod(temp, mode); err != nil {
		return err
	}
	return os.Rename(temp, path)
}
