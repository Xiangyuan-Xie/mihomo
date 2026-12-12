//go:build !windows

package interactive

import (
	"net"
	"os"
	"path/filepath"
)

func listen(name string) (net.Listener, func(), error) {
	// Do not unlink existing paths or accept an arbitrary destination when
	// running as a privileged sidecar. Transfer the private directory last.
	dir := filepath.Join("/tmp", name)
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.Remove(dir) }
	path := filepath.Join(dir, "socket")
	l, err := net.Listen("unix", path)
	if err == nil {
		err = os.Chmod(path, 0600)
	}
	if err == nil && os.Geteuid() != os.Getuid() {
		err = os.Chown(path, os.Getuid(), -1)
		if err == nil {
			err = os.Chown(dir, os.Getuid(), -1)
		}
	}
	if err != nil {
		if l != nil {
			_ = l.Close()
		}
		cleanup()
		return nil, nil, err
	}
	return l, cleanup, nil
}
