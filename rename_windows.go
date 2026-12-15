//go:build windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// renameRetryable: ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33).
func renameRetryable(err error) bool {
	var en syscall.Errno
	if errors.As(err, &en) {
		return en == 5 || en == 32 || en == 33
	}
	return errors.Is(err, os.ErrPermission)
}
