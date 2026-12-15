//go:build !windows

package main

import (
	"errors"
	"os"
)

// renameRetryable: elsewhere only a permission error is worth another try.
func renameRetryable(err error) bool { return errors.Is(err, os.ErrPermission) }
