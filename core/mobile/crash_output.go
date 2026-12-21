package mobile

import (
	"os"
	"runtime/debug"
)

// SetCrashOutput duplicates a private, app-owned descriptor in the Go runtime.
// The caller rotates the previous process's file before installing the new sink.
func SetCrashOutput(path string) error {
	if path == "" {
		return debug.SetCrashOutput(nil, debug.CrashOptions{})
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	return debug.SetCrashOutput(file, debug.CrashOptions{})
}
