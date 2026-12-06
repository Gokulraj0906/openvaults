//go:build !windows

package main

import (
	"errors"
	"runtime"
)

func runningAsService() bool         { return false }
func runService(args []string) error { return cmdServer(args) }

func cmdService([]string) error {
	if runtime.GOOS == "darwin" {
		return errors.New("on macOS use launchd: see deploy/launchd/com.openvault.server.plist")
	}
	return errors.New("on Linux use systemd: see deploy/systemd/openvault.service (BSD: run 'openvault server' from rc.d)")
}
