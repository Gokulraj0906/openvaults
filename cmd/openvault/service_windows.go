//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "OpenVault"

// runningAsService reports whether the Windows Service Control Manager started us.
func runningAsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type winService struct{ args []string }

func (w *winService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	done := make(chan error, 1)
	go func() { done <- cmdServer(w.args) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				serviceStop <- os.Interrupt
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// runService runs the server under the SCM. Services have no console, so
// logs go to %ProgramData%\OpenVault\openvault.log (or OPENVAULT_LOG_FILE).
func runService(args []string) error {
	logPath := os.Getenv("OPENVAULT_LOG_FILE")
	if logPath == "" {
		logPath = filepath.Join(programData(), "openvault.log")
	}
	logPath = filepath.Clean(logPath)
	// The path comes from the service's own environment, set by the
	// administrator who installed it.
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err == nil { // #nosec G703 -- administrator-set path
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil { // #nosec G304 G703 -- administrator-set path
			os.Stderr, os.Stdout = f, f
		}
	}
	if len(args) > 0 && args[0] == "server" {
		args = args[1:]
	}
	return svc.Run(serviceName, &winService{args: args})
}

func programData() string {
	if d := os.Getenv("ProgramData"); d != "" {
		return filepath.Join(d, "OpenVault")
	}
	return `C:\ProgramData\OpenVault`
}

func cmdService(args []string) error {
	return dispatch("service", args, map[string]func([]string) error{
		"install": svcInstall, "uninstall": svcUninstall, "start": svcStart, "stop": svcStop,
	})
}

func svcInstall(args []string) error {
	fs := flag.NewFlagSet("service install", flag.ContinueOnError)
	cfg := fs.String("config", filepath.Join(programData(), "openvault.json"), "absolute path to the server config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cfgAbs, err := filepath.Abs(*cfg)
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfgAbs); err != nil {
		return fmt.Errorf("config %s: %w (create it with 'openvault server -example-config')", cfgAbs, err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connecting to the service manager (run from an Administrator shell): %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		_ = s.Close()
		return errors.New("service OpenVault already exists (run 'openvault service uninstall' first)")
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: "OpenVault",
		Description: "OpenVault secrets and key management server. Starts sealed: unseal with 'openvault operator unseal'.",
		StartType:   mgr.StartAutomatic,
	}, "server", "-config", cfgAbs)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.NoAction},
	}, 86400)
	fmt.Printf("Installed service %s (%s server -config %s).\nStart it with: openvault service start\nLogs: %s\n",
		serviceName, exe, cfgAbs, filepath.Join(programData(), "openvault.log"))
	return nil
}

func withService(fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connecting to the service manager (run from an Administrator shell): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed", serviceName)
	}
	defer s.Close()
	return fn(s)
}

func svcUninstall([]string) error {
	return withService(func(s *mgr.Service) error {
		_, _ = s.Control(svc.Stop)
		if err := s.Delete(); err != nil {
			return err
		}
		fmt.Println("Removed service", serviceName)
		return nil
	})
}

func svcStart([]string) error {
	return withService(func(s *mgr.Service) error {
		if err := s.Start(); err != nil {
			return err
		}
		fmt.Println("Started", serviceName, "- it is sealed until you run 'openvault operator unseal'")
		return nil
	})
}

func svcStop([]string) error {
	return withService(func(s *mgr.Service) error {
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		fmt.Println("Stopping", serviceName)
		return nil
	})
}
