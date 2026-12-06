// Command openvault is a single, dependency-free binary that is both the
// OpenVault server and its command-line client. It runs on Linux, macOS,
// Windows and the BSDs (amd64 and arm64).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/gokulraj0906/openvaults/internal/core"
)

const usage = `OpenVault: self-hosted secrets and key management.

Usage: openvault <command> [subcommand] [flags] [args]

Server
  server            Run the server (-dev for an in-memory dev server)
  server -example-config   Print an example configuration file

Operator (setup and key custody)
  status            Show seal status
  operator init     Initialise a new vault (prints unseal shares + root token ONCE)
  operator unseal   Submit an unseal share
  operator seal     Seal the vault immediately (emergency)
  operator rotate   Rotate the KEK or a namespace key
  operator rekey    Replace the unseal shares (key holders must agree)
  operator generate-root   Break-glass: mint a root token with a quorum of shares
  operator backup   Download an encrypted snapshot of storage

Secrets
  kv get|put|patch|delete|undelete|destroy|list|metadata|export
  run               Run any program with secrets injected as environment variables

Encryption as a service
  transit create|list|info|rotate|config|delete|encrypt|decrypt|rewrap|datakey|sign|verify|hmac

Access control
  login             Store a token for later commands (or log in with AppRole)
  token create|lookup|renew|revoke|capabilities
  policy list|read|write|delete
  approle write|read|list|delete|role-id|secret-id|login

Other
  audit verify      Verify an audit log's hash chain and signatures
  api               Call any API endpoint directly (escape hatch)
  tls generate      Create a private CA + server/client certificates (no openssl needed)
  service install|uninstall|start|stop   Run as a Windows service (Linux: systemd, macOS: launchd)
  version           Print the version

Client configuration (flags or environment):
  -addr      OPENVAULT_ADDR        default http://127.0.0.1:8200
  -token     OPENVAULT_TOKEN       default: token saved by 'openvault login'
  -ca-cert   OPENVAULT_CACERT      PEM CA bundle for self-signed / private CAs
  -client-cert/-client-key  OPENVAULT_CLIENT_CERT / OPENVAULT_CLIENT_KEY (mTLS)
  -tls-skip-verify  OPENVAULT_SKIP_VERIFY  (testing only)
  -format    OPENVAULT_FORMAT      table (default) or json

Run 'openvault <command> -h' for details.
`

func main() {
	if runningAsService() {
		if err := runService(os.Args[1:]); err != nil {
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return // "-h": usage was printed; that is not an error
		}
		var ee *exitError
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

// exitError carries a child process exit code (from 'openvault run').
type exitError struct{ code int }

func (e *exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return nil
	case "version", "-v", "--version":
		fmt.Println("openvault", core.Version)
		return nil
	case "server":
		return cmdServer(rest)
	case "status":
		return cmdStatus(rest)
	case "operator":
		return dispatch("operator", rest, map[string]func([]string) error{
			"init": opInit, "unseal": opUnseal, "seal": opSeal, "rotate": opRotate,
			"rekey": opRekey, "generate-root": opGenerateRoot, "backup": opBackup, "key-status": opKeyStatus,
		})
	case "kv":
		return dispatch("kv", rest, map[string]func([]string) error{
			"get": kvGet, "put": kvPut, "patch": kvPatch, "delete": kvDelete, "undelete": kvUndelete,
			"destroy": kvDestroy, "list": kvList, "ls": kvList, "metadata": kvMetadata, "export": kvExport,
		})
	case "run":
		return cmdRun(rest)
	case "transit":
		return dispatch("transit", rest, map[string]func([]string) error{
			"create": trCreate, "list": trList, "info": trInfo, "rotate": trRotate, "config": trConfig,
			"delete": trDelete, "encrypt": trEncrypt, "decrypt": trDecrypt, "rewrap": trRewrap,
			"datakey": trDataKey, "sign": trSign, "verify": trVerify, "hmac": trHMAC,
		})
	case "login":
		return cmdLogin(rest)
	case "token":
		return dispatch("token", rest, map[string]func([]string) error{
			"create": tokenCreate, "lookup": tokenLookup, "renew": tokenRenew, "revoke": tokenRevoke, "capabilities": tokenCaps,
		})
	case "policy":
		return dispatch("policy", rest, map[string]func([]string) error{
			"list": policyList, "read": policyRead, "write": policyWrite, "delete": policyDelete,
		})
	case "approle":
		return dispatch("approle", rest, map[string]func([]string) error{
			"write": approleWrite, "read": approleRead, "list": approleList, "delete": approleDelete,
			"role-id": approleRoleID, "secret-id": approleSecretID, "login": approleLogin,
		})
	case "audit":
		return dispatch("audit", rest, map[string]func([]string) error{"verify": auditVerify})
	case "api":
		return cmdAPI(rest)
	case "service":
		return cmdService(rest)
	case "tls":
		return dispatch("tls", rest, map[string]func([]string) error{"generate": tlsGenerate})
	}
	return fmt.Errorf("unknown command %q (run 'openvault help')", cmd)
}

func dispatch(group string, args []string, subs map[string]func([]string) error) error {
	names := make([]string, 0, len(subs))
	for k := range subs {
		names = append(names, k)
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Printf("Usage: openvault %s <%s> [flags] [args]\n", group, strings.Join(sorted(names), "|"))
		return nil
	}
	fn, ok := subs[args[0]]
	if !ok {
		return fmt.Errorf("unknown subcommand %q for %q (choose from: %s)", args[0], group, strings.Join(sorted(names), ", "))
	}
	return fn(args[1:])
}
