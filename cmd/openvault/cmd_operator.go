package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gokulraj0906/openvaults/pkg/client"
)

func cmdStatus(args []string) error {
	fs, c := newFlags("status", "status")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	v, err := c.call("GET", "sys/seal-status", nil)
	if err != nil {
		return err
	}
	c.print(v)
	if m, ok := v.(map[string]any); ok && m["sealed"] == true {
		return &exitError{code: 2} // scripts can test: sealed => exit 2
	}
	return nil
}

func opInit(args []string) error {
	fs, c := newFlags("operator init", "operator init [-shares 5] [-threshold 3]")
	shares := fs.Int("shares", 5, "number of unseal key shares to create")
	threshold := fs.Int("threshold", 3, "number of shares required to unseal")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	v, err := c.call("POST", "sys/init", map[string]int{"secret_shares": *shares, "secret_threshold": *threshold})
	if err != nil {
		return err
	}
	if c.format == "json" {
		c.print(v)
		return nil
	}
	m := v.(map[string]any)
	for i, k := range m["keys_base64"].([]any) {
		fmt.Printf("Unseal Key %d: %s\n", i+1, k)
	}
	fmt.Printf("\nInitial Root Token: %s\n\n", m["root_token"])
	fmt.Printf(`Vault initialised with %d key shares and a threshold of %d.

SAVE THESE NOW. They are shown exactly once and are never stored by the server.
 - Give each unseal key to a different person or keep each in a different place
   (password manager, hardware key, printed copy in a safe, ...).
 - The vault starts SEALED. Unseal it with %d shares: openvault operator unseal
 - Use the root token only for setup (policies, auth), then revoke it:
     openvault token revoke -self
   A new root token can be generated later by a quorum of key holders
   (openvault operator generate-root).
`, *shares, *threshold, *threshold)
	return nil
}

func opUnseal(args []string) error {
	fs, c := newFlags("operator unseal", "operator unseal [-reset] [SHARE]   (omit SHARE to type it, or pipe it on stdin)")
	reset := fs.Bool("reset", false, "discard shares submitted so far")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	body := map[string]any{"reset": *reset}
	if !*reset {
		share := ""
		if len(pos) > 0 {
			share = pos[0]
		} else {
			if share, err = readSecretLine("Unseal share (input is not stored): "); err != nil {
				return err
			}
		}
		body["key"] = share
	}
	v, err := c.call("POST", "sys/unseal", body)
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func opSeal(args []string) error {
	fs, c := newFlags("operator seal", "operator seal")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if _, err := c.call("POST", "sys/seal", nil); err != nil {
		return err
	}
	fmt.Println("Vault sealed. Every client loses access until it is unsealed with the key shares.")
	return nil
}

func opRotate(args []string) error {
	fs, c := newFlags("operator rotate", "operator rotate kek | namespace <kv|transit|auth|sys>")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "kek or namespace"); err != nil {
		return err
	}
	var v any
	switch pos[0] {
	case "kek":
		v, err = c.call("POST", "sys/rotate/kek", nil)
	case "namespace":
		if err := need(pos, 2, "namespace name"); err != nil {
			return err
		}
		v, err = c.call("POST", "sys/rotate/namespace/"+pos[1], nil)
	default:
		return fmt.Errorf("rotate what? use 'kek' or 'namespace NAME'")
	}
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func opKeyStatus(args []string) error {
	fs, c := newFlags("operator key-status", "operator key-status")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	v, err := c.call("GET", "sys/key-status", nil)
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func opRekey(args []string) error {
	fs, c := newFlags("operator rekey", "operator rekey -init -shares N -threshold T | [-nonce NONCE] SHARE | -status | -cancel")
	initOp := fs.Bool("init", false, "start a rekey (needs a sudo token)")
	shares := fs.Int("shares", 5, "new number of shares")
	threshold := fs.Int("threshold", 3, "new threshold")
	nonce := fs.String("nonce", "", "nonce of the rekey in progress")
	status := fs.Bool("status", false, "show progress")
	cancel := fs.Bool("cancel", false, "cancel the rekey")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	var v any
	switch {
	case *initOp:
		v, err = c.call("POST", "sys/rekey/init", map[string]int{"secret_shares": *shares, "secret_threshold": *threshold})
	case *status:
		v, err = c.call("GET", "sys/rekey", nil)
	case *cancel:
		v, err = c.call("DELETE", "sys/rekey", nil)
	default:
		share := ""
		if len(pos) > 0 {
			share = pos[0]
		} else if share, err = readSecretLine("Existing unseal share: "); err != nil {
			return err
		}
		v, err = c.call("POST", "sys/rekey/update", map[string]string{"key": share, "nonce": *nonce})
	}
	if err != nil {
		return err
	}
	c.print(v)
	if m, ok := v.(map[string]any); ok && m["complete"] == true {
		fmt.Println("\nRekey complete. The OLD shares no longer work. Distribute the new shares above now.")
	}
	return nil
}

func opGenerateRoot(args []string) error {
	fs, c := newFlags("operator generate-root", "operator generate-root [-nonce NONCE] SHARE | -status | -cancel")
	nonce := fs.String("nonce", "", "nonce of the operation in progress (from the first submission)")
	status := fs.Bool("status", false, "show progress")
	cancel := fs.Bool("cancel", false, "cancel the operation")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	var v any
	switch {
	case *status:
		v, err = c.call("GET", "sys/generate-root", nil)
	case *cancel:
		v, err = c.call("DELETE", "sys/generate-root", nil)
	default:
		share := ""
		if len(pos) > 0 {
			share = pos[0]
		} else if share, err = readSecretLine("Unseal share: "); err != nil {
			return err
		}
		v, err = c.call("POST", "sys/generate-root/update", map[string]string{"key": share, "nonce": *nonce})
	}
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func opBackup(args []string) error {
	fs, c := newFlags("operator backup", "operator backup FILE")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "output file"); err != nil {
		return err
	}
	cl, err := c.client()
	if err != nil {
		return err
	}
	req, err := http.NewRequest("GET", cl.Address()+"/v1/sys/backup", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cl.Token())
	hc, err := httpClientFor(c)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("backup failed: %s %s", resp.Status, strings.TrimSpace(string(b)))
	}
	f, err := os.OpenFile(filepath.Clean(pos[0]), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G703 -- backup path the operator typed
	if err != nil {
		return err
	}
	n, err := io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	fmt.Printf("Wrote %d bytes to %s. The snapshot holds only ciphertext; restoring it requires the unseal shares.\n", n, pos[0])
	return nil
}

// httpClientFor builds a raw HTTP client with the same TLS settings as the SDK.
func httpClientFor(c *common) (*http.Client, error) {
	cl, err := client.New(client.Config{Address: c.addr, CACert: c.caCert, ClientCert: c.clientCert, ClientKey: c.clientKey, InsecureSkipVerify: c.skipVerify})
	if err != nil {
		return nil, err
	}
	return cl.HTTPClient(), nil
}
