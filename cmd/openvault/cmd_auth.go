package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gokulraj0906/openvaults/internal/audit"
)

func cmdLogin(args []string) error {
	fs, c := newFlags("login", "login [TOKEN | -method approle -role-id ID -secret-id ID]   (omit TOKEN to type it)")
	method := fs.String("method", "token", "token or approle")
	roleID := fs.String("role-id", "", "AppRole role_id")
	secretID := fs.String("secret-id", "", "AppRole secret_id (or - to read from stdin)")
	noStore := fs.Bool("no-store", false, "print the token instead of saving it")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	var token string
	switch *method {
	case "token":
		if len(pos) > 0 {
			token = pos[0]
		} else if token, err = readSecretLine("Token: "); err != nil {
			return err
		}
		c.token = token
		if _, err := c.call("GET", "auth/token/lookup-self", nil); err != nil {
			return fmt.Errorf("token rejected: %w", err)
		}
	case "approle":
		sid, err := readValue(*secretID)
		if err != nil {
			return err
		}
		v, err := c.call("POST", "auth/approle/login", map[string]string{"role_id": *roleID, "secret_id": sid})
		if err != nil {
			return err
		}
		token = v.(map[string]any)["client_token"].(string)
	default:
		return fmt.Errorf("unknown -method %q", *method)
	}
	if *noStore {
		fmt.Println(token)
		return nil
	}
	if err := saveToken(token); err != nil {
		return err
	}
	fmt.Println("Success! You are now authenticated.")
	return nil
}

func tokenCreate(args []string) error {
	fs, c := newFlags("token create", "token create [-policy P]... [-ttl 1h] [-explicit-max-ttl 24h] [-num-uses N] [-display-name NAME] [-orphan] [-bound-cidr CIDR]... [-field client_token]")
	var policies, cidrs multi
	fs.Var(&policies, "policy", "policy to attach (repeatable); default: the parent's policies")
	fs.Var(&cidrs, "bound-cidr", "only accept this token from these CIDRs (repeatable)")
	ttl := fs.String("ttl", "", "time to live, e.g. 30m, 1h, 7d")
	maxTTL := fs.String("explicit-max-ttl", "", "hard maximum lifetime, even with renewals")
	uses := fs.Int("num-uses", 0, "maximum number of uses (0 = unlimited)")
	name := fs.String("display-name", "", "human-readable name (shown in audit logs)")
	orphan := fs.Bool("orphan", false, "do not revoke this token when its parent is revoked (needs sudo)")
	renewable := fs.Bool("renewable", true, "allow renewal")
	field := fs.String("field", "", "print only this field (e.g. client_token)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	_ = pos
	body := map[string]any{"policies": []string(policies), "num_uses": *uses, "display_name": *name,
		"no_parent": *orphan, "renewable": *renewable, "bound_cidrs": []string(cidrs)}
	if *ttl != "" {
		body["ttl"] = *ttl
	}
	if *maxTTL != "" {
		body["explicit_max_ttl"] = *maxTTL
	}
	v, err := c.call("POST", "auth/token/create", body)
	if err != nil {
		return err
	}
	if *field != "" {
		fmt.Println(v.(map[string]any)[*field])
		return nil
	}
	c.print(v)
	return nil
}

func tokenLookup(args []string) error {
	fs, c := newFlags("token lookup", "token lookup [TOKEN | -accessor ACCESSOR]")
	acc := fs.String("accessor", "", "look up by accessor")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	var v any
	switch {
	case *acc != "":
		v, err = c.call("POST", "auth/token/lookup-accessor", map[string]string{"accessor": *acc})
	case len(pos) > 0:
		v, err = c.call("POST", "auth/token/lookup", map[string]string{"token": pos[0]})
	default:
		v, err = c.call("GET", "auth/token/lookup-self", nil)
	}
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func tokenRenew(args []string) error {
	fs, c := newFlags("token renew", "token renew [-increment 1h] [TOKEN]")
	inc := fs.String("increment", "", "requested extension")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	body := map[string]any{}
	if *inc != "" {
		body["increment"] = *inc
	}
	var v any
	if len(pos) > 0 {
		body["token"] = pos[0]
		v, err = c.call("POST", "auth/token/renew", body)
	} else {
		v, err = c.call("POST", "auth/token/renew-self", body)
	}
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func tokenRevoke(args []string) error {
	fs, c := newFlags("token revoke", "token revoke [-self | -accessor ACCESSOR | TOKEN]")
	self := fs.Bool("self", false, "revoke the token you are using")
	acc := fs.String("accessor", "", "revoke by accessor")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch {
	case *self:
		_, err = c.call("POST", "auth/token/revoke-self", nil)
	case *acc != "":
		_, err = c.call("POST", "auth/token/revoke-accessor", map[string]string{"accessor": *acc})
	case len(pos) > 0:
		_, err = c.call("POST", "auth/token/revoke", map[string]string{"token": pos[0]})
	default:
		return fmt.Errorf("give TOKEN, -accessor or -self")
	}
	if err != nil {
		return err
	}
	fmt.Println("Success! Token revoked (and any tokens created from it).")
	return nil
}

func tokenCaps(args []string) error {
	fs, c := newFlags("token capabilities", "token capabilities PATH...")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "PATH"); err != nil {
		return err
	}
	v, err := c.call("POST", "sys/capabilities-self", map[string]any{"paths": pos})
	if err != nil {
		return err
	}
	if c.format == "json" {
		c.print(v)
		return nil
	}
	caps := v.(map[string]any)["capabilities"].(map[string]any)
	for _, p := range pos {
		p = strings.TrimPrefix(strings.TrimPrefix(p, "/"), "v1/")
		fmt.Printf("%s: %s\n", p, scalar(caps[p]))
	}
	return nil
}

func policyList(args []string) error {
	fs, c := newFlags("policy list", "policy list")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	v, err := c.call("GET", "sys/policies", nil)
	if err != nil {
		return err
	}
	c.print(v.(map[string]any)["keys"])
	return nil
}

func policyRead(args []string) error {
	fs, c := newFlags("policy read", "policy read NAME")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "NAME"); err != nil {
		return err
	}
	v, err := c.call("GET", "sys/policies/"+pos[0], nil)
	if err != nil {
		return err
	}
	c.format = "json" // policies are always shown as JSON
	c.print(v)
	return nil
}

func policyWrite(args []string) error {
	fs, c := newFlags("policy write", `policy write NAME FILE|-
Policy format (JSON):
  {"rules": [{"path": "kv/data/myapp/*", "capabilities": ["read", "list"]}]}`)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 2, "NAME FILE"); err != nil {
		return err
	}
	src := pos[1]
	if src != "-" {
		src = "@" + src
	}
	raw, err := readValue(src)
	if err != nil {
		return err
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		return fmt.Errorf("policy file is not valid JSON: %w", err)
	}
	if _, err := c.call("PUT", "sys/policies/"+pos[0], body); err != nil {
		return err
	}
	fmt.Printf("Success! Policy %q written.\n", pos[0])
	return nil
}

func policyDelete(args []string) error {
	fs, c := newFlags("policy delete", "policy delete NAME")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "NAME"); err != nil {
		return err
	}
	if _, err := c.call("DELETE", "sys/policies/"+pos[0], nil); err != nil {
		return err
	}
	fmt.Println("Success!")
	return nil
}

func approleWrite(args []string) error {
	fs, c := newFlags("approle write", "approle write NAME [-policy P]... [-token-ttl 1h] [-token-max-ttl 24h] [-secret-id-ttl 24h] [-secret-id-num-uses 1] [-bound-cidr CIDR]...")
	var policies, cidrs, tcidrs multi
	fs.Var(&policies, "policy", "policy granted to tokens from this role (repeatable)")
	fs.Var(&cidrs, "bound-cidr", "only allow login from these CIDRs (repeatable)")
	fs.Var(&tcidrs, "token-bound-cidr", "bind issued tokens to these CIDRs (repeatable)")
	tokenTTL := fs.String("token-ttl", "", "TTL of issued tokens")
	tokenMax := fs.String("token-max-ttl", "", "max TTL of issued tokens")
	sidTTL := fs.String("secret-id-ttl", "", "lifetime of secret_ids (0 = never expire)")
	sidUses := fs.Int("secret-id-num-uses", -1, "logins allowed per secret_id (0 = unlimited)")
	tokUses := fs.Int("token-num-uses", -1, "uses per issued token (0 = unlimited)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "NAME"); err != nil {
		return err
	}
	body := map[string]any{}
	if len(policies) > 0 {
		body["policies"] = []string(policies)
	}
	if len(cidrs) > 0 {
		body["bound_cidrs"] = []string(cidrs)
	}
	if len(tcidrs) > 0 {
		body["token_bound_cidrs"] = []string(tcidrs)
	}
	for k, v := range map[string]string{"token_ttl": *tokenTTL, "token_max_ttl": *tokenMax, "secret_id_ttl": *sidTTL} {
		if v != "" {
			body[k] = v
		}
	}
	if *sidUses >= 0 {
		body["secret_id_num_uses"] = *sidUses
	}
	if *tokUses >= 0 {
		body["token_num_uses"] = *tokUses
	}
	if _, err := c.call("POST", "auth/approle/role/"+pos[0], body); err != nil {
		return err
	}
	fmt.Printf("Success! Role %q written. Next: openvault approle role-id %s && openvault approle secret-id %s\n", pos[0], pos[0], pos[0])
	return nil
}

func approleSimple(name, method, suffix string) func([]string) error {
	return func(args []string) error {
		fs, c := newFlags("approle "+name, "approle "+name+" NAME")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "NAME"); err != nil {
			return err
		}
		v, err := c.call(method, "auth/approle/role/"+pos[0]+suffix, nil)
		if err != nil {
			return err
		}
		c.print(v)
		return nil
	}
}

var (
	approleRead     = approleSimple("read", "GET", "")
	approleDelete   = approleSimple("delete", "DELETE", "")
	approleRoleID   = approleSimple("role-id", "GET", "/role-id")
	approleSecretID = approleSimple("secret-id", "POST", "/secret-id")
)

func approleList(args []string) error {
	fs, c := newFlags("approle list", "approle list")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	v, err := c.call("GET", "auth/approle/role", nil)
	if err != nil {
		return err
	}
	c.print(v.(map[string]any)["keys"])
	return nil
}

func approleLogin(args []string) error {
	return cmdLogin(append([]string{"-method", "approle"}, args...))
}

func auditVerify(args []string) error {
	fs, c := newFlags("audit verify", "audit verify [-public-key BASE64 | -fetch-key] FILE")
	pub := fs.String("public-key", "", "audit signing public key (base64), from GET /v1/sys/audit/public-key")
	fetch := fs.Bool("fetch-key", false, "fetch the public key from the server")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "FILE"); err != nil {
		return err
	}
	var key []byte
	if *fetch {
		v, err := c.call("GET", "sys/audit/public-key", nil)
		if err != nil {
			return err
		}
		*pub = v.(map[string]any)["public_key"].(string)
	}
	if *pub != "" {
		if key, err = base64.StdEncoding.DecodeString(*pub); err != nil {
			return fmt.Errorf("bad -public-key: %w", err)
		}
	}
	f, err := os.Open(filepath.Clean(pos[0])) // #nosec G703 -- audit log path the operator typed
	if err != nil {
		return err
	}
	defer f.Close()
	rep, verr := audit.Verify(f, key)
	c.print(map[string]any{
		"records": rep.Records, "checkpoints": rep.Checkpoints, "verified_checkpoints": rep.VerifiedCheckpts,
		"last_seq": rep.LastSeq, "last_hash": rep.LastHash, "records_after_last_checkpoint": rep.Unsigned,
		"chain_restarts": rep.Restarts,
	})
	if verr != nil {
		return fmt.Errorf("AUDIT LOG VERIFICATION FAILED: %w", verr)
	}
	if key == nil {
		fmt.Fprintln(os.Stderr, "Chain OK. Signatures were not checked (pass -public-key or -fetch-key).")
	} else {
		fmt.Fprintln(os.Stderr, "Chain OK and all checkpoint signatures valid.")
	}
	return nil
}

func cmdAPI(args []string) error {
	fs, c := newFlags("api", `api METHOD PATH [JSON|@FILE|-]
Examples:
  openvault api GET sys/health
  openvault api LIST kv/metadata/
  openvault api POST transit/encrypt/orders '{"plaintext":"aGVsbG8="}'`)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 2, "METHOD PATH"); err != nil {
		return err
	}
	var body any
	if len(pos) > 2 {
		raw, err := readValue(pos[2])
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			return fmt.Errorf("body must be JSON: %w", err)
		}
	}
	path := strings.TrimPrefix(strings.TrimPrefix(pos[1], "/"), "v1/")
	v, err := c.call(strings.ToUpper(pos[0]), path, body)
	if err != nil {
		return err
	}
	c.format = "json"
	c.print(v)
	return nil
}
