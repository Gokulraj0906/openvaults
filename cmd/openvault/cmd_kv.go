package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/gokulraj0906/openvaults/pkg/client"
)

func kvPath(p string) string { return strings.Trim(p, "/") }

func kvGet(args []string) error {
	fs, c := newFlags("kv get", "kv get [-version N] [-field NAME] PATH")
	version := fs.Int("version", 0, "version to read (default latest)")
	field := fs.String("field", "", "print only this field's value (raw, no formatting)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "PATH"); err != nil {
		return err
	}
	path := "kv/data/" + kvPath(pos[0])
	if *version > 0 {
		path += "?version=" + strconv.Itoa(*version)
	}
	v, err := c.call("GET", path, nil)
	if err != nil {
		return err
	}
	m, _ := v.(map[string]any)
	data, _ := m["data"].(map[string]any)
	if *field != "" {
		val, ok := data[*field]
		if !ok {
			return fmt.Errorf("field %q not found", *field)
		}
		if s, ok := val.(string); ok {
			fmt.Print(s)
			if fi, _ := os.Stdout.Stat(); fi != nil && fi.Mode()&os.ModeCharDevice != 0 {
				fmt.Println()
			}
			return nil
		}
		b, _ := json.Marshal(val)
		fmt.Println(string(b))
		return nil
	}
	if c.format == "json" {
		c.print(m)
		return nil
	}
	if meta, ok := m["metadata"].(map[string]any); ok {
		fmt.Printf("== Metadata ==\n")
		printTable(os.Stdout, meta)
		fmt.Println()
	}
	fmt.Printf("== Data ==\n")
	printTable(os.Stdout, data)
	return nil
}

// parseKV turns k=v args into a map. v may be @file or - (stdin).
func parseKV(args []string) (map[string]any, error) {
	data := map[string]any{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("expected key=value, got %q", a)
		}
		val, err := readValue(v)
		if err != nil {
			return nil, err
		}
		data[k] = val
	}
	return data, nil
}

func kvWriteCmd(method, name string, args []string) error {
	fs, c := newFlags("kv "+name, "kv "+name+" [-cas N] [-json FILE|-] PATH key=value [key=@file] [key=-]")
	cas := fs.Int("cas", -1, "check-and-set: only write if the current version equals N (0 = must not exist)")
	jsonIn := fs.String("json", "", "read the secret as a JSON object from FILE or - (stdin)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "PATH"); err != nil {
		return err
	}
	var data map[string]any
	if *jsonIn != "" {
		src := *jsonIn
		if src != "-" {
			src = "@" + src
		}
		raw, err := readValue(src)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			return fmt.Errorf("-json input must be a JSON object: %w", err)
		}
	} else {
		if len(pos) < 2 {
			return fmt.Errorf("give at least one key=value pair (or -json FILE)")
		}
		if data, err = parseKV(pos[1:]); err != nil {
			return err
		}
	}
	body := map[string]any{"data": data}
	if *cas >= 0 {
		body["options"] = map[string]int{"cas": *cas}
	}
	v, err := c.call(method, "kv/data/"+kvPath(pos[0]), body)
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func kvPut(args []string) error   { return kvWriteCmd("PUT", "put", args) }
func kvPatch(args []string) error { return kvWriteCmd("PATCH", "patch", args) }

func kvVersionsCmd(name, endpoint string, args []string, required bool) error {
	fs, c := newFlags("kv "+name, "kv "+name+" [-versions 1,2] PATH")
	var versions multi
	fs.Var(&versions, "versions", "comma-separated version numbers")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "PATH"); err != nil {
		return err
	}
	var vs []int
	for _, s := range versions {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("bad version %q", s)
		}
		vs = append(vs, n)
	}
	if required && len(vs) == 0 {
		return fmt.Errorf("-versions is required")
	}
	if name == "delete" && len(vs) == 0 {
		_, err = c.call("DELETE", "kv/data/"+kvPath(pos[0]), nil)
	} else {
		_, err = c.call("POST", "kv/"+endpoint+"/"+kvPath(pos[0]), map[string]any{"versions": vs})
	}
	if err != nil {
		return err
	}
	fmt.Println("Success!")
	return nil
}

func kvDelete(args []string) error   { return kvVersionsCmd("delete", "delete", args, false) }
func kvUndelete(args []string) error { return kvVersionsCmd("undelete", "undelete", args, true) }
func kvDestroy(args []string) error  { return kvVersionsCmd("destroy", "destroy", args, true) }

func kvList(args []string) error {
	fs, c := newFlags("kv list", "kv list [PREFIX]")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	prefix := ""
	if len(pos) > 0 {
		prefix = kvPath(pos[0])
		if prefix != "" {
			prefix += "/"
		}
	}
	v, err := c.call("LIST", "kv/metadata/"+prefix, nil)
	if client.IsNotFound(err) {
		if c.format == "json" {
			fmt.Println("[]")
		} else {
			fmt.Fprintln(os.Stderr, "No secrets found.")
		}
		return nil
	}
	if err != nil {
		return err
	}
	keys := v.(map[string]any)["keys"]
	c.print(keys)
	return nil
}

func kvMetadata(args []string) error {
	fs, c := newFlags("kv metadata", "kv metadata get|put|delete PATH [-max-versions N] [-cas-required] [-custom k=v]")
	maxV := fs.Int("max-versions", 0, "number of versions to keep (put)")
	casReq := fs.String("cas-required", "", "true/false: require check-and-set on writes (put)")
	var custom multi
	fs.Var(&custom, "custom", "custom metadata key=value (repeatable, put)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 2, "get|put|delete PATH"); err != nil {
		return err
	}
	p := "kv/metadata/" + kvPath(pos[1])
	var v any
	switch pos[0] {
	case "get":
		v, err = c.call("GET", p, nil)
	case "delete":
		v, err = c.call("DELETE", p, nil)
	case "put":
		body := map[string]any{}
		if *maxV > 0 {
			body["max_versions"] = *maxV
		}
		if *casReq != "" {
			b, err := strconv.ParseBool(*casReq)
			if err != nil {
				return fmt.Errorf("-cas-required must be true or false")
			}
			body["cas_required"] = b
		}
		if len(custom) > 0 {
			cm := map[string]string{}
			for _, kv := range custom {
				k, val, _ := strings.Cut(kv, "=")
				cm[k] = val
			}
			body["custom_metadata"] = cm
		}
		v, err = c.call("POST", p, body)
	default:
		return fmt.Errorf("unknown metadata action %q", pos[0])
	}
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

var envNameRe = regexp.MustCompile(`[^A-Za-z0-9_]`)

// envName converts a secret field name into a valid environment variable name.
func envName(prefix, field string) string {
	n := strings.ToUpper(envNameRe.ReplaceAllString(prefix+field, "_"))
	if n != "" && n[0] >= '0' && n[0] <= '9' {
		n = "_" + n
	}
	return n
}

func fieldString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func kvExport(args []string) error {
	fs, c := newFlags("kv export", "kv export [-as dotenv|env|powershell|cmd|json] [-prefix P] PATH")
	f := fs.String("as", "dotenv", "output style: dotenv, env (POSIX shell), powershell, cmd, json")
	prefix := fs.String("prefix", "", "prefix added to every variable name")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "PATH"); err != nil {
		return err
	}
	cl, err := c.client()
	if err != nil {
		return err
	}
	cx, cancel := ctx()
	defer cancel()
	data, err := cl.KVGet(cx, kvPath(pos[0]))
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if *f == "json" {
		out := map[string]string{}
		for _, k := range keys {
			out[envName(*prefix, k)] = fieldString(data[k])
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	for _, k := range keys {
		name, val := envName(*prefix, k), fieldString(data[k])
		switch *f {
		case "dotenv":
			fmt.Printf("%s=%s\n", name, strconv.Quote(val))
		case "env":
			fmt.Printf("export %s='%s'\n", name, strings.ReplaceAll(val, "'", `'\''`))
		case "powershell":
			fmt.Printf("$env:%s = '%s'\n", name, strings.ReplaceAll(val, "'", "''"))
		case "cmd":
			fmt.Printf("set \"%s=%s\"\n", name, val)
		default:
			return fmt.Errorf("unknown -as %q", *f)
		}
	}
	return nil
}

// cmdRun injects secrets as environment variables into any program. This
// makes OpenVault usable from every language with no SDK at all.
func cmdRun(args []string) error {
	fs, c := newFlags("run", `run [-secret PATH]... [-env NAME=PATH#field]... [-prefix P] -- COMMAND [ARGS...]

Examples:
  openvault run -secret myapp/prod -- node server.js
  openvault run -env DATABASE_URL=myapp/prod#db_url -- python app.py
  openvault run -secret shared/aws -prefix AWS_ -- ./deploy.sh`)
	var secrets, envs multi
	fs.Var(&secrets, "secret", "KV path whose fields all become environment variables (repeatable)")
	fs.Var(&envs, "env", "NAME=PATH#field: set NAME from one field (repeatable)")
	prefix := fs.String("prefix", "", "prefix for variables created by -secret")
	noInherit := fs.Bool("clean-env", false, "do not inherit the current environment (only PATH and injected vars)")
	// Stop at "--" so the child's flags are not parsed as ours.
	var rest []string
	for i, a := range args {
		if a == "--" {
			rest = args[i+1:]
			args = args[:i]
			break
		}
	}
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		rest = pos
	}
	if len(rest) == 0 {
		return fmt.Errorf("no command given (use: openvault run [flags] -- COMMAND ARGS)")
	}
	if len(secrets) == 0 && len(envs) == 0 {
		return fmt.Errorf("give at least one -secret or -env")
	}
	cl, err := c.client()
	if err != nil {
		return err
	}
	cx, cancel := ctx()
	defer cancel()
	inject := map[string]string{}
	cache := map[string]map[string]any{}
	get := func(p string) (map[string]any, error) {
		if d, ok := cache[p]; ok {
			return d, nil
		}
		d, err := cl.KVGet(cx, p)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", p, err)
		}
		cache[p] = d
		return d, nil
	}
	for _, s := range secrets {
		d, err := get(kvPath(s))
		if err != nil {
			return err
		}
		for k, v := range d {
			inject[envName(*prefix, k)] = fieldString(v)
		}
	}
	for _, e := range envs {
		name, ref, ok := strings.Cut(e, "=")
		p, field, ok2 := strings.Cut(ref, "#")
		if !ok || !ok2 || name == "" || field == "" {
			return fmt.Errorf("-env must look like NAME=path/to/secret#field, got %q", e)
		}
		d, err := get(kvPath(p))
		if err != nil {
			return err
		}
		v, ok := d[field]
		if !ok {
			return fmt.Errorf("field %q not found in %s", field, p)
		}
		inject[name] = fieldString(v)
	}
	cancel()

	// Running the operator's own command is what "openvault run" is for.
	cmd := exec.Command(rest[0], rest[1:]...) // #nosec G204 G702 -- command comes from the operator's own argv
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	var env []string
	if *noInherit {
		for _, k := range []string{"PATH", "SYSTEMROOT", "HOME", "USERPROFILE", "TEMP", "TMP"} {
			if v, ok := os.LookupEnv(k); ok {
				env = append(env, k+"="+v)
			}
		}
	} else {
		for _, kv := range os.Environ() {
			// Never leak the vault token to the child unless it was asked for.
			if strings.HasPrefix(kv, "OPENVAULT_TOKEN=") {
				continue
			}
			env = append(env, kv)
		}
	}
	for k, v := range inject {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return &exitError{code: ee.ExitCode()}
		}
		return err
	}
	return nil
}
