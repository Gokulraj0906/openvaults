package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gokulraj0906/openvaults/pkg/client"
)

// common holds client flags shared by every command.
type common struct {
	addr, token, caCert, clientCert, clientKey, format string
	skipVerify                                         bool
}

func newFlags(name, usageLine string) (*flag.FlagSet, *common) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	c := &common{}
	fs.StringVar(&c.addr, "addr", os.Getenv("OPENVAULT_ADDR"), "server address (OPENVAULT_ADDR)")
	fs.StringVar(&c.token, "token", "", "client token (OPENVAULT_TOKEN)")
	fs.StringVar(&c.caCert, "ca-cert", os.Getenv("OPENVAULT_CACERT"), "PEM CA certificate to trust (OPENVAULT_CACERT)")
	fs.StringVar(&c.clientCert, "client-cert", os.Getenv("OPENVAULT_CLIENT_CERT"), "PEM client certificate for mTLS")
	fs.StringVar(&c.clientKey, "client-key", os.Getenv("OPENVAULT_CLIENT_KEY"), "PEM client key for mTLS")
	skip, _ := strconv.ParseBool(os.Getenv("OPENVAULT_SKIP_VERIFY"))
	fs.BoolVar(&c.skipVerify, "tls-skip-verify", skip, "skip TLS verification (testing only)")
	def := os.Getenv("OPENVAULT_FORMAT")
	if def == "" {
		def = "table"
	}
	fs.StringVar(&c.format, "format", def, "output format: table or json")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: openvault %s\n\nFlags:\n", usageLine)
		fs.PrintDefaults()
	}
	return fs, c
}

// parse parses flags that may appear before, between or after positional
// arguments. Everything after "--" is positional.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func (c *common) client() (*client.Client, error) {
	cfg := client.Config{
		Address: c.addr, Token: c.token, CACert: c.caCert,
		ClientCert: c.clientCert, ClientKey: c.clientKey, InsecureSkipVerify: c.skipVerify,
	}
	if cfg.Token == "" {
		cfg.Token = os.Getenv("OPENVAULT_TOKEN")
	}
	if cfg.Token == "" {
		if b, err := os.ReadFile(client.TokenFilePath()); err == nil {
			cfg.Token = strings.TrimSpace(string(b))
		}
	}
	return client.New(cfg)
}

func ctx() (context.Context, context.CancelFunc) {
	c, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	c2, cancel2 := context.WithTimeout(c, 2*time.Minute)
	return c2, func() { cancel2(); cancel() }
}

// call performs an API call and decodes data into a generic value.
func (c *common) call(method, path string, body any) (any, error) {
	cl, err := c.client()
	if err != nil {
		return nil, err
	}
	cx, cancel := ctx()
	defer cancel()
	var out any
	return out, cl.Do(cx, method, path, body, &out)
}

func sorted(s []string) []string { sort.Strings(s); return s }

// print writes v as JSON or as an aligned key/value table.
func (c *common) print(v any) {
	if c.format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		return
	}
	printTable(os.Stdout, v)
}

func printTable(w io.Writer, v any) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		width := 3
		for k := range t {
			keys = append(keys, k)
			width = max(width, len(k))
		}
		sort.Strings(keys)
		fmt.Fprintf(w, "%-*s  %s\n%-*s  %s\n", width, "Key", "Value", width, "---", "-----")
		for _, k := range keys {
			fmt.Fprintf(w, "%-*s  %s\n", width, k, scalar(t[k]))
		}
	case []any:
		for _, x := range t {
			fmt.Fprintln(w, scalar(x))
		}
	case nil:
		fmt.Fprintln(w, "Success!")
	default:
		fmt.Fprintln(w, scalar(t))
	}
}

func scalar(v any) string {
	switch t := v.(type) {
	case nil:
		return "n/a"
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = scalar(x)
		}
		return "[" + strings.Join(parts, " ") + "]"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, strings.Split(v, ",")...); return nil }

func need(args []string, n int, what string) error {
	if len(args) < n {
		return fmt.Errorf("missing argument: %s", what)
	}
	return nil
}

// readValue resolves "@file" (file contents) and "-" (stdin); otherwise the literal.
func readValue(v string) (string, error) {
	switch {
	case v == "-":
		b, err := io.ReadAll(os.Stdin)
		return strings.TrimRight(string(b), "\r\n"), err
	case strings.HasPrefix(v, "@"):
		b, err := os.ReadFile(filepath.Clean(v[1:])) // #nosec G703 -- "@file" is a path the operator typed
		return string(b), err
	}
	return v, nil
}

// readSecretLine reads a single line from stdin (used for unseal shares).
func readSecretLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	var b strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(buf)
		if n > 0 {
			if buf[0] == '\n' {
				break
			}
			b.WriteByte(buf[0])
		}
		if err != nil {
			break
		}
	}
	return strings.TrimSpace(b.String()), nil
}

func saveToken(t string) error {
	path := client.TokenFilePath()
	if err := os.WriteFile(path, []byte(t+"\n"), 0o600); err != nil { // #nosec G703 -- the user's own home directory
		return fmt.Errorf("saving token to %s: %w", path, err)
	}
	fmt.Fprintf(os.Stderr, "Token saved to %s (later commands use it automatically).\n", path)
	return nil
}
