package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
)

// plaintextArg returns the bytes to process: the argument, @file, or - (stdin).
func plaintextArg(pos []string, idx int) ([]byte, error) {
	if len(pos) <= idx {
		return nil, fmt.Errorf("missing input (give TEXT, @FILE or - for stdin)")
	}
	v, err := readValue(pos[idx])
	return []byte(v), err
}

func b64ctx(s string) string {
	if s == "" {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func trSimple(name, usageLine, method, pathFmt string, nargs int, body func([]string) any) func([]string) error {
	return func(args []string) error {
		fs, c := newFlags("transit "+name, "transit "+usageLine)
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, nargs, "KEY"); err != nil {
			return err
		}
		var b any
		if body != nil {
			b = body(pos)
		}
		v, err := c.call(method, fmt.Sprintf(pathFmt, pos[0]), b)
		if err != nil {
			return err
		}
		c.print(v)
		return nil
	}
}

var (
	trInfo   = trSimple("info", "info KEY", "GET", "transit/keys/%s", 1, nil)
	trRotate = trSimple("rotate", "rotate KEY", "POST", "transit/keys/%s/rotate", 1, nil)
	trDelete = trSimple("delete", "delete KEY  (requires deletion_allowed=true via 'transit config')", "DELETE", "transit/keys/%s", 1, nil)
)

func trList(args []string) error {
	fs, c := newFlags("transit list", "transit list")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	v, err := c.call("GET", "transit/keys", nil)
	if err != nil {
		return err
	}
	if c.format == "json" {
		c.print(v)
		return nil
	}
	c.print(v.(map[string]any)["keys"])
	return nil
}

func trCreate(args []string) error {
	fs, c := newFlags("transit create", "transit create [-type aes256-gcm|ed25519|ecdsa-p256|ml-dsa-65|hybrid-ed25519-ml-dsa-65] [-auto-rotate 720h] KEY")
	typ := fs.String("type", "aes256-gcm", "key type")
	auto := fs.String("auto-rotate", "", "rotate automatically after this period (e.g. 720h, 30d)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "KEY"); err != nil {
		return err
	}
	body := map[string]any{"type": *typ}
	if *auto != "" {
		body["auto_rotate_period"] = *auto
	}
	v, err := c.call("POST", "transit/keys/"+pos[0], body)
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func trConfig(args []string) error {
	fs, c := newFlags("transit config", "transit config KEY [-min-decryption-version N] [-min-encryption-version N] [-deletion-allowed true|false] [-auto-rotate 720h|0]")
	minDec := fs.Int("min-decryption-version", 0, "oldest version allowed to decrypt")
	minEnc := fs.Int("min-encryption-version", -1, "version used to encrypt (0 = latest)")
	del := fs.String("deletion-allowed", "", "true/false")
	auto := fs.String("auto-rotate", "", "auto-rotation period, 0 to disable")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "KEY"); err != nil {
		return err
	}
	body := map[string]any{}
	if *minDec > 0 {
		body["min_decryption_version"] = *minDec
	}
	if *minEnc >= 0 {
		body["min_encryption_version"] = *minEnc
	}
	if *del != "" {
		body["deletion_allowed"] = *del == "true"
	}
	if *auto != "" {
		body["auto_rotate_period"] = *auto
	}
	v, err := c.call("POST", "transit/keys/"+pos[0]+"/config", body)
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func trEncrypt(args []string) error {
	fs, c := newFlags("transit encrypt", "transit encrypt [-context TEXT] KEY TEXT|@FILE|-")
	cx := fs.String("context", "", "additional authenticated data; must be given again to decrypt")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "KEY"); err != nil {
		return err
	}
	pt, err := plaintextArg(pos, 1)
	if err != nil {
		return err
	}
	body := map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)}
	if *cx != "" {
		body["context"] = b64ctx(*cx)
	}
	v, err := c.call("POST", "transit/encrypt/"+pos[0], body)
	if err != nil {
		return err
	}
	if c.format == "json" {
		c.print(v)
	} else {
		fmt.Println(v.(map[string]any)["ciphertext"])
	}
	return nil
}

func trDecrypt(args []string) error {
	fs, c := newFlags("transit decrypt", "transit decrypt [-context TEXT] KEY CIPHERTEXT|-")
	cx := fs.String("context", "", "the context given at encryption")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "KEY"); err != nil {
		return err
	}
	ct, err := plaintextArg(pos, 1)
	if err != nil {
		return err
	}
	body := map[string]string{"ciphertext": strings.TrimSpace(string(ct))}
	if *cx != "" {
		body["context"] = b64ctx(*cx)
	}
	v, err := c.call("POST", "transit/decrypt/"+pos[0], body)
	if err != nil {
		return err
	}
	if c.format == "json" {
		c.print(v)
		return nil
	}
	pt, err := base64.StdEncoding.DecodeString(v.(map[string]any)["plaintext"].(string))
	if err != nil {
		return err
	}
	if _, err := os.Stdout.Write(pt); err != nil {
		return err
	}
	if fi, _ := os.Stdout.Stat(); fi != nil && fi.Mode()&os.ModeCharDevice != 0 {
		fmt.Println()
	}
	return nil
}

func trRewrap(args []string) error {
	fs, c := newFlags("transit rewrap", "transit rewrap [-context TEXT] KEY CIPHERTEXT")
	cx := fs.String("context", "", "the context given at encryption")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 2, "KEY CIPHERTEXT"); err != nil {
		return err
	}
	body := map[string]string{"ciphertext": pos[1]}
	if *cx != "" {
		body["context"] = b64ctx(*cx)
	}
	v, err := c.call("POST", "transit/rewrap/"+pos[0], body)
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func trDataKey(args []string) error {
	fs, c := newFlags("transit datakey", "transit datakey [-wrapped-only] [-bits 256] KEY")
	wrapped := fs.Bool("wrapped-only", false, "return only the wrapped key")
	bits := fs.Int("bits", 256, "key size: 128, 256 or 512")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "KEY"); err != nil {
		return err
	}
	v, err := c.call("POST", "transit/datakey/"+pos[0], map[string]any{"wrapped_only": *wrapped, "bits": *bits})
	if err != nil {
		return err
	}
	c.print(v)
	return nil
}

func trSign(args []string) error {
	fs, c := newFlags("transit sign", "transit sign KEY TEXT|@FILE|-")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "KEY"); err != nil {
		return err
	}
	in, err := plaintextArg(pos, 1)
	if err != nil {
		return err
	}
	v, err := c.call("POST", "transit/sign/"+pos[0], map[string]string{"input": base64.StdEncoding.EncodeToString(in)})
	if err != nil {
		return err
	}
	if c.format == "json" {
		c.print(v)
	} else {
		fmt.Println(v.(map[string]any)["signature"])
	}
	return nil
}

func trVerify(args []string) error {
	fs, c := newFlags("transit verify", "transit verify [-hmac] KEY SIGNATURE TEXT|@FILE|-")
	isHMAC := fs.Bool("hmac", false, "SIGNATURE is an HMAC from 'transit hmac'")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 2, "KEY SIGNATURE"); err != nil {
		return err
	}
	in, err := plaintextArg(pos, 2)
	if err != nil {
		return err
	}
	body := map[string]string{"input": base64.StdEncoding.EncodeToString(in)}
	if *isHMAC {
		body["hmac"] = pos[1]
	} else {
		body["signature"] = pos[1]
	}
	v, err := c.call("POST", "transit/verify/"+pos[0], body)
	if err != nil {
		return err
	}
	c.print(v)
	if v.(map[string]any)["valid"] != true {
		return &exitError{code: 1}
	}
	return nil
}

func trHMAC(args []string) error {
	fs, c := newFlags("transit hmac", "transit hmac KEY TEXT|@FILE|-")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "KEY"); err != nil {
		return err
	}
	in, err := plaintextArg(pos, 1)
	if err != nil {
		return err
	}
	v, err := c.call("POST", "transit/hmac/"+pos[0], map[string]string{"input": base64.StdEncoding.EncodeToString(in)})
	if err != nil {
		return err
	}
	if c.format == "json" {
		c.print(v)
	} else {
		fmt.Println(v.(map[string]any)["hmac"])
	}
	return nil
}
