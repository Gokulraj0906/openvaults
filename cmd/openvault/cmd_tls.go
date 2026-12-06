package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// tlsGenerate creates a private CA and a server certificate (and optionally a
// client certificate for mTLS) so that TLS works out of the box on every OS
// without openssl. For production behind a public name, prefer certificates
// from your PKI or ACME (see deploy/Caddyfile).
func tlsGenerate(args []string) error {
	fs := flag.NewFlagSet("tls generate", flag.ContinueOnError)
	dir := fs.String("dir", "tls", "output directory")
	hosts := fs.String("hosts", "localhost,127.0.0.1,::1", "comma-separated DNS names and IPs for the server certificate")
	client := fs.String("client", "", "also issue a client certificate with this common name (for mTLS)")
	days := fs.Int("days", 397, "certificate lifetime in days (CA lives 10 years)")
	force := fs.Bool("force", false, "overwrite existing files")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: openvault tls generate [-dir tls] [-hosts vault.example.com,10.0.0.5] [-client app1]")
		fs.PrintDefaults()
	}
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(*dir, name)); return err == nil }

	// Reuse an existing CA so new server/client certs chain to what clients already trust.
	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey
	if exists("ca.crt") && exists("ca.key") {
		var err error
		caCert, caKey, err = loadCA(*dir)
		if err != nil {
			return err
		}
		fmt.Println("Using existing CA in", *dir)
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial(),
			Subject:               pkix.Name{CommonName: "OpenVault Private CA", Organization: []string{"OpenVault"}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			return err
		}
		if caCert, err = x509.ParseCertificate(der); err != nil {
			return err
		}
		caKey = k
		if err := writePair(*dir, "ca", der, k); err != nil {
			return err
		}
	}

	if exists("server.crt") && !*force {
		return errors.New("server.crt already exists in " + *dir + " (use -force to replace it)")
	}
	var dns []string
	var ips []net.IP
	for _, h := range strings.Split(*hosts, ",") {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, h)
		}
	}
	cn := "openvault"
	if len(dns) > 0 {
		cn = dns[0]
	}
	if err := issue(*dir, "server", caCert, caKey, &x509.Certificate{
		Subject: pkix.Name{CommonName: cn}, DNSNames: dns, IPAddresses: ips,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, *days); err != nil {
		return err
	}
	if *client != "" {
		if err := issue(*dir, "client", caCert, caKey, &x509.Certificate{
			Subject:     pkix.Name{CommonName: *client},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, *days); err != nil {
			return err
		}
	}
	fmt.Printf(`Wrote certificates to %[1]s:
  ca.crt       give this to clients (OPENVAULT_CACERT=%[1]s/ca.crt)
  ca.key       keep offline/private; needed only to issue more certificates
  server.crt   tls.cert_file
  server.key   tls.key_file
`, *dir)
	if *client != "" {
		fmt.Println("  client.crt / client.key   OPENVAULT_CLIENT_CERT / OPENVAULT_CLIENT_KEY (set tls.client_ca_file to ca.crt on the server)")
	}
	return nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

func issue(dir, name string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, tmpl *x509.Certificate, days int) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl.SerialNumber = serial()
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().AddDate(0, 0, days)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
	if err != nil {
		return err
	}
	return writePair(dir, name, der, k)
}

func writePair(dir, name string, der []byte, k *ecdsa.PrivateKey) error {
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { // #nosec G306 -- certificates are public; clients must be able to read ca.crt
		return err
	}
	return os.WriteFile(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "ca.crt")))
	if err != nil {
		return nil, nil, err
	}
	kb, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "ca.key")))
	if err != nil {
		return nil, nil, err
	}
	cblk, _ := pem.Decode(cb)
	kblk, _ := pem.Decode(kb)
	if cblk == nil || kblk == nil {
		return nil, nil, errors.New("ca.crt / ca.key are not PEM")
	}
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(kblk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	ek, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("ca.key is not an ECDSA key")
	}
	return cert, ek, nil
}
