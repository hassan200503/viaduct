package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/hassan200503/viaduct/internal/certgen"
)

// runCA implements the certificate authority helper commands used to keep the
// root signing key offline while the relay holds only an intermediate key.
func runCA(args []string) int {
	if len(args) == 0 {
		caUsage()
		return 2
	}
	switch args[0] {
	case "root":
		return runCARoot(args[1:])
	case "intermediate":
		return runCAIntermediate(args[1:])
	case "leaf":
		return runCALeaf(args[1:])
	case "help", "-h", "--help":
		caUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "viaduct ca: unknown subcommand %q\n", args[0])
		caUsage()
		return 2
	}
}

func caUsage() {
	fmt.Fprint(os.Stderr, `viaduct ca — private certificate authority helpers

Usage:
  viaduct ca root         --out root-ca.pem --key-out root-ca-key.pem [--cn NAME]
  viaduct ca intermediate --root root-ca.pem --root-key root-ca-key.pem \
                          --out intermediate-ca.pem --key-out intermediate-ca-key.pem [--cn NAME]
  viaduct ca leaf         --ca intermediate-ca.pem --ca-key intermediate-ca-key.pem \
                          --cn NAME --out leaf.pem --key-out leaf-key.pem \
                          [--dns NAME ...] [--ip IP ...] [--server] [--days N]

Keep the root key offline. Configure the relay's enroll.ca_cert / enroll.ca_key
with the intermediate files, and its tls.ca with the root certificate.
The intermediate certificate file includes the root so peers can build the chain.
`)
}

func runCARoot(args []string) int {
	fs := flag.NewFlagSet("ca root", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	out := fs.String("out", "", "root certificate output path (required)")
	keyOut := fs.String("key-out", "", "root private key output path (required)")
	cn := fs.String("cn", "Viaduct Root CA", "certificate common name")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" || *keyOut == "" {
		fmt.Fprintln(os.Stderr, "viaduct ca root: --out and --key-out are required")
		return 2
	}
	ca, err := certgen.NewCA(*cn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct ca root: %v\n", err)
		return 1
	}
	if err := writeCAFiles(*out, ca.CertPEM, *keyOut, ca.KeyPEM); err != nil {
		fmt.Fprintf(os.Stderr, "viaduct ca root: %v\n", err)
		return 1
	}
	fmt.Printf("root CA written: %s (key: %s)\nKeep %s offline.\n", *out, *keyOut, *keyOut)
	return 0
}

func runCAIntermediate(args []string) int {
	fs := flag.NewFlagSet("ca intermediate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rootCert := fs.String("root", "", "root CA certificate path (required)")
	rootKey := fs.String("root-key", "", "root CA key path (required)")
	out := fs.String("out", "", "intermediate certificate output path (required)")
	keyOut := fs.String("key-out", "", "intermediate key output path (required)")
	cn := fs.String("cn", "Viaduct Relay CA", "certificate common name")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *rootCert == "" || *rootKey == "" || *out == "" || *keyOut == "" {
		fmt.Fprintln(os.Stderr, "viaduct ca intermediate: --root, --root-key, --out and --key-out are required")
		return 2
	}
	root, err := certgen.LoadCA(*rootCert, *rootKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct ca intermediate: %v\n", err)
		return 1
	}
	ca, err := certgen.NewIntermediate(root, *cn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct ca intermediate: %v\n", err)
		return 1
	}
	certPEM := append(append([]byte(nil), ca.CertPEM...), ca.ChainPEM...)
	if err := writeCAFiles(*out, certPEM, *keyOut, ca.KeyPEM); err != nil {
		fmt.Fprintf(os.Stderr, "viaduct ca intermediate: %v\n", err)
		return 1
	}
	fmt.Printf("intermediate CA written: %s\n", *out)
	fmt.Printf("Set enroll.ca_cert and enroll.ca_key to these files, and tls.ca to %s.\n", *rootCert)
	return 0
}

func runCALeaf(args []string) int {
	fs := flag.NewFlagSet("ca leaf", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	certPath := fs.String("ca", "", "signing CA certificate path (required)")
	keyPath := fs.String("ca-key", "", "signing CA key path (required)")
	cn := fs.String("cn", "", "leaf common name (required)")
	out := fs.String("out", "", "leaf certificate output path (required)")
	keyOut := fs.String("key-out", "", "leaf private key output path (required)")
	days := fs.Int("days", 0, "validity in days (0 uses the default)")
	server := fs.Bool("server", false, "issue a server certificate instead of a client certificate")
	var dnsNames, ips stringList
	fs.Var(&dnsNames, "dns", "DNS name for the certificate (repeatable)")
	fs.Var(&ips, "ip", "IP address for the certificate (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *certPath == "" || *keyPath == "" || *cn == "" || *out == "" || *keyOut == "" {
		fmt.Fprintln(os.Stderr, "viaduct ca leaf: --ca, --ca-key, --cn, --out and --key-out are required")
		return 2
	}
	if *days < 0 {
		fmt.Fprintln(os.Stderr, "viaduct ca leaf: --days must be >= 0")
		return 2
	}
	var netIPs []net.IP
	for _, s := range ips {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			fmt.Fprintf(os.Stderr, "viaduct ca leaf: invalid IP %q\n", s)
			return 2
		}
		netIPs = append(netIPs, ip)
	}
	ca, err := certgen.LoadCA(*certPath, *keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct ca leaf: %v\n", err)
		return 1
	}
	leaf, err := ca.NewLeaf(certgen.LeafOptions{
		CommonName: *cn,
		DNSNames:   dnsNames,
		IPs:        netIPs,
		Server:     *server,
		Validity:   time.Duration(*days) * 24 * time.Hour,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct ca leaf: %v\n", err)
		return 1
	}
	if err := writeCAFiles(*out, leaf.CertPEM, *keyOut, leaf.KeyPEM); err != nil {
		fmt.Fprintf(os.Stderr, "viaduct ca leaf: %v\n", err)
		return 1
	}
	fmt.Printf("leaf certificate written: %s (key: %s, not after %s)\n",
		*out, *keyOut, leaf.Cert.NotAfter.UTC().Format(time.RFC3339))
	return 0
}

func writeCAFiles(certPath string, certPEM []byte, keyPath string, keyPEM []byte) error {
	if err := certgen.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	return certgen.WriteFile(keyPath, keyPEM, 0o600)
}
