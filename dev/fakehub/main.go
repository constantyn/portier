// Command fakehub is a stand-in Hue bridge for local dev: self-signed TLS and a
// required hue-application-key header.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9443", "listen address")
	dir := flag.String("dir", "dev/fakehub", "where cert.pem, key.pem and pin.txt live")
	keyFile := flag.String("key-file", "dev/secrets/hue-fake", "file with the expected application key")
	regen := flag.Bool("regen", false, "generate a new certificate (simulates a certificate change)")
	flag.Parse()

	kb, err := os.ReadFile(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	want := strings.TrimSpace(string(kb))

	cert := loadOrCreateCert(*dir, *regen)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("hue-application-key") != want {
			http.Error(w, `{"errors":[{"description":"unauthorized user"}]}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "hub=1") // portier must strip this
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/clip/v2/resource/light"):
			w.Write([]byte(`{"hallo":"wereld"}`))
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/clip/v2/resource/light/"):
			w.Write([]byte(`{"data":[],"errors":[]}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/clip/v2/resource/room"):
			w.Write([]byte(`{"hallo":"room (should be denied by portier)"}`))
		default:
			http.NotFound(w, r)
		}
	})
	srv := &http.Server{Addr: *addr, Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	log.Printf("fakehub listening on https://%s", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func loadOrCreateCert(dir string, regen bool) tls.Certificate {
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if !regen {
		if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			log.Println("using existing certificate")
			return c
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "001788fffe000000"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	must(os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	must(os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600))
	cert, err := x509.ParseCertificate(der)
	must(err)
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	must(os.WriteFile(filepath.Join(dir, "pin.txt"), []byte(base64.StdEncoding.EncodeToString(sum[:])+"\n"), 0o600))
	log.Println("generated new certificate; pin written to", filepath.Join(dir, "pin.txt"))
	c, err := tls.LoadX509KeyPair(certPath, keyPath)
	must(err)
	return c
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
