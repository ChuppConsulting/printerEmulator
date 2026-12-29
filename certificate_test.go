package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "printer"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestPrinterCertificateIsRemembered(t *testing.T) {
	s, _ := newTestService(t)
	var jobs atomic.Int32
	var cert atomic.Pointer[tls.Certificate]
	first, second := selfSigned(t), selfSigned(t)
	cert.Store(&first)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		jobs.Add(1)
		w.Write([]byte{2, 0, 0, 0, 0, 0, 0, 1, 3})
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*cert.Load()}}, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	n, _ := strconv.Atoi(port)
	p, err := s.SavePrinter(Printer{PrinterName: "Office", IPAddress: host, PrinterPort: n, PrinterType: PrinterTypeIPP, UseTLS: true, CertSHA256: "ignored"})
	if err != nil || p.CertSHA256 != "" {
		t.Fatal(p, err)
	}
	labels, _, err := s.renderer.Render([]byte(sampleLabel), s.Settings())
	if err != nil {
		t.Fatal(err)
	}
	print := func() error {
		t.Helper()
		cur, err := s.store.Printer(p.PrinterID)
		if err != nil {
			t.Fatal(err)
		}
		return SendIPP(context.Background(), cur, labels, 8, s.store.RememberCertificate)
	}
	fingerprint := func() string { cur, _ := s.store.Printer(p.PrinterID); return cur.CertSHA256 }

	// The first job remembers the certificate and later ones match it.
	for range 2 {
		if err := print(); err != nil {
			t.Fatal(err)
		}
	}
	known := fingerprint()
	if known == "" || jobs.Load() != 2 {
		t.Fatalf("fingerprint %q, %d jobs", known, jobs.Load())
	}
	// Two first jobs at once: the one that lost the race is checked too.
	if got, err := s.store.RememberCertificate(p.PrinterID, "other"); err != nil || got != known {
		t.Errorf("remembered %q, %v", got, err)
	}
	// Renaming the printer keeps the certificate.
	p.PrinterName = "Office 2"
	if p, err = s.SavePrinter(p); err != nil || p.CertSHA256 != known {
		t.Errorf("after a rename: %q, %v", p.CertSHA256, err)
	}
	// Another certificate is refused before any label data is sent.
	cert.Store(&second)
	if err := print(); !errors.Is(err, ErrCertificateChanged) {
		t.Fatalf("changed certificate: %v", err)
	}
	if jobs.Load() != 2 || fingerprint() != known {
		t.Errorf("%d jobs, fingerprint changed: %v", jobs.Load(), fingerprint() != known)
	}
	// Until the user accepts the new one.
	if err := s.ForgetPrinterCertificate(p.PrinterID); err != nil {
		t.Fatal(err)
	}
	if err := print(); err != nil || fingerprint() == known || fingerprint() == "" {
		t.Errorf("after accepting: %v, %q", err, fingerprint())
	}
	// A new address starts over.
	p.IPAddress = "localhost"
	if p, err = s.SavePrinter(p); err != nil || p.CertSHA256 != "" {
		t.Errorf("after a new address: %q, %v", p.CertSHA256, err)
	}
}
