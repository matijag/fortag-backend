package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCollectTCPContentStoresBoundedHTTPResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("hello\x00 device"))
	}))
	defer server.Close()
	host, portText, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	port, _ := strconv.Atoi(portText)
	db, err := initDB(filepath.Join(t.TempDir(), "content.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mac := "00:11:22:33:44:55"
	if _, err := db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", mac, host); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, ?, 'tcp', 'open')", mac, port); err != nil {
		t.Fatal(err)
	}
	// The collector itself accepts only scheduler-approved handlers; use port 80
	// semantics against the fixture by storing the fixture's actual port.
	job := ScanJob{MAC: mac, IP: host, Port: port}
	if err := collectHTTPContent(context.Background(), db, job, "http", server.URL); err != nil {
		t.Fatal(err)
	}
	var content string
	if err := db.QueryRow("SELECT display_text FROM tcp_content_results WHERE mac=? AND port=?", mac, port).Scan(&content); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content, "hello device") || strings.ContainsRune(content, '\x00') {
		t.Fatalf("unsafe or missing content: %q", content)
	}
	if _, err := ProcessScan(db, EngineScanResult{Hosts: []ObservedHost{{
		MAC: mac, IP: host, ScannedProtocols: []string{"tcp"},
		Ports: []ObservedPort{{Port: port, Protocol: "tcp", State: "open"}},
	}}}); err != nil {
		t.Fatal(err)
	}
	results, err := getAllScanResults(db, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || len(results[0].Ports) != 1 || !strings.Contains(results[0].Ports[0].Scripts, "hello device") {
		t.Fatalf("content did not survive a later scan: %#v", results)
	}
}

func TestTLSCertificateSummaryBoundsSectionsAndSanitizesControls(t *testing.T) {
	names := make([]string, 0, tcpCertNameLimit)
	for i := 0; i < tcpCertNameLimit; i++ {
		names = append(names, strings.Repeat("a", tcpCertValueLimit-20)+strconv.Itoa(i)+".example")
	}
	certificate := &x509.Certificate{
		DNSNames:    names,
		IPAddresses: []net.IP{net.ParseIP("192.0.2.1")},
		Subject:     pkix.Name{CommonName: "device\x00 name"},
		Issuer:      pkix.Name{CommonName: "issuer\x01 name"},
		NotBefore:   time.Unix(1, 0),
		NotAfter:    time.Unix(2, 0),
	}
	summary := tlsCertificateSummary(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}})
	if len(summary) > tcpCertificateDisplayLimit {
		t.Fatalf("certificate summary has %d bytes, limit is %d", len(summary), tcpCertificateDisplayLimit)
	}
	for _, expected := range []string{"Advertised DNS names:", "Advertised IP addresses: 192.0.2.1", "Legacy common name: device name", "Issuer: CN=issuer name", "Valid from:", "Valid until:"} {
		if !strings.Contains(summary, expected) {
			t.Fatalf("certificate summary missing %q: %s", expected, summary)
		}
	}
	if strings.ContainsAny(summary, "\x00\x01") {
		t.Fatalf("certificate summary retained control characters: %q", summary)
	}
}

func TestCollectTCPContentRejectsMismatchedHostIP(t *testing.T) {
	db, err := initDB(filepath.Join(t.TempDir(), "mismatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mac := "00:11:22:33:44:55"
	_, _ = db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", mac, "192.0.2.10")
	_, _ = db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, 80, 'tcp', 'open')", mac)
	err = collectTCPContent(context.Background(), db, ScanJob{MAC: mac, IP: "192.0.2.11", Port: 80})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched IP error = %v", err)
	}
}

func TestCollectHTTPSContentIncludesDefaultCertificateDetails(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/"+strings.Repeat("x", tcpDisplayLimit))
		_, _ = w.Write([]byte("secure device"))
	}))
	defer server.Close()
	host, portText, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	port, _ := strconv.Atoi(portText)
	db, err := initDB(filepath.Join(t.TempDir(), "tls-content.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mac := "00:11:22:33:44:55"
	_, _ = db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", mac, host)
	_, _ = db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, ?, 'tcp', 'open')", mac, port)
	if err := collectHTTPContent(context.Background(), db, ScanJob{MAC: mac, IP: host, Port: port}, "https", server.URL); err != nil {
		t.Fatal(err)
	}
	var content string
	if err := db.QueryRow("SELECT display_text FROM tcp_content_results WHERE mac=? AND port=?", mac, port).Scan(&content); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"TLS certificate returned for the IP connection:", "Issuer:", "Valid from:", "Valid until:"} {
		if !strings.Contains(content, expected) {
			t.Fatalf("certificate details missing %q: %s", expected, content)
		}
	}
	if names := server.Certificate().DNSNames; len(names) > 0 && !strings.Contains(content, names[0]) {
		t.Fatalf("certificate DNS name %q missing: %s", names[0], content)
	}
	if strings.Contains(content, strings.Repeat("x", tcpContentTypeDisplayLimit)) {
		t.Fatalf("oversized content type was not bounded: %s", content)
	}
	if !strings.Contains(content, "truncated=true") {
		t.Fatalf("bounded content type was not reported as truncated: %s", content)
	}
	if len(content) > tcpDisplayLimit {
		t.Fatalf("display content has %d bytes, limit is %d", len(content), tcpDisplayLimit)
	}
}
