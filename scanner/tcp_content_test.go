package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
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

func TestInspectKeepsResponseWithMalformedRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://192.168.200.246:80:443")
		w.Header().Set("Server", "fixture-server")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("Redirecting"))
	}))
	defer server.Close()
	db, err := initDB(filepath.Join(t.TempDir(), "redirect.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	job := ScanJob{MAC: "00:11:22:33:44:55", IP: "192.168.200.246", Port: 80}
	if _, err := db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", job.MAC, job.IP); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, ?, 'tcp', 'open')", job.MAC, job.Port); err != nil {
		t.Fatal(err)
	}
	if err := collectHTTPContent(context.Background(), db, job, "http", server.URL); err != nil {
		t.Fatal(err)
	}
	hosts, err := getAllScanResults(db, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || len(hosts[0].Ports) != 1 || !strings.Contains(hosts[0].Ports[0].Scripts, "302 Found") ||
		!strings.Contains(hosts[0].Ports[0].Scripts, "Redirecting") {
		t.Fatalf("missing original redirect response in panel data: %#v", hosts)
	}
}

func TestSavedHTTPSDetailsShowExpiryAndFailedRetry(t *testing.T) {
	db, err := initDB(filepath.Join(t.TempDir(), "saved-https.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	job := ScanJob{MAC: "00:11:22:33:44:55", IP: "192.168.200.183", Port: 443}
	if _, err := db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", job.MAC, job.IP); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, 80, 'tcp', 'open'), (?, 443, 'tcp', 'open')", job.MAC, job.MAC); err != nil {
		t.Fatal(err)
	}
	previous := `[fortag-https] https 200 OK; collected=2026-12-23T11:00:40Z
TLS certificate returned for the IP connection:
Legacy common name: localhost
Valid from: 1970-01-01T00:00:15Z
Valid until: 1979-12-30T00:00:15Z
Response body:
Advertised IP addresses: 192.168.200.183`
	if err := saveTCPContent(db, job, "https", "200 OK", false, previous); err != nil {
		t.Fatal(err)
	}
	if err := recordInspectionFailure(db, job, "https", context.DeadlineExceeded); err != nil {
		t.Fatal(err)
	}
	hosts, err := getAllScanResults(db, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || len(hosts[0].Ports) != 2 || hosts[0].Ports[0].Scripts != "" {
		t.Fatalf("unexpected port results: %#v", hosts)
	}
	details := hosts[0].Ports[1].Scripts
	for _, expected := range []string{inspectionFailurePrefix, "TLS WARNING", "certificate expired", "no matching IP address", previous} {
		if !strings.Contains(details, expected) {
			t.Fatalf("missing %q in %s", expected, details)
		}
	}
}

func TestInspectReportsRejectedTLSHandshake(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{
		// The fixture has an RSA certificate, so this ECDSA-only suite
		// forces the server to send a handshake failure alert.
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
	server.StartTLS()
	defer server.Close()
	err := collectHTTPContent(context.Background(), nil, ScanJob{Port: 443}, "https", server.URL)
	if err == nil {
		t.Fatal("expected TLS handshake failure")
	}
	if report := safeTCPContentFailure(err); report.code != "tcp_content_tls_handshake_failed" {
		t.Fatalf("unexpected report %#v for %v", report, err)
	}
}

func TestInspectSavesCertificateWhenHandshakeFailsAfterPresentation(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	db, err := initDB(filepath.Join(t.TempDir(), "partial-tls.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	job := ScanJob{MAC: "00:11:22:33:44:55", IP: "127.0.0.1", Port: 443}
	if _, err := db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", job.MAC, job.IP); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, ?, 'tcp', 'open')", job.MAC, job.Port); err != nil {
		t.Fatal(err)
	}
	err = collectHTTPContent(context.Background(), db, job, "https", server.URL)
	var saved *savedInspectionError
	if !errors.As(err, &saved) {
		t.Fatalf("expected a saved certificate and handshake failure, got %v", err)
	}
	hosts, err := getAllScanResults(db, false)
	if err != nil {
		t.Fatal(err)
	}
	detail := hosts[0].Ports[0].Scripts
	if !strings.HasPrefix(detail, "TLS WARNING —") || !strings.Contains(detail, "Valid until:") ||
		!strings.Contains(detail, "untrusted issuer") {
		t.Fatalf("missing warning or certificate details: %s", detail)
	}
}

func TestCertificateWarningReportsExpiryAndIPMismatch(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{NotBefore: now.Add(-2*time.Hour), NotAfter: now.Add(-time.Hour)}
	warning := certificateWarning(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}, "192.168.1.1", now)
	if !strings.Contains(warning, "certificate expired") || !strings.Contains(warning, "IP address does not match") {
		t.Fatalf("unexpected warning: %s", warning)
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
		w.Header().Set("Server", "fixture-server")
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
	rows, err := db.Query(`SELECT source, kind, display_value, evidence_json
		FROM identity_observations WHERE mac=? AND source IN ('tls', 'http')`, mac)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := map[string]string{}
	for rows.Next() {
		var source, kind, value, evidence string
		if err := rows.Scan(&source, &kind, &value, &evidence); err != nil {
			t.Fatal(err)
		}
		found[source+":"+kind] = value
		if !strings.Contains(evidence, `"port":`) || !strings.Contains(evidence, `"handler":"https"`) {
			t.Fatalf("observation evidence is incomplete: %s", evidence)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if found["http:service"] != "fixture-server" {
		t.Fatalf("HTTP service observation = %q", found["http:service"])
	}
	if _, ok := found["tls:certificate_issuer"]; !ok {
		t.Fatalf("TLS issuer observation missing: %#v", found)
	}
	selected, err := selectDisplayIdentity(db, mac, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if selected.Source != "address" || selected.Value != host {
		t.Fatalf("certificate metadata changed display identity: %#v", selected)
	}
}

func TestServiceEnrichmentDeactivatesValuesMissingFromNextCollection(t *testing.T) {
	db, err := initDB(filepath.Join(t.TempDir(), "reconcile-content.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mac, host := "00:11:22:33:44:55", "192.168.1.5"
	if _, err := db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", mac, host); err != nil {
		t.Fatal(err)
	}
	first := &http.Response{Header: http.Header{"Server": []string{"old-server"}}}
	if err := persistServiceObservations(db, ScanJob{ID: "run-1", MAC: mac, IP: host, Port: 80}, "http", first, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	second := &http.Response{Header: make(http.Header)}
	if err := persistServiceObservations(db, ScanJob{ID: "run-2", MAC: mac, IP: host, Port: 80}, "http", second, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var active int
	if err := db.QueryRow(`SELECT count(*) FROM identity_observations
		WHERE mac=? AND source='http' AND active=1`, mac).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 0 {
		t.Fatalf("active stale HTTP observations = %d", active)
	}
}

func TestServiceEnrichmentReconcilesIdenticalValuesPerEndpoint(t *testing.T) {
	db, err := initDB(filepath.Join(t.TempDir(), "endpoint-scopes.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mac, host := "00:11:22:33:44:55", "192.168.1.5"
	if _, err := db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", mac, host); err != nil {
		t.Fatal(err)
	}
	nginx := &http.Response{Header: http.Header{"Server": []string{"nginx"}}}
	now := time.Now().UTC()
	if err := persistServiceObservations(db, ScanJob{ID: "http-1", MAC: mac, IP: host, Port: 80}, "http", nginx, now); err != nil {
		t.Fatal(err)
	}
	if err := persistServiceObservations(db, ScanJob{ID: "https-1", MAC: mac, IP: host, Port: 443}, "https", nginx, now); err != nil {
		t.Fatal(err)
	}
	if err := persistServiceObservations(db, ScanJob{ID: "http-2", MAC: mac, IP: host, Port: 80}, "http", &http.Response{Header: make(http.Header)}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT scope, active FROM identity_observations
		WHERE mac=? AND source='http' AND kind='service' AND normalized_value='nginx'
		ORDER BY scope`, mac)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	states := map[string]bool{}
	for rows.Next() {
		var scope string
		var active bool
		if err := rows.Scan(&scope, &active); err != nil {
			t.Fatal(err)
		}
		states[scope] = active
	}
	if states["tcp:80"] || !states["tcp:443"] || len(states) != 2 {
		t.Fatalf("endpoint-scoped observation states = %#v", states)
	}
}

func TestCollectHTTPContentHonorsParentDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	host, portText, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	port, _ := strconv.Atoi(portText)
	db, err := initDB(filepath.Join(t.TempDir(), "content-timeout.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mac := "00:11:22:33:44:55"
	_, _ = db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", mac, host)
	_, _ = db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, ?, 'tcp', 'open')", mac, port)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err = collectHTTPContent(ctx, db, ScanJob{ID: "timeout", MAC: mac, IP: host, Port: port}, "http", server.URL)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline error = %v", err)
	}
}

func TestCollectHTTPSContentReportsEnrichmentFailureAfterSavingResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("saved response"))
	}))
	defer server.Close()
	host, portText, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	port, _ := strconv.Atoi(portText)
	db, err := initDB(filepath.Join(t.TempDir(), "enrichment-failure.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mac := "00:11:22:33:44:55"
	_, _ = db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", mac, host)
	_, _ = db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, ?, 'tcp', 'open')", mac, port)
	if _, err := db.Exec(`CREATE TRIGGER reject_tls_observation BEFORE INSERT ON identity_observations
		WHEN NEW.source='tls' BEGIN SELECT RAISE(FAIL, 'fixture rejection'); END`); err != nil {
		t.Fatal(err)
	}
	err = collectHTTPContent(context.Background(), db, ScanJob{ID: "failed-enrichment", MAC: mac, IP: host, Port: port}, "https", server.URL)
	if err == nil || !strings.Contains(err.Error(), "content was saved but structured service observations failed") {
		t.Fatalf("enrichment failure = %v", err)
	}
	var saved string
	if err := db.QueryRow("SELECT display_text FROM tcp_content_results WHERE mac=? AND port=?", mac, port).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(saved, "saved response") {
		t.Fatalf("bounded response was not retained: %q", saved)
	}
}
