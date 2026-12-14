package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
