package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const tcpContentLimit = 4096

func collectTCPContent(ctx context.Context, db *sql.DB, job ScanJob) error {
	var state, currentIP string
	if err := db.QueryRow(`SELECT p.state, h.ip FROM ports p JOIN hosts h ON h.mac=p.mac
		WHERE p.mac=? AND p.port=? AND p.protocol='tcp'`, job.MAC, job.Port).Scan(&state, &currentIP); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("port is not a detected TCP port")
		}
		return err
	}
	if state != "open" {
		return errors.New("TCP content can only be collected from a currently open port")
	}
	if currentIP != job.IP {
		return errors.New("requested IP does not match the detected host")
	}
	scheme := "http"
	if job.Port == 443 {
		scheme = "https"
	}
	return collectHTTPContent(ctx, db, job, scheme, fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(job.IP, fmt.Sprint(job.Port))))
}

func collectHTTPContent(ctx context.Context, db *sql.DB, job ScanJob, scheme, targetURL string) error {
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // Local devices commonly use self-signed certificates.
		TLSHandshakeTimeout: 2 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s request failed: %w", scheme, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, tcpContentLimit+1))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	truncated := len(body) > tcpContentLimit
	if truncated {
		body = body[:tcpContentLimit]
	}
	safe := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r >= 32 {
			return r
		}
		return -1
	}, string(body))
	safe = strings.TrimSpace(safe)
	if len(safe) > 1024 {
		safe = safe[:1024]
		truncated = true
	}
	detail := fmt.Sprintf("[%s] %s %s; content-type=%s; collected=%s; truncated=%t", "fortag-"+scheme, scheme, resp.Status, resp.Header.Get("Content-Type"), time.Now().UTC().Format(time.RFC3339), truncated)
	if safe != "" {
		detail += "\n" + safe
	}
	result, err := db.Exec(`INSERT INTO tcp_content_results
		(mac, port, handler, collected_at, status, truncated, display_text)
		SELECT ?, ?, ?, CURRENT_TIMESTAMP, ?, ?, ?
		WHERE EXISTS (SELECT 1 FROM ports WHERE mac=? AND port=? AND protocol='tcp' AND state='open')
		ON CONFLICT(mac, port) DO UPDATE SET handler=excluded.handler,
		collected_at=excluded.collected_at, status=excluded.status,
		truncated=excluded.truncated, display_text=excluded.display_text`,
		job.MAC, job.Port, scheme, resp.Status, truncated, detail, job.MAC, job.Port)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows != 1 {
		return errors.New("open port changed before content could be saved")
	}
	return nil
}
