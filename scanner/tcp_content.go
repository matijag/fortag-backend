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
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	tcpContentLimit            = 4096
	tcpCertificateDisplayLimit = 8192
	tcpDisplayLimit            = 13 * 1024
	tcpCertNameLimit           = 32
	tcpCertValueLimit          = 256
	tcpCertSANSectionLimit     = 3 * 1024
	tcpStatusDisplayLimit      = 128
	tcpContentTypeDisplayLimit = 256
)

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
	if len(safe) > tcpContentLimit {
		safe, _ = truncateUTF8(safe, tcpContentLimit)
		truncated = true
	}
	status, statusTruncated := safeHTTPMetadataText(resp.Status, tcpStatusDisplayLimit)
	contentType, contentTypeTruncated := safeHTTPMetadataText(resp.Header.Get("Content-Type"), tcpContentTypeDisplayLimit)
	truncated = truncated || statusTruncated || contentTypeTruncated
	metadata := tlsCertificateSummary(resp.TLS)
	collectedAt := time.Now().UTC().Format(time.RFC3339)
	detail := fmt.Sprintf("[%s] %s %s; content-type=%s; collected=%s; truncated=%t", "fortag-"+scheme, scheme, status, contentType, collectedAt, truncated)
	if metadata != "" {
		detail += "\n" + metadata
	}
	if safe != "" {
		detail += "\nResponse body:\n" + safe
	}
	if len(detail) > tcpDisplayLimit {
		truncated = true
		detail = fmt.Sprintf("[%s] %s %s; content-type=%s; collected=%s; truncated=true", "fortag-"+scheme, scheme, status, contentType, collectedAt)
		if metadata != "" {
			detail += "\n" + metadata
		}
		if safe != "" {
			detail += "\nResponse body:\n" + safe
		}
		detail, _ = truncateUTF8(detail, tcpDisplayLimit)
	}
	result, err := db.Exec(`INSERT INTO tcp_content_results
		(mac, port, handler, collected_at, status, truncated, display_text)
		SELECT ?, ?, ?, CURRENT_TIMESTAMP, ?, ?, ?
		WHERE EXISTS (SELECT 1 FROM ports WHERE mac=? AND port=? AND protocol='tcp' AND state='open')
		ON CONFLICT(mac, port) DO UPDATE SET handler=excluded.handler,
		collected_at=excluded.collected_at, status=excluded.status,
		truncated=excluded.truncated, display_text=excluded.display_text`,
		job.MAC, job.Port, scheme, status, truncated, detail, job.MAC, job.Port)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows != 1 {
		return errors.New("open port changed before content could be saved")
	}
	return nil
}

func tlsCertificateSummary(state *tls.ConnectionState) string {
	if state == nil || len(state.PeerCertificates) == 0 {
		return ""
	}
	leaf := state.PeerCertificates[0]
	lines := []string{"TLS certificate returned for the IP connection:"}
	if names := boundedCertificateValues(leaf.DNSNames, tcpCertSANSectionLimit); names != "" {
		lines = append(lines, "Advertised DNS names: "+names)
	}
	ips := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		ips = append(ips, ip.String())
	}
	if ips := boundedCertificateValues(ips, tcpCertSANSectionLimit); ips != "" {
		lines = append(lines, "Advertised IP addresses: "+ips)
	}
	if commonName := safeCertificateText(leaf.Subject.CommonName); commonName != "" {
		lines = append(lines, "Legacy common name: "+commonName)
	}
	if issuer := safeCertificateText(leaf.Issuer.String()); issuer != "" {
		lines = append(lines, "Issuer: "+issuer)
	}
	lines = append(lines,
		"Valid from: "+leaf.NotBefore.UTC().Format(time.RFC3339),
		"Valid until: "+leaf.NotAfter.UTC().Format(time.RFC3339),
	)
	summary := strings.Join(lines, "\n")
	summary, _ = truncateUTF8(summary, tcpCertificateDisplayLimit)
	return summary
}

func boundedCertificateValues(values []string, byteLimit int) string {
	unique := make(map[string]bool, len(values))
	result := make([]string, 0, min(len(values), tcpCertNameLimit))
	for _, value := range values {
		value = safeCertificateText(value)
		if value == "" || unique[value] {
			continue
		}
		unique[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	if len(result) > tcpCertNameLimit {
		result = result[:tcpCertNameLimit]
	}
	joined := strings.Join(result, ", ")
	joined, _ = truncateUTF8(joined, byteLimit)
	return strings.TrimSuffix(joined, ", ")
}

func safeCertificateText(value string) string {
	value, _ = safeHTTPMetadataText(value, tcpCertValueLimit)
	return value
}

func safeHTTPMetadataText(value string, limit int) (string, bool) {
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r >= 32 {
			return r
		}
		return -1
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	return truncateUTF8(value, limit)
}

func truncateUTF8(value string, limit int) (string, bool) {
	if len(value) <= limit {
		return value, false
	}
	value = value[:limit]
	for !utf8.ValidString(value) {
		_, size := utf8.DecodeLastRuneInString(value)
		value = value[:len(value)-size]
	}
	return value, true
}
