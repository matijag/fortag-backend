package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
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
	err := collectHTTPContent(ctx, db, job, scheme, fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(job.IP, fmt.Sprint(job.Port))))
	var saved *savedInspectionError
	if err == nil || errors.As(err, &saved) || errors.Is(err, context.Canceled) {
		return err
	}
	if saveErr := recordInspectionFailure(db, job, scheme, err); saveErr != nil {
		return fmt.Errorf("record failed inspection: %w", errors.Join(err, saveErr))
	}
	return &savedInspectionError{err}
}

const inspectionFailurePrefix = "INSPECTION FAILED — "

// Keep the last response and its collection time when a later attempt fails.
func recordInspectionFailure(db *sql.DB, job ScanJob, scheme string, err error) error {
	failure := safeTCPContentFailure(err)
	status := inspectionFailurePrefix + time.Now().UTC().Format(time.RFC3339) + " — " + failure.detail
	_, saveErr := db.Exec(`INSERT INTO tcp_content_results
		(mac, port, handler, collected_at, status, truncated, display_text)
		SELECT ?, ?, ?, CURRENT_TIMESTAMP, ?, false, ''
		WHERE EXISTS (SELECT 1 FROM ports p JOIN hosts h ON h.mac=p.mac
			WHERE p.mac=? AND p.port=? AND p.protocol='tcp' AND p.state='open' AND h.ip=?)
		ON CONFLICT(mac, port) DO UPDATE SET status=excluded.status`,
		job.MAC, job.Port, scheme, status, job.MAC, job.Port, job.IP)
	return saveErr
}

// Older HTTPS summaries contain the validity dates and IP SANs but no
// verification result. Only read the certificate section, never the body.
func storedCertificateWarning(detail, address string, now time.Time) string {
	header, _, _ := strings.Cut(detail, "\nResponse body:\n")
	if !strings.HasPrefix(header, "[fortag-https] ") {
		return ""
	}
	_, summary, found := strings.Cut(header, "\nTLS certificate returned for the IP connection:\n")
	if !found {
		return ""
	}
	var problems []string
	var matched bool
	for _, line := range strings.Split(summary, "\n") {
		label, value, _ := strings.Cut(line, ": ")
		switch label {
		case "Valid from", "Valid until":
			date, err := time.Parse(time.RFC3339, value)
			if err == nil && label == "Valid until" && now.After(date) {
				problems = append(problems, "certificate expired")
			} else if err == nil && label == "Valid from" && now.Before(date) {
				problems = append(problems, "certificate is not yet valid")
			}
		case "Advertised IP addresses":
			for _, ip := range strings.Split(value, ", ") {
				if net.ParseIP(ip).Equal(net.ParseIP(address)) {
					matched = true
				}
			}
		}
	}
	if !matched {
		problems = append(problems, "no matching IP address in the saved certificate names")
	}
	if len(problems) == 0 {
		return ""
	}
	return "TLS WARNING — saved certificate: " + strings.Join(problems, ", ")
}

func certificateWarning(state *tls.ConnectionState, address string, now time.Time) string {
	if state == nil || len(state.PeerCertificates) == 0 {
		return ""
	}
	leaf := state.PeerCertificates[0]
	var problems []string
	if now.After(leaf.NotAfter) {
		problems = append(problems, "certificate expired")
	} else if now.Before(leaf.NotBefore) {
		problems = append(problems, "certificate is not yet valid")
	}
	if leaf.VerifyHostname(address) != nil {
		problems = append(problems, "IP address does not match")
	}
	chain := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		chain.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Intermediates: chain, CurrentTime: now}); err != nil {
		var untrusted x509.UnknownAuthorityError
		if errors.As(err, &untrusted) {
			problems = append(problems, "untrusted issuer")
		} else if len(problems) == 0 {
			problems = append(problems, "certificate chain verification failed")
		}
	}
	if len(problems) == 0 {
		return ""
	}
	return "TLS WARNING — standard verification would fail for this IP: " + strings.Join(problems, ", ")
}

type savedInspectionError struct {
	err error
}

func (e *savedInspectionError) Error() string { return e.err.Error() }
func (e *savedInspectionError) Unwrap() error { return e.err }

func collectHTTPContent(ctx context.Context, db *sql.DB, job ScanJob, scheme, targetURL string) error {
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The handshake can fail after the peer sends its certificate. A buffered
	// channel also handles a transport that finishes after request cancellation.
	presented := make(chan tls.ConnectionState, 1)
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Inspect local certificates and report verification separately.
			VerifyConnection: func(state tls.ConnectionState) error {
				select {
				case presented <- state:
				default:
				}
				return nil
			},
		},
		TLSHandshakeTimeout: 2 * time.Second,
		DisableKeepAlives:   true,
	}
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	// Client.Do parses Location before calling CheckRedirect. Keep the original
	// response even when the device supplies a malformed redirect destination.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if scheme == "https" {
			select {
			case state := <-presented:
				warning := "TLS WARNING — HTTPS request failed after the certificate was received"
				if !state.HandshakeComplete {
					warning = "TLS WARNING — certificate received but the TLS handshake failed"
				}
				if verification := certificateWarning(&state, job.IP, time.Now()); verification != "" {
					warning += "\n" + verification
				}
				detail := warning + "\n" + tlsCertificateSummary(&state)
				if saveErr := saveTCPContent(db, job, scheme, "HTTPS failed", false, detail); saveErr != nil {
					return fmt.Errorf("save certificate after failed request: %w", saveErr)
				}
				return &savedInspectionError{fmt.Errorf("certificate saved after HTTPS failure: %w", err)}
			default:
			}
		}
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
	collectedAtTime := time.Now().UTC()
	collectedAt := collectedAtTime.Format(time.RFC3339)
	warning := certificateWarning(resp.TLS, job.IP, collectedAtTime)
	formatDetail := func() string {
		detail := fmt.Sprintf("[fortag-%s] %s %s; content-type=%s; collected=%s; truncated=%t", scheme, scheme, status, contentType, collectedAt, truncated)
		if warning != "" {
			detail = warning + "\n" + detail
		}
		if metadata != "" {
			detail += "\n" + metadata
		}
		if safe != "" {
			detail += "\nResponse body:\n" + safe
		}
		return detail
	}
	detail := formatDetail()
	if len(detail) > tcpDisplayLimit {
		truncated = true
		detail, _ = truncateUTF8(formatDetail(), tcpDisplayLimit)
	}
	if err := saveTCPContent(db, job, scheme, status, truncated, detail); err != nil {
		return err
	}
	if err := persistServiceObservations(db, job, scheme, resp, collectedAtTime); err != nil {
		return &savedInspectionError{fmt.Errorf("content was saved but structured service observations failed: %w", err)}
	}
	return nil
}

func saveTCPContent(db *sql.DB, job ScanJob, scheme, status string, truncated bool, detail string) error {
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

func persistServiceObservations(db *sql.DB, job ScanJob, scheme string, resp *http.Response, observedAt time.Time) error {
	type candidate struct {
		source, kind, value, field string
		confidence                 int
	}
	candidates := make([]candidate, 0, tcpCertNameLimit+4)
	if server, _ := safeHTTPMetadataText(resp.Header.Get("Server"), tcpCertValueLimit); server != "" {
		candidates = append(candidates, candidate{"http", "service", server, "server_header", 30})
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		for _, name := range boundedCertificateValueList(leaf.DNSNames, tcpCertSANSectionLimit) {
			candidates = append(candidates, candidate{"tls", "certificate_dns_name", name, "dns_san", 40})
		}
		ips := make([]string, 0, len(leaf.IPAddresses))
		for _, ip := range leaf.IPAddresses {
			ips = append(ips, ip.String())
		}
		for _, ip := range boundedCertificateValueList(ips, tcpCertSANSectionLimit) {
			candidates = append(candidates, candidate{"tls", "certificate_ip_address", ip, "ip_san", 45})
		}
		if commonName := safeCertificateText(leaf.Subject.CommonName); commonName != "" {
			candidates = append(candidates, candidate{"tls", "certificate_common_name", commonName, "common_name", 30})
		}
		if issuer := safeCertificateText(leaf.Issuer.String()); issuer != "" {
			candidates = append(candidates, candidate{"tls", "certificate_issuer", issuer, "issuer", 20})
		}
	}
	runID := strings.TrimSpace(job.ID)
	if runID == "" {
		runID = fmt.Sprintf("content-%d", observedAt.UnixNano())
	}
	for _, item := range candidates {
		evidence, err := json.Marshal(map[string]any{"field": item.field, "handler": scheme, "port": job.Port})
		if err != nil {
			return err
		}
		if err := upsertIdentityObservation(db, IdentityObservation{
			MAC: job.MAC, Source: item.source, Kind: item.kind, Scope: tcpContentObservationScope(job.Port), Value: item.value,
			Confidence: item.confidence, Stability: "transient", EvidenceJSON: string(evidence),
			ObservedAddress: job.IP, CollectionRun: runID,
		}, observedAt); err != nil {
			return err
		}
	}
	return deactivateStaleServiceObservations(db, job.MAC, job.Port, scheme, runID)
}

func deactivateStaleServiceObservations(db *sql.DB, mac string, port int, scheme, currentRun string) error {
	rows, err := db.Query(`SELECT id, COALESCE(collection_run, '')
		FROM identity_observations
		WHERE mac=? AND scope=? AND active=1
		AND (source='http' OR (?='https' AND source='tls'))`,
		strings.ToUpper(strings.TrimSpace(mac)), tcpContentObservationScope(port), scheme)
	if err != nil {
		return fmt.Errorf("read prior service observations: %w", err)
	}
	type priorObservation struct {
		id  int64
		run string
	}
	var stale []priorObservation
	for rows.Next() {
		var id int64
		var run string
		if err := rows.Scan(&id, &run); err != nil {
			rows.Close()
			return fmt.Errorf("read prior service observation: %w", err)
		}
		if run != currentRun {
			stale = append(stale, priorObservation{id: id, run: run})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read prior service observations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close prior service observations: %w", err)
	}
	for _, observation := range stale {
		if _, err := db.Exec(`UPDATE identity_observations SET active=0
			WHERE id=? AND active=1 AND COALESCE(collection_run, '')=?`, observation.id, observation.run); err != nil {
			return fmt.Errorf("deactivate stale service observation: %w", err)
		}
	}
	return nil
}

func tcpContentObservationScope(port int) string {
	return fmt.Sprintf("tcp:%d", port)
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
	return strings.Join(boundedCertificateValueList(values, byteLimit), ", ")
}

func boundedCertificateValueList(values []string, byteLimit int) []string {
	unique := make(map[string]bool, len(values))
	result := make([]string, 0, min(len(values), tcpCertNameLimit))
	used := 0
	for _, value := range values {
		value = safeCertificateText(value)
		if value == "" || unique[value] {
			continue
		}
		separator := 0
		if len(result) > 0 {
			separator = 2
		}
		if used+separator+len(value) > byteLimit {
			continue
		}
		unique[value] = true
		result = append(result, value)
		used += separator + len(value)
		if len(result) == tcpCertNameLimit {
			break
		}
	}
	sort.Strings(result)
	return result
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
