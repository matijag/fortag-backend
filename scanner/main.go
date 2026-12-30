package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const mqttAPIVersion = 3

// scannerVersion is set at build time with -ldflags. Local builds report "dev".
var scannerVersion = "dev"

type scanFailure struct {
	code    string
	message string
	detail  string
}

func safeScanFailure(operation string, err error) scanFailure {
	label := "Port scan"
	if operation == "discovery" {
		label = "Host discovery"
	}
	kind := EngineErrorExecution
	var engineErr *EngineError
	if errors.As(err, &engineErr) {
		kind = engineErr.Kind
	}
	if errors.Is(err, context.DeadlineExceeded) {
		kind = EngineErrorTimeout
	}
	if operation == "port_scan" && transientSYNWriteError(err) {
		return scanFailure{
			"port_scan_resource_exhausted",
			"Port scan could not access network resources",
			"The scanner host's network transmit buffer remained full after bounded retries.",
		}
	}
	switch kind {
	case EngineErrorValidation:
		return scanFailure{operation + "_invalid", label + " configuration was rejected", "The target or scanner settings are invalid."}
	case EngineErrorStart:
		return scanFailure{operation + "_unavailable", label + " could not start", "Required scanner resources or permissions are unavailable."}
	case EngineErrorTimeout:
		return scanFailure{operation + "_timeout", label + " timed out", "The operation exceeded its safety timeout before it completed."}
	case EngineErrorCancelled:
		return scanFailure{operation + "_cancelled", label + " was cancelled", "The scanner stopped the operation before it completed."}
	case EngineErrorOutput:
		return scanFailure{operation + "_invalid_result", label + " returned invalid results", "The scanner rejected malformed or unsafe result data."}
	default:
		return scanFailure{operation + "_failed", label + " failed", "A network or scanner error stopped the operation."}
	}
}

func safeTCPContentFailure(err error) scanFailure {
	if errors.Is(err, context.DeadlineExceeded) {
		return scanFailure{"tcp_content_timeout", "Content inspection timed out", "The endpoint did not complete the bounded inspection before its safety deadline."}
	}
	if errors.Is(err, context.Canceled) {
		return scanFailure{"tcp_content_cancelled", "Content inspection was cancelled", "The scanner stopped the bounded inspection before it completed."}
	}
	var saved *savedInspectionError
	if errors.As(err, &saved) && strings.HasPrefix(saved.Error(), "certificate saved after HTTPS failure") {
		return scanFailure{
			"tcp_content_https_incomplete",
			"HTTPS inspection incomplete",
			"Fortag saved the certificate. Open Details for the TLS warning and certificate information.",
		}
	}
	var remoteError *net.OpError
	if errors.As(err, &remoteError) && remoteError.Op == "remote error" && remoteError.Err != nil && remoteError.Err.Error() == "tls: handshake failure" {
		return scanFailure{
			"tcp_content_tls_handshake_failed",
			"HTTPS inspection failed on TCP 443",
			"The device rejected the TLS handshake before Fortag could collect the certificate or HTTP response.",
		}
	}
	message := err.Error()
	if strings.Contains(message, "not a detected TCP port") || strings.Contains(message, "currently open port") || strings.Contains(message, "does not match the detected host") {
		return scanFailure{"tcp_content_stale_target", "Content inspection target is no longer current", "The host address or open-port state changed before inspection completed."}
	}
	if strings.Contains(message, "structured service observations failed") {
		return scanFailure{"service_enrichment_failed", "Service details could not be saved", "The bounded response was stored, but its structured TLS or HTTP observations could not be reconciled."}
	}
	return scanFailure{"tcp_content_failed", "Content inspection failed", "The endpoint refused, interrupted, or returned an invalid response to the bounded HTTP or HTTPS request."}
}

func summarizeScanFailures(failures []scanFailure) scanFailure {
	if len(failures) == 0 {
		return scanFailure{"scan_incomplete", "Scan completed with errors", "One or more results may be incomplete."}
	}
	if len(failures) == 1 {
		return failures[0]
	}
	return scanFailure{
		"scan_incomplete",
		"Scan completed with multiple errors",
		fmt.Sprintf("%d problems occurred. First problem: %s", len(failures), failures[0].detail),
	}
}

func enqueueAutomaticTCPContent(db *sql.DB, scheduler *ScanScheduler) (int, error) {
	rows, err := db.Query(`SELECT h.mac, h.ip, p.port FROM hosts h
		JOIN ports p ON p.mac=h.mac
		WHERE h.is_current=1 AND p.protocol='tcp' AND p.state='open' AND p.port IN (80,443)`)
	if err != nil {
		return 0, fmt.Errorf("read automatic content targets: %w", err)
	}
	defer rows.Close()
	queued := 0
	for rows.Next() {
		var mac, ip string
		var port int
		if err := rows.Scan(&mac, &ip, &port); err != nil {
			return queued, fmt.Errorf("read automatic content target: %w", err)
		}
		if _, err := scheduler.EnqueueTCPContent(mac, ip, port, "automatic"); err != nil {
			if errors.Is(err, ErrTargetQueued) || errors.Is(err, ErrContentCooldown) {
				continue
			}
			return queued, fmt.Errorf("queue automatic content inspection: %w", err)
		}
		queued++
	}
	if err := rows.Err(); err != nil {
		return queued, fmt.Errorf("read automatic content targets: %w", err)
	}
	return queued, nil
}

func getCurrentRange(db *sql.DB, defaultRange string) (string, error) {
	var val string
	log.Println("DEBUG: DB query starting in getCurrentRange (SELECT scan_range)")
	err := db.QueryRow("SELECT value FROM config WHERE key = 'scan_range'").Scan(&val)
	log.Printf("DEBUG: DB query finished in getCurrentRange (SELECT scan_range, err: %v)", err)
	if errors.Is(err, sql.ErrNoRows) {
		if defaultRange == "" {
			return "", errors.New("scan range is not configured and no local RFC1918 network was detected")
		}
		if validationErr := ValidateScanTarget(defaultRange); validationErr != nil {
			return "", fmt.Errorf("fallback scan range is invalid: %w", validationErr)
		}
		return defaultRange, nil
	}
	if err != nil {
		return "", fmt.Errorf("read scan range: %w", err)
	}
	if val == "" {
		return "", errors.New("configured scan range is empty")
	}
	if validationErr := ValidateScanTarget(val); validationErr != nil {
		return "", fmt.Errorf("persisted scan range is invalid: %w", validationErr)
	}
	return val, nil
}

func configureScanRange(db *sql.DB, requested string, detect func() (string, error)) (string, bool, error) {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		detected, err := detect()
		if err != nil {
			return "", false, fmt.Errorf("cannot enable automatic scan-range detection: %w", err)
		}
		if err := ValidateScanTarget(detected); err != nil {
			return "", false, fmt.Errorf("auto-detection returned an unusable range: %w", err)
		}
		if _, err := db.Exec("DELETE FROM config WHERE key = 'scan_range'"); err != nil {
			return "", false, fmt.Errorf("remove persisted scan-range override: %w", err)
		}
		return detected, true, nil
	}
	if err := ValidateScanTarget(requested); err != nil {
		return "", false, err
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO config (key, value) VALUES ('scan_range', ?)", requested); err != nil {
		return "", false, fmt.Errorf("persist scan range: %w", err)
	}
	return requested, false, nil
}

type securityAlert struct {
	alertType string
	mac       string
	extra     map[string]interface{}
}

func securityAlerts(results []ScanResult) []securityAlert {
	var alerts []securityAlert
	for _, result := range results {
		hostDetails := map[string]interface{}{}
		if result.CustomName != "" {
			hostDetails["custom_name"] = result.CustomName
		}
		if result.IsNewHost {
			extra := map[string]interface{}{"ip": result.IP}
			for key, value := range hostDetails {
				extra[key] = value
			}
			alerts = append(alerts, securityAlert{
				alertType: "new_host",
				mac:       result.MAC,
				extra:     extra,
			})
		}
		for _, port := range result.Ports {
			if port.IsNew {
				extra := map[string]interface{}{
					"port": port.Port, "protocol": port.Protocol,
				}
				for key, value := range hostDetails {
					extra[key] = value
				}
				alerts = append(alerts, securityAlert{
					alertType: "new_port",
					mac:       result.MAC,
					extra:     extra,
				})
			}
		}
	}
	return alerts
}

func getAllScanResults(db *sql.DB, includeUDP bool) ([]ScanResult, error) {
	log.Println("DEBUG: DB query starting in getAllScanResults (SELECT hosts)")
	rows, err := db.Query("SELECT mac, ip, hostname, custom_name, os_info, acknowledged, is_randomized, is_current, created_at, last_seen FROM hosts")
	log.Printf("DEBUG: DB query finished in getAllScanResults (SELECT hosts, err: %v)", err)
	if err != nil {
		return nil, err
	}

	services, servicesErr := containerServices()
	if servicesErr != nil {
		log.Printf("WARNING: Port service guesses unavailable: %v", servicesErr)
	}
	var results []ScanResult
	for rows.Next() {
		var r ScanResult
		var hn, cn, osi sql.NullString
		var createdAt, lastSeen sql.NullString
		if err := rows.Scan(&r.MAC, &r.IP, &hn, &cn, &osi, &r.IsAcknowledged, &r.IsRandomized, &r.IsCurrent, &createdAt, &lastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		r.Hostname = hn.String
		r.CustomName = cn.String
		r.OS = osi.String
		r.CreatedAt = createdAt.String
		r.LastSeen = lastSeen.String
		results = append(results, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	for index := range results {
		r := &results[index]
		selected, identityErr := selectDisplayIdentity(db, r.MAC, time.Now().UTC())
		if identityErr != nil {
			return nil, fmt.Errorf("select display identity for %s: %w", r.MAC, identityErr)
		}
		r.DisplayName = selected.Value
		r.DisplaySource = selected.Source
		r.Identity, identityErr = activeIdentitySummaries(db, r.MAC, time.Now().UTC())
		if identityErr != nil {
			return nil, fmt.Errorf("read identity observations for %s: %w", r.MAC, identityErr)
		}

		// Get ports
		log.Printf("DEBUG: DB query starting in getAllScanResults (SELECT ports for MAC: %s)", r.MAC)
		pRows, err := db.Query(`SELECT p.port, p.protocol, p.service, p.state,
			COALESCE(c.display_text, p.script_data), p.acknowledged, c.status
			FROM ports p LEFT JOIN tcp_content_results c
			ON c.mac=p.mac AND c.port=p.port AND p.protocol='tcp'
			WHERE p.mac = ? AND ((p.protocol = 'tcp' AND p.state = 'open') OR (p.protocol = 'udp' AND ?))
			ORDER BY p.port, p.protocol`, r.MAC, includeUDP)
		log.Printf("DEBUG: DB query finished in getAllScanResults (SELECT ports for MAC: %s, err: %v)", r.MAC, err)
		if err == nil {
			for pRows.Next() {
				var p PortResult
				var sv, st, sd, inspectionStatus sql.NullString
				if err := pRows.Scan(&p.Port, &p.Protocol, &sv, &st, &sd, &p.IsAcknowledged, &inspectionStatus); err == nil {
					p.Service = sv.String
					if p.Service != "" {
						p.ServiceSource = "scanner"
						p.ServiceConfidence = "observed"
					} else if guess, ok := services[serviceGuessKey(p.Port, p.Protocol)]; ok {
						p.Service = guess.Name
						p.ServiceSource = "etc_services"
						p.ServiceConfidence = guess.Confidence
						p.ServiceAmbiguous = guess.Ambiguous
					}
					p.State = st.String
					p.Scripts = sd.String
					var warning string
					if p.Port == 443 && inspectionStatus.Valid {
						warning = storedCertificateWarning(p.Scripts, r.IP, time.Now())
					}
					if strings.HasPrefix(inspectionStatus.String, inspectionFailurePrefix) {
						if p.Scripts != "" {
							p.Scripts = "Previous inspection result:\n" + p.Scripts
						}
						p.Scripts = inspectionStatus.String + "\n" + p.Scripts
					}
					if warning != "" {
						p.Scripts = warning + "\n" + p.Scripts
					}
					if inspectionStatus.Valid {
						p.Scripts, _ = truncateUTF8(p.Scripts, tcpDisplayLimit)
					}
					r.Ports = append(r.Ports, p)
				} else {
					log.Printf("ERROR: Failed to scan port row for %s: %v", r.MAC, err)
				}
			}
			pRows.Close()
		} else {
			log.Printf("ERROR: Failed to query ports for %s: %v", r.MAC, err)
		}
	}
	return results, nil
}

func setCurrentHosts(db *sql.DB, macs []string) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin current-host update: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.Exec("UPDATE hosts SET is_current = FALSE"); err != nil {
		return fmt.Errorf("clear current hosts: %w", err)
	}

	stmt, err := tx.Prepare("UPDATE hosts SET is_current = TRUE WHERE mac = ?")
	if err != nil {
		return fmt.Errorf("prepare current-host update: %w", err)
	}
	defer stmt.Close()

	for _, mac := range macs {
		if _, err := stmt.Exec(mac); err != nil {
			return fmt.Errorf("mark current host %s: %w", mac, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit current-host update: %w", err)
	}
	return nil
}

func main() {
	dbPath := flag.String("db", "scanner.db", "Path to SQLite database")
	mqttBroker := flag.String("mqtt", "tcp://localhost:1883", "MQTT broker URL")
	mqttUser := flag.String("user", os.Getenv("MQTT_USER"), "MQTT username")
	mqttPass := flag.String("password", os.Getenv("MQTT_PASSWORD"), "MQTT password")
	targetRangeFlag := flag.String("range", "", "RFC1918 range to scan")
	frequency := flag.Duration("freq", 8*time.Hour, "Scan frequency")
	dumpMode := flag.Bool("dump", false, "Dump database to stdout and exit")
	flag.Parse()
	log.Printf("Starting Fortag scanner %s (MQTT API v%d)", scannerVersion, mqttAPIVersion)

	dbLock, err := acquireDatabaseLock(*dbPath, *dumpMode)
	if err != nil {
		log.Fatalf("Database lock error: %v", err)
	}
	defer dbLock.Close()

	if *dumpMode {
		db, err := openReadOnlyDB(*dbPath)
		if err != nil {
			log.Fatalf("Database error: %v", err)
		}
		defer db.Close()
		if err := DumpDatabase(db, os.Stdout); err != nil {
			log.Fatalf("Dump error: %v", err)
		}
		return
	}

	// initDB opens the database and completes all schema migrations before any
	// state is exposed to MQTT or a scan is started.
	db, err := initDB(*dbPath)
	if err != nil {
		log.Fatalf("Database error: %v", err)
	}
	defer db.Close()

	// Resolve target range
	targetRange := *targetRangeFlag
	if targetRange == "" {
		targetRange, err = DetectLocalRFC1918()
		if err != nil {
			log.Printf("Local scan range auto-detection failed: %v", err)
		} else {
			log.Printf("Auto-detected local scan range %s", targetRange)
		}
	}
	// Sync with DB config
	targetRange, err = getCurrentRange(db, targetRange)
	if err != nil {
		log.Fatalf("Scan range error: %v", err)
	}
	var fallbackRange atomic.Value
	fallbackRange.Store(targetRange)

	identity, err := getScannerIdentity(db)
	if err != nil {
		log.Fatalf("Scanner identity error: %v", err)
	}
	instanceID := uuid.NewString()
	var mqttClient *MQTTClient
	for {
		mqttClient = NewMQTTClient(*mqttBroker, *mqttUser, *mqttPass, identity, instanceID, targetRange)
		log.Printf("Waiting for Home Assistant approval of scanner %s instance %s", identity.UUID, instanceID)
		if approvalErr := mqttClient.WaitForApproval(); approvalErr == nil {
			break
		} else if !errors.Is(approvalErr, ErrScannerUUIDCollision) {
			log.Fatalf("Scanner approval error: %v", approvalErr)
		}
		mqttClient.Close()
		identity, err = replaceScannerUUID(db, "uuid_collision")
		if err != nil {
			log.Fatalf("Scanner UUID collision resolution failed: %v", err)
		}
		log.Printf("Scanner UUID collision resolved; registering replacement UUID %s", identity.UUID)
	}
	defer mqttClient.Close()
	log.Printf("Home Assistant approved scanner %s instance %s", identity.UUID, instanceID)

	var udpScanning atomic.Bool
	var automaticTCPContent atomic.Bool
	var udpResultsCurrent atomic.Bool
	var enrichmentHealthMu sync.RWMutex
	enrichmentHealth := collectorHealth{Status: "running", UpdatedAt: time.Now().UTC().Format(time.RFC3339)}
	setEnrichmentHealth := func(status, message string) {
		enrichmentHealthMu.Lock()
		enrichmentHealth = collectorHealth{Status: status, Message: message, UpdatedAt: time.Now().UTC().Format(time.RFC3339)}
		enrichmentHealthMu.Unlock()
	}
	combinedHealth := func(base map[string]collectorHealth) map[string]collectorHealth {
		enrichmentHealthMu.RLock()
		base["service_enrichment"] = enrichmentHealth
		enrichmentHealthMu.RUnlock()
		return base
	}
	var scanEngine ScanEngine = NewNativeEngine()
	augmentWithUDP := func(ctx context.Context, requests []PortScanRequest, primary EngineScanResult) (EngineScanResult, error) {
		if !udpScanning.Load() {
			return primary, nil
		}
		engine, ok := scanEngine.(UDPScanEngine)
		if !ok {
			return primary, errors.New("selected scan engine does not support UDP state scanning")
		}
		mqttClient.PublishProgress("scanning_udp", "")
		udpResult, err := engine.ScanUDPBatch(ctx, requests, defaultUDPPorts)
		if err != nil {
			return primary, err
		}
		return mergeEngineScanResults(primary, udpResult)
	}

	publishCurrentState := func() error {
		res, err := getAllScanResults(db, udpScanning.Load() && udpResultsCurrent.Load())
		if err != nil {
			return fmt.Errorf("fetch scan results for state publication: %w", err)
		}
		scanRange, err := getCurrentRange(db, fallbackRange.Load().(string))
		if err != nil {
			return fmt.Errorf("fetch scan range for state publication: %w", err)
		}
		lastScan, duration, err := LatestScanMetrics(db)
		if err != nil {
			return fmt.Errorf("fetch latest scan metrics for state publication: %w", err)
		}
		return mqttClient.PublishState(res, lastScan, duration, scanRange)
	}
	// Discard the initial approval transition, then republish the database after
	// any later MQTT/HA approval recovery. This covers scans that completed
	// locally while publication was unavailable.
	select {
	case <-mqttClient.ApprovalRestored():
	default:
	}
	go func() {
		for range mqttClient.ApprovalRestored() {
			if err := publishCurrentState(); err != nil {
				log.Printf("ERROR: Failed to republish state after approval recovery: %v", err)
			}
		}
	}()

	var haRegistrySnapshot atomic.Value
	haRegistrySnapshot.Store(HARegistrySnapshot{})
	applyCachedHARegistry := func() error {
		snapshot := haRegistrySnapshot.Load().(HARegistrySnapshot)
		if snapshot.Revision == "" {
			return nil
		}
		return applyHARegistrySnapshot(db, snapshot, time.Now().UTC())
	}
	if err := mqttClient.SubscribeHARegistry(func(snapshot HARegistrySnapshot) error {
		haRegistrySnapshot.Store(snapshot)
		if err := applyHARegistrySnapshot(db, snapshot, time.Now().UTC()); err != nil {
			return err
		}
		return publishCurrentState()
	}); err != nil {
		log.Fatalf("Subscribe to Home Assistant registry observations: %v", err)
	}

	doRoutineScan := func(ctx context.Context, _ ScanJob) error {
		if !mqttClient.HasApproval() {
			log.Println("Scan not started: MQTT connection or Home Assistant approval is unavailable.")
			return ErrApprovalRequired
		}

		startTime := time.Now()
		rangeToScan, err := getCurrentRange(db, fallbackRange.Load().(string))
		if err != nil {
			log.Printf("Scan aborted: %v", err)
			if historyErr := RecordScanHistory(db, time.Since(startTime), "failed", err.Error()); historyErr != nil {
				log.Printf("ERROR: Failed to record scan range failure: %v", historyErr)
			}
			mqttClient.PublishScanOutcome(
				"failed", "invalid_scan_range", "Scan could not start",
				"The configured scan range is invalid or unavailable.",
			)
			return err
		}
		log.Printf("Starting phased scan of %s", rangeToScan)

		mqttClient.PublishProgress("scanning_hosts", rangeToScan)
		discovery, err := scanEngine.Discover(ctx, DiscoveryRequest{Target: rangeToScan})
		if err != nil {
			log.Printf("Discovery failed: %v", err)
			duration := time.Since(startTime)
			if historyErr := RecordScanHistory(db, duration, "failed", err.Error()); historyErr != nil {
				log.Printf("ERROR: Failed to record discovery failure: %v", historyErr)
			}
			failure := safeScanFailure("discovery", err)
			mqttClient.PublishScanOutcome("failed", failure.code, failure.message, failure.detail)
			return err
		}

		log.Printf("Found %d up hosts. Starting targeted deep scans with %s...", len(discovery.Targets), scanEngine.Name())
		discoveredMACs := make(map[string]string, len(discovery.Hosts))
		for _, host := range discovery.Hosts {
			discoveredMACs[host.IP] = host.MAC
		}
		var scanErrors []string
		var safeFailures []scanFailure
		var currentMACs []string
		processResult := func(label string, engineResult EngineScanResult, scanErr error) {
			if scanErr != nil {
				log.Printf("Scan failed for %s: %v", label, scanErr)
				scanErrors = append(scanErrors, fmt.Sprintf("%s: %s: %v", label, scanEngine.Name(), scanErr))
				safeFailures = append(safeFailures, safeScanFailure("port_scan", scanErr))
				return
			}
			processed, processErr := ProcessScan(db, engineResult)
			if processErr != nil {
				log.Printf("Failed to process scan for %s: %v", label, processErr)
				scanErrors = append(scanErrors, fmt.Sprintf("%s: persistence: %v", label, processErr))
				safeFailures = append(safeFailures, scanFailure{
					code: "database_write_failed", message: "Scan results could not be saved",
					detail: "The scanner database rejected one or more result updates.",
				})
				return
			}
			if scanResultIncludesProtocol(engineResult, "udp") {
				udpResultsCurrent.Store(true)
			}
			for _, alert := range securityAlerts(processed) {
				mqttClient.PublishAlert(alert.alertType, alert.mac, alert.extra)
			}
			for _, result := range processed {
				currentMACs = append(currentMACs, result.MAC)
			}
		}
		if batchEngine, ok := scanEngine.(BatchScanEngine); ok {
			requests := make([]PortScanRequest, 0, len(discovery.Targets))
			for _, ip := range discovery.Targets {
				priorityPorts, priorityErr := getKnownOpenPorts(db, discoveredMACs[ip])
				if priorityErr != nil {
					scanErrors = append(scanErrors, fmt.Sprintf("%s: prior ports: %v", ip, priorityErr))
					safeFailures = append(safeFailures, scanFailure{
						code: "database_read_failed", message: "Previous port history could not be read",
						detail: "One or more hosts were skipped because their saved port history was unavailable.",
					})
					continue
				}
				requests = append(requests, PortScanRequest{
					Target:        ip,
					MAC:           discoveredMACs[ip],
					PriorityPorts: priorityPorts,
					Progress: func(progress EngineProgress) {
						mqttClient.PublishProgress("scanning_ports", progress.Target)
					},
				})
			}
			engineResult, scanErr := batchEngine.ScanBatch(ctx, requests)
			if scanErr == nil {
				var udpErr error
				engineResult, udpErr = augmentWithUDP(ctx, requests, engineResult)
				if udpErr != nil {
					udpResultsCurrent.Store(false)
					log.Printf("UDP scan failed for discovered hosts: %v", udpErr)
					scanErrors = append(scanErrors, fmt.Sprintf("discovered hosts: UDP: %v", udpErr))
					safeFailures = append(safeFailures, scanFailure{
						code: "udp_scan_failed", message: "UDP state scanning did not complete",
						detail: "TCP results were saved, but UDP state results may be stale.",
					})
				}
			}
			processResult("discovered hosts", engineResult, scanErr)
		} else {
			for _, ip := range discovery.Targets {
				mqttClient.PublishProgress("scanning_ports", ip)
				request := PortScanRequest{Target: ip, MAC: discoveredMACs[ip]}
				engineResult, scanErr := scanEngine.Scan(ctx, request)
				if scanErr == nil {
					var udpErr error
					engineResult, udpErr = augmentWithUDP(ctx, []PortScanRequest{request}, engineResult)
					if udpErr != nil {
						udpResultsCurrent.Store(false)
						log.Printf("UDP scan failed for %s: %v", ip, udpErr)
						scanErrors = append(scanErrors, fmt.Sprintf("%s: UDP: %v", ip, udpErr))
						safeFailures = append(safeFailures, scanFailure{
							code: "udp_scan_failed", message: "UDP state scanning did not complete",
							detail: "TCP results were saved, but UDP state results may be stale.",
						})
					}
				}
				processResult(ip, engineResult, scanErr)
			}
		}

		if err := setCurrentHosts(db, currentMACs); err != nil {
			log.Printf("Failed to update current hosts: %v", err)
			scanErrors = append(scanErrors, fmt.Sprintf("current hosts: %v", err))
			safeFailures = append(safeFailures, scanFailure{
				code: "database_write_failed", message: "Current host state could not be saved",
				detail: "The displayed current-host set may be stale.",
			})
		}

		duration := time.Since(startTime)
		status := "success"
		errMessage := ""
		if len(scanErrors) > 0 {
			status = "partial"
			errMessage = strings.Join(scanErrors, "; ")
		}
		if err := RecordScanHistory(db, duration, status, errMessage); err != nil {
			log.Printf("ERROR: Failed to record scan history: %v", err)
			status = "partial"
			safeFailures = append(safeFailures, scanFailure{
				code: "scan_history_write_failed", message: "Scan completion could not be recorded",
				detail: "Results may be current, but the last successful scan time could not be updated.",
			})
		}
		if err := applyCachedHARegistry(); err != nil {
			log.Printf("ERROR: Failed to correlate Home Assistant registry after scan: %v", err)
			status = "partial"
			safeFailures = append(safeFailures, scanFailure{
				code: "identity_correlation_failed", message: "Home Assistant identity data could not be applied",
				detail: "Scan results were saved, but Home Assistant device names may be stale.",
			})
		}

		// Final full state publish uses the persisted scan-history metrics so
		// later rename/acknowledge refreshes cannot corrupt them.
		if err := publishCurrentState(); err != nil {
			log.Printf("ERROR: Failed to publish state after scan: %v", err)
			status = "partial"
			safeFailures = append(safeFailures, scanFailure{
				code: "state_publish_failed", message: "Updated results could not be published",
				detail: "Home Assistant may continue showing results from the previous successful scan.",
			})
		}
		if status == "partial" {
			failure := summarizeScanFailures(safeFailures)
			mqttClient.PublishScanOutcome("partial", failure.code, failure.message, failure.detail)
		} else {
			mqttClient.PublishScanOutcome("success", "", "Scan completed successfully", "")
		}
		return nil
	}

	doTargetedScan := func(ctx context.Context, job ScanJob) error {
		if !mqttClient.HasApproval() {
			return ErrApprovalRequired
		}
		mac := job.MAC
		if mac == "" {
			if err := db.QueryRow("SELECT mac FROM hosts WHERE ip = ? ORDER BY last_seen DESC LIMIT 1", job.IP).Scan(&mac); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("resolve targeted host MAC: %w", err)
			}
		}
		priorityPorts, err := getKnownOpenPorts(db, mac)
		if err != nil {
			return fmt.Errorf("read targeted host port history: %w", err)
		}
		mqttClient.PublishProgress("scanning_ports", job.IP)
		request := PortScanRequest{
			Target: job.IP, MAC: mac, PriorityPorts: priorityPorts,
			Progress: func(progress EngineProgress) {
				mqttClient.PublishProgress("scanning_ports", progress.Target)
			},
		}
		result, err := scanEngine.Scan(ctx, request)
		if err != nil {
			failure := safeScanFailure("port_scan", err)
			mqttClient.PublishScanOutcome("failed", failure.code, failure.message, failure.detail)
			return err
		}
		result, udpErr := augmentWithUDP(ctx, []PortScanRequest{request}, result)
		if udpErr != nil {
			udpResultsCurrent.Store(false)
		}
		processed, err := ProcessScan(db, result)
		if err != nil {
			mqttClient.PublishScanOutcome("failed", "database_write_failed", "Scan results could not be saved", "The scanner database rejected the targeted result update.")
			return err
		}
		if scanResultIncludesProtocol(result, "udp") {
			udpResultsCurrent.Store(true)
		}
		for _, alert := range securityAlerts(processed) {
			mqttClient.PublishAlert(alert.alertType, alert.mac, alert.extra)
		}
		if err := applyCachedHARegistry(); err != nil {
			mqttClient.PublishScanOutcome("partial", "identity_correlation_failed", "Home Assistant identity data could not be applied", "Targeted scan results were saved, but Home Assistant device names may be stale.")
			return err
		}
		if err := publishCurrentState(); err != nil {
			mqttClient.PublishScanOutcome("partial", "state_publish_failed", "Updated results could not be published", "Home Assistant may continue showing older results for this host.")
			return err
		}
		if udpErr != nil {
			mqttClient.PublishScanOutcome("partial", "udp_scan_failed", "UDP state scanning did not complete", "TCP results were saved, but UDP state results may be stale.")
		} else {
			mqttClient.PublishScanOutcome("success", "", "Targeted scan completed successfully", "")
		}
		return nil
	}

	validateTarget := func(target string) error {
		scanRange, err := getCurrentRange(db, fallbackRange.Load().(string))
		if err != nil {
			return err
		}
		return targetWithinRange(target, scanRange)
	}
	var collectorRevision atomic.Value
	collectorRevision.Store("")
	var collectors *identityCollectorManager
	publishEnrichmentConfig := func() {
		if collectors == nil {
			return
		}
		if err := mqttClient.PublishReportedConfig(
			collectorRevision.Load().(string), collectors.Effective(), combinedHealth(collectors.Health()),
			udpScanning.Load(), automaticTCPContent.Load(), nil, nil,
		); err != nil {
			log.Printf("ERROR: Publish service enrichment health: %v", err)
		}
	}
	var scheduler *ScanScheduler
	scheduler = NewScanScheduler(mqttClient.HasApproval, validateTarget, func(ctx context.Context, job ScanJob) error {
		var err error
		if job.Kind == ScanJobTCPContent {
			err = collectTCPContent(ctx, db, job)
			var saved *savedInspectionError
			if err == nil || errors.As(err, &saved) {
				if publishErr := publishCurrentState(); publishErr != nil {
					log.Printf("Failed to publish inspection data: %v", publishErr)
					err = publishErr
				}
			}
			if err != nil {
				failure := safeTCPContentFailure(err)
				setEnrichmentHealth("degraded", failure.detail)
				mqttClient.PublishScanOutcome("failed", failure.code, failure.message, failure.detail)
			} else {
				setEnrichmentHealth("running", "")
				mqttClient.PublishScanOutcome("success", "", "Content inspection completed successfully", "Structured TLS and HTTP observations were reconciled with the latest response.")
			}
			publishEnrichmentConfig()
		} else if job.Kind == ScanJobTargeted {
			err = doTargetedScan(ctx, job)
		} else {
			err = doRoutineScan(ctx, job)
			if err == nil && automaticTCPContent.Load() {
				if _, queueErr := enqueueAutomaticTCPContent(db, scheduler); queueErr != nil {
					setEnrichmentHealth("degraded", "Automatic content inspections could not be queued.")
					log.Printf("Automatic TCP content queueing failed: %v", queueErr)
					publishEnrichmentConfig()
				}
			}
		}
		if err != nil {
			log.Printf("Scan job %s (%s) finished with error: %v", job.ID, job.Kind, err)
		}
		return err
	})
	scheduler.SetObserver(mqttClient.PublishSchedulerSnapshot)
	scheduler.Start()
	defer scheduler.Stop()

	publishCollectorState := func() {
		if err := publishCurrentState(); err != nil {
			log.Printf("ERROR: Publish state after identity collection: %v", err)
		}
		if err := mqttClient.PublishReportedConfig(
			collectorRevision.Load().(string), collectors.Effective(), combinedHealth(collectors.Health()), udpScanning.Load(), automaticTCPContent.Load(), nil, nil,
		); err != nil {
			log.Printf("ERROR: Publish collector configuration: %v", err)
		}
	}
	collectors = newIdentityCollectorManager(db, func() (string, error) {
		return getCurrentRange(db, fallbackRange.Load().(string))
	}, publishCollectorState)
	if err := mqttClient.SubscribeDesiredConfig(func(config desiredScannerConfig) error {
		unsupported := append([]string(nil), config.Unsupported...)
		for name, enabled := range config.Collectors {
			if err := collectors.SetEnabled(name, enabled); err != nil {
				unsupported = append(unsupported, name)
			}
		}
		for source, enabled := range config.AutomaticTargetedScans {
			if enabled || (source != "dhcp" && source != "ipv6_ndp") {
				unsupported = append(unsupported, "automatic_targeted_scans."+source)
			}
		}
		if udpScanning.Swap(config.UDPScanning) != config.UDPScanning {
			udpResultsCurrent.Store(false)
		}
		automaticTCPContent.Store(config.AutomaticTCPContent)
		collectorRevision.Store(config.Revision)
		if err := publishCurrentState(); err != nil {
			log.Printf("ERROR: Publish state after configuration change: %v", err)
		}
		return mqttClient.PublishReportedConfig(config.Revision, collectors.Effective(), combinedHealth(collectors.Health()), udpScanning.Load(), automaticTCPContent.Load(), nil, unsupported)
	}); err != nil {
		log.Fatalf("Subscribe to desired scanner configuration: %v", err)
	}
	collectors.Start(context.Background())
	defer collectors.Stop()

	onRename := func(mac, name string) error {
		mac = strings.ToUpper(mac)
		log.Printf("Renaming %s to %s", mac, name)
		log.Printf("DEBUG: DB exec starting in onRename (mac: %s, name: %s)", mac, name)
		res, err := db.Exec("UPDATE hosts SET custom_name = ?, acknowledged = TRUE WHERE mac = ?", name, mac)
		log.Printf("DEBUG: DB exec finished in onRename (mac: %s, err: %v)", mac, err)
		if err != nil {
			log.Printf("ERROR: Rename failed for %s: %v", mac, err)
			return err
		}
		rows, _ := res.RowsAffected()
		log.Printf("Rename successful. Rows affected: %d", rows)
		if err := publishCurrentState(); err != nil {
			log.Printf("ERROR: Failed to publish state after rename: %v", err)
			return err
		}
		return nil
	}
	onRenameScanner := func(name string) error {
		updatedIdentity, err := renameScanner(db, name)
		if err != nil {
			return err
		}
		return mqttClient.SetScannerName(updatedIdentity.Name)
	}

	onAck := func(mac string, port int, proto string) error {
		mac = strings.ToUpper(mac)
		var err error
		var res sql.Result
		if port > 0 {
			log.Printf("DEBUG: DB exec starting in onAck (port update, mac: %s, port: %d)", mac, port)
			res, err = db.Exec("UPDATE ports SET acknowledged = TRUE WHERE mac = ? AND port = ? AND protocol = ?", mac, port, proto)
			log.Printf("DEBUG: DB exec finished in onAck (port update, mac: %s, port: %d, err: %v)", mac, port, err)
		} else {
			log.Printf("DEBUG: DB exec starting in onAck (host update, mac: %s)", mac)
			res, err = db.Exec("UPDATE hosts SET acknowledged = TRUE WHERE mac = ?", mac)
			log.Printf("DEBUG: DB exec finished in onAck (host update, mac: %s, err: %v)", mac, err)
		}
		if err != nil {
			log.Printf("ERROR: Acknowledge failed for %s (port: %d): %v", mac, port, err)
			return err
		}
		rows, _ := res.RowsAffected()
		log.Printf("Acknowledge successful. Rows affected: %d", rows)
		if err := publishCurrentState(); err != nil {
			log.Printf("ERROR: Failed to publish state after acknowledgement: %v", err)
			return err
		}
		return nil
	}

	onSetRange := func(newRange string) error {
		activeRange, automatic, err := configureScanRange(db, newRange, DetectLocalRFC1918)
		if err != nil {
			log.Printf("Scan range change rejected: %v", err)
			return err
		}
		if automatic {
			fallbackRange.Store(activeRange)
			log.Printf("Removed scan-range override; auto-detected %s", activeRange)
		} else {
			log.Printf("Updated persisted scan range to %s", activeRange)
		}
		if err := mqttClient.SetScanRange(activeRange); err != nil {
			log.Printf("ERROR: Range was saved but registration publication failed: %v", err)
		}
		if err := publishCurrentState(); err != nil {
			log.Printf("ERROR: Range was saved but state publication failed: %v", err)
		}
		return nil
	}

	onScanNow := func() error {
		_, err := scheduler.EnqueueRoutine()
		return err
	}
	onScanTarget := func(mac, ip string) (ScanJob, error) {
		return scheduler.EnqueueTarget(mac, ip, "user")
	}
	onTCPContent := func(mac, ip string, port int) (ScanJob, error) {
		return scheduler.EnqueueTCPContent(mac, ip, port, "user")
	}

	if err := mqttClient.SubscribeCommands(onRename, onRenameScanner, onAck, onSetRange, onScanNow, onScanTarget, onTCPContent); err != nil {
		log.Fatalf("Subscribe to scanner commands: %v", err)
	}

	// Replace any retained state from an older scanner before the initial scan,
	// which may take a long time to finish on a populated network.
	if err := publishCurrentState(); err != nil {
		log.Fatalf("Failed to publish initial scanner state: %v", err)
	}
	log.Printf("Published initial database state for scanner %s", scannerVersion)

	ticker := time.NewTicker(*frequency)
	defer ticker.Stop()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	if _, err := scheduler.EnqueueRoutine(); err != nil {
		log.Printf("Initial scan was not queued: %v", err)
	}

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if _, err := scheduler.EnqueueRoutine(); err != nil && !errors.Is(err, ErrRoutineQueued) {
				log.Printf("Scheduled scan was not queued: %v", err)
			}
		}
	}
}
