package main

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInitDBAllowsReadsDuringWriteTransaction(t *testing.T) {
	db, err := initDB(filepath.Join(t.TempDir(), "wal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("journal mode = %q, want wal", journalMode)
	}

	if _, err := db.Exec("INSERT INTO config (key, value) VALUES ('scan_range', '192.168.1.0/24')"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE config SET value = '192.168.2.0/24' WHERE key = 'scan_range'"); err != nil {
		t.Fatal(err)
	}

	readDone := make(chan error, 1)
	go func() {
		var value string
		err := db.QueryRow("SELECT value FROM config WHERE key = 'scan_range'").Scan(&value)
		if err == nil && value != "192.168.1.0/24" {
			err = fmt.Errorf("concurrent reader saw %q, want committed value", value)
		}
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("read was blocked by an active write transaction")
	}
}

const legacySchema = `
CREATE TABLE hosts (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    hostname TEXT,
    custom_name TEXT,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    service TEXT,
    state TEXT,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(mac, port, protocol)
);
`

func TestAddColumnIfMissingRejectsUnsupportedIdentifier(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(legacySchema); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	if _, err := addColumnIfMissing(tx, "hosts", "injected TEXT; DROP TABLE hosts; --"); err == nil || !strings.Contains(err.Error(), "unsupported migration column") {
		t.Fatalf("unsupported migration identifier error = %v", err)
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'hosts'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("hosts table was removed")
	}
}

func TestGetKnownOpenPortsReturnsOnlyOpenTCP(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	mac := "00:11:22:33:44:55"
	if _, err := db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, ?)", mac, "192.168.1.5"); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		port     int
		protocol string
		state    string
	}{{49153, "tcp", "open"}, {53, "tcp", "open"}, {80, "tcp", "closed"}, {53, "udp", "open"}} {
		if _, err := db.Exec("INSERT INTO ports (mac, port, protocol, state) VALUES (?, ?, ?, ?)", mac, row.port, row.protocol, row.state); err != nil {
			t.Fatal(err)
		}
	}
	ports, err := getKnownOpenPorts(db, mac)
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 2 || ports[0] != 53 || ports[1] != 49153 {
		t.Fatalf("known ports = %v", ports)
	}
}

func TestInitDBAdoptsUnversionedLegacyDatabase(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	legacyDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(legacySchema); err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(
		"INSERT INTO hosts (mac, ip, last_seen) VALUES (?, ?, ?)",
		"00:11:22:33:44:55",
		"192.168.1.5",
		"2026-01-02 03:04:05",
	); err != nil {
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := initDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, currentSchemaVersion)
	}

	for _, column := range []string{
		"fingerprint", "os_info", "acknowledged", "created_at", "is_randomized", "is_current",
	} {
		var count int
		if err := db.QueryRow(
			"SELECT count(*) FROM pragma_table_info('hosts') WHERE name = ?",
			column,
		).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("hosts.%s was not migrated", column)
		}
	}

	var lastSeen string
	var createdAt string
	if err := db.QueryRow(
		"SELECT last_seen, created_at FROM hosts WHERE mac = ?",
		"00:11:22:33:44:55",
	).Scan(&lastSeen, &createdAt); err != nil {
		t.Fatal(err)
	}
	if createdAt != lastSeen {
		t.Fatalf("created_at = %q, want preserved last_seen %q", createdAt, lastSeen)
	}
	identity, err := getScannerIdentity(db)
	if err != nil {
		t.Fatal(err)
	}
	if identity.UUID == "" || identity.Name == "" {
		t.Fatalf("identity was not initialized: %#v", identity)
	}
}

func TestInitDBRejectsNewerSchemaVersion(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "future.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", currentSchemaVersion+1)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = initDB(dbPath)
	if err == nil {
		t.Fatal("expected a newer schema version to be rejected")
	}
	if !strings.Contains(err.Error(), "newer than supported") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInitDBMigratesVersion1ToCurrentVersion(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "version-one.db")
	legacyDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec("PRAGMA user_version = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(
		"INSERT INTO config (key, value) VALUES ('scan_range', '192.168.10.0/24')",
	); err != nil {
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := initDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, currentSchemaVersion)
	}
	if identity, err := getScannerIdentity(db); err != nil || identity.UUID == "" {
		t.Fatalf("version 2 identity missing: %#v, %v", identity, err)
	}
	var scanRange string
	if err := db.QueryRow("SELECT value FROM config WHERE key = 'scan_range'").Scan(&scanRange); err != nil {
		t.Fatal(err)
	}
	if scanRange != "192.168.10.0/24" {
		t.Fatalf("scan range = %q", scanRange)
	}
}

func TestReplaceScannerUUIDPreservesAuditMetadata(t *testing.T) {
	db, err := initDB(filepath.Join(t.TempDir(), "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before, err := getScannerIdentity(db)
	if err != nil {
		t.Fatal(err)
	}
	after, err := replaceScannerUUID(db, "uuid_collision")
	if err != nil {
		t.Fatal(err)
	}
	if after.UUID == before.UUID {
		t.Fatal("scanner UUID did not change")
	}
	if after.PreviousUUID.String != before.UUID || after.UUIDChangeReason.String != "uuid_collision" {
		t.Fatalf("unexpected audit metadata: %#v", after)
	}
	if !after.UUIDChangedAt.Valid || after.UUIDChangedAt.String == "" {
		t.Fatal("UUID change timestamp was not recorded")
	}
}

func TestRenameScannerPersistsName(t *testing.T) {
	db, err := initDB(filepath.Join(t.TempDir(), "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	identity, err := renameScanner(db, "  Upstairs scanner  ")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Name != "Upstairs scanner" {
		t.Fatalf("scanner name = %q", identity.Name)
	}
	if _, err := renameScanner(db, "   "); err == nil {
		t.Fatal("empty scanner name was accepted")
	}
}

func TestDatabaseLocks(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "scanner.db")
	sharedOne, err := acquireDatabaseLock(dbPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedOne.Close()
	sharedTwo, err := acquireDatabaseLock(dbPath, true)
	if err != nil {
		t.Fatalf("second shared lock failed: %v", err)
	}
	defer sharedTwo.Close()
	if exclusive, err := acquireDatabaseLock(dbPath, false); err == nil {
		exclusive.Close()
		t.Fatal("exclusive lock unexpectedly succeeded while shared locks were held")
	}
	if err := sharedOne.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sharedTwo.Close(); err != nil {
		t.Fatal(err)
	}
	exclusive, err := acquireDatabaseLock(dbPath, false)
	if err != nil {
		t.Fatalf("exclusive lock failed after shared locks were released: %v", err)
	}
	defer exclusive.Close()
	if second, err := acquireDatabaseLock(dbPath, false); err == nil {
		second.Close()
		t.Fatal("second exclusive lock unexpectedly succeeded")
	}
}

func TestInitDBIsIdempotentAtCurrentSchemaVersion(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "current.db")
	db, err := initDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO hosts (
			mac, ip, hostname, custom_name, fingerprint, os_info,
			acknowledged, last_seen, created_at, is_randomized, is_current
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"00:11:22:33:44:55",
		"192.168.1.5",
		"host-one",
		"Office host",
		"fingerprint-one",
		"Linux",
		true,
		"2026-01-02 03:04:05",
		"2025-12-01 02:03:04",
		false,
		true,
	); err != nil {
		t.Fatal(err)
	}

	var schemaRevisionBefore int
	if err := db.QueryRow("PRAGMA schema_version").Scan(&schemaRevisionBefore); err != nil {
		t.Fatal(err)
	}
	var customNameBefore string
	var createdAtBefore string
	var isCurrentBefore bool
	if err := db.QueryRow(
		"SELECT custom_name, created_at, is_current FROM hosts WHERE mac = ?",
		"00:11:22:33:44:55",
	).Scan(&customNameBefore, &createdAtBefore, &isCurrentBefore); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = initDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var schemaRevisionAfter int
	if err := db.QueryRow("PRAGMA schema_version").Scan(&schemaRevisionAfter); err != nil {
		t.Fatal(err)
	}
	if schemaRevisionAfter != schemaRevisionBefore {
		t.Fatalf(
			"SQLite schema revision changed on reopen: %d -> %d",
			schemaRevisionBefore,
			schemaRevisionAfter,
		)
	}

	var userVersion int
	if err := db.QueryRow("PRAGMA user_version").Scan(&userVersion); err != nil {
		t.Fatal(err)
	}
	if userVersion != currentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", userVersion, currentSchemaVersion)
	}

	var customName string
	var createdAt string
	var isCurrent bool
	if err := db.QueryRow(
		"SELECT custom_name, created_at, is_current FROM hosts WHERE mac = ?",
		"00:11:22:33:44:55",
	).Scan(&customName, &createdAt, &isCurrent); err != nil {
		t.Fatal(err)
	}
	if customName != customNameBefore || createdAt != createdAtBefore || isCurrent != isCurrentBefore {
		t.Fatalf(
			"host changed on reopen: before=(%q, %q, %v), after=(%q, %q, %v)",
			customNameBefore,
			createdAtBefore,
			isCurrentBefore,
			customName,
			createdAt,
			isCurrent,
		)
	}
}

func TestMigrateVersion5AddsIdentityObservationScope(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema + `
		CREATE TABLE identity_observations (
			id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT NOT NULL, source TEXT NOT NULL,
			kind TEXT NOT NULL, normalized_value TEXT NOT NULL, display_value TEXT NOT NULL,
			confidence INTEGER NOT NULL, stability TEXT NOT NULL, evidence_json TEXT,
			observed_address TEXT, collection_run TEXT, first_seen DATETIME NOT NULL,
			last_seen DATETIME NOT NULL, expires_at DATETIME, active BOOLEAN NOT NULL DEFAULT TRUE,
			UNIQUE(mac, source, kind, normalized_value)
		);
		CREATE INDEX identity_observations_active_host
			ON identity_observations(mac, active, expires_at, kind, source);
		PRAGMA user_version = 5;`); err != nil {
		t.Fatal(err)
	}
	mac := "00:11:22:33:44:55"
	if _, err := db.Exec("INSERT INTO hosts (mac, ip) VALUES (?, '192.168.1.5')", mac); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO identity_observations
		(mac, source, kind, normalized_value, display_value, confidence, stability, first_seen, last_seen)
		VALUES (?, 'mdns', 'hostname', 'device.local', 'device.local', 70, 'transient', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, mac); err != nil {
		t.Fatal(err)
	}
	if err := migrateSchema(db); err != nil {
		t.Fatal(err)
	}
	var scope, value string
	if err := db.QueryRow("SELECT scope, display_value FROM identity_observations WHERE mac=?", mac).Scan(&scope, &value); err != nil {
		t.Fatal(err)
	}
	if scope != "" || value != "device.local" {
		t.Fatalf("migrated observation scope=%q value=%q", scope, value)
	}
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, currentSchemaVersion)
	}
}
