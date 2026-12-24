package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS hosts (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    hostname TEXT,
    custom_name TEXT,
    fingerprint TEXT,
    os_info TEXT,
    acknowledged BOOLEAN DEFAULT FALSE,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    is_randomized BOOLEAN DEFAULT FALSE,
    is_current BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    service TEXT,
    state TEXT,
    script_data TEXT,
    acknowledged BOOLEAN DEFAULT FALSE,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (mac) REFERENCES hosts(mac),
    UNIQUE(mac, port, protocol)
);

CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    duration_seconds INTEGER,
    status TEXT,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS config (
    key TEXT PRIMARY KEY,
    value TEXT
);
`

const currentSchemaVersion = 6

const tcpContentResultSchema = `
CREATE TABLE tcp_content_results (
    mac TEXT NOT NULL, port INTEGER NOT NULL,
    handler TEXT NOT NULL CHECK (handler IN ('http', 'https')),
    collected_at DATETIME NOT NULL, status TEXT NOT NULL,
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    display_text TEXT NOT NULL,
    PRIMARY KEY (mac, port),
    FOREIGN KEY (mac) REFERENCES hosts(mac) ON DELETE CASCADE
);`

const scannerIdentitySchema = `
CREATE TABLE scanner_identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    scanner_uuid TEXT NOT NULL UNIQUE,
    scanner_name TEXT NOT NULL,
    previous_uuid TEXT,
    uuid_changed_at DATETIME,
    uuid_change_reason TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);`

const identityObservationSchema = `
CREATE TABLE identity_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    normalized_value TEXT NOT NULL,
    display_value TEXT NOT NULL,
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    stability TEXT NOT NULL CHECK (stability IN ('stable', 'transient')),
    evidence_json TEXT,
    observed_address TEXT,
    collection_run TEXT,
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    expires_at DATETIME,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    FOREIGN KEY (mac) REFERENCES hosts(mac) ON DELETE CASCADE,
    UNIQUE(mac, source, kind, normalized_value, scope)
);
CREATE INDEX identity_observations_active_host
    ON identity_observations(mac, active, expires_at, kind, source);`

const pendingIdentityObservationSchema = `
CREATE TABLE pending_identity_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_address TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    display_value TEXT NOT NULL,
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    evidence_json TEXT,
    collection_run TEXT,
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    UNIQUE(observed_address, source, kind, normalized_value)
);
CREATE INDEX pending_identity_observations_address
    ON pending_identity_observations(observed_address, expires_at);`

type ScannerIdentity struct {
	UUID             string
	Name             string
	PreviousUUID     sql.NullString
	UUIDChangedAt    sql.NullString
	UUIDChangeReason sql.NullString
	CreatedAt        string
	UpdatedAt        string
}

func getKnownOpenPorts(db *sql.DB, mac string) ([]int, error) {
	if mac == "" {
		return nil, nil
	}
	rows, err := db.Query("SELECT port FROM ports WHERE mac = ? AND protocol = 'tcp' AND state = 'open' ORDER BY port", strings.ToUpper(mac))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ports []int
	for rows.Next() {
		var port int
		if err := rows.Scan(&port); err != nil {
			return nil, err
		}
		ports = append(ports, port)
	}
	return ports, rows.Err()
}

func columnExists(tx *sql.Tx, table string, column string) (bool, error) {
	var exists int
	if err := tx.QueryRow(
		"SELECT count(*) FROM pragma_table_info(?) WHERE name = ?",
		table,
		column,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("inspect %s.%s: %w", table, column, err)
	}
	return exists > 0, nil
}

var migrationColumnSQL = map[string]string{
	"hosts.fingerprint":   "ALTER TABLE hosts ADD COLUMN fingerprint TEXT",
	"hosts.os_info":       "ALTER TABLE hosts ADD COLUMN os_info TEXT",
	"ports.script_data":   "ALTER TABLE ports ADD COLUMN script_data TEXT",
	"hosts.acknowledged":  "ALTER TABLE hosts ADD COLUMN acknowledged BOOLEAN DEFAULT FALSE",
	"ports.acknowledged":  "ALTER TABLE ports ADD COLUMN acknowledged BOOLEAN DEFAULT FALSE",
	"hosts.is_randomized": "ALTER TABLE hosts ADD COLUMN is_randomized BOOLEAN DEFAULT FALSE",
	"hosts.is_current":    "ALTER TABLE hosts ADD COLUMN is_current BOOLEAN DEFAULT FALSE",
	"hosts.created_at":    "ALTER TABLE hosts ADD COLUMN created_at DATETIME",
}

func addColumnIfMissing(tx *sql.Tx, table string, column string) (bool, error) {
	statement, allowed := migrationColumnSQL[table+"."+column]
	if !allowed {
		return false, fmt.Errorf("unsupported migration column %s.%s", table, column)
	}
	exists, err := columnExists(tx, table, column)
	if err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	if _, err := tx.Exec(statement); err != nil {
		return false, fmt.Errorf("add %s.%s: %w", table, column, err)
	}
	return true, nil
}

// migrateToVersion1 adopts both new databases and legacy unversioned databases.
// All operations run in the caller's transaction, including the version update.
func migrateToVersion1(tx *sql.Tx) error {
	if _, err := tx.Exec(schema); err != nil {
		return fmt.Errorf("initialize schema: %w", err)
	}

	columns := [][2]string{
		{"hosts", "fingerprint"},
		{"hosts", "os_info"},
		{"ports", "script_data"},
		{"hosts", "acknowledged"},
		{"ports", "acknowledged"},
		{"hosts", "is_randomized"},
		{"hosts", "is_current"},
	}
	for _, column := range columns {
		if _, err := addColumnIfMissing(tx, column[0], column[1]); err != nil {
			return err
		}
	}

	if _, err := addColumnIfMissing(tx, "hosts", "created_at"); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE hosts SET created_at = last_seen WHERE created_at IS NULL"); err != nil {
		return fmt.Errorf("initialize hosts.created_at: %w", err)
	}

	return nil
}

func initialScannerName(scannerUUID string) string {
	if hostname, err := os.Hostname(); err == nil && strings.TrimSpace(hostname) != "" {
		return strings.TrimSpace(hostname)
	}
	shortUUID := scannerUUID
	if len(shortUUID) > 8 {
		shortUUID = shortUUID[:8]
	}
	return "Fortag " + shortUUID
}

func migrateToVersion2(tx *sql.Tx) error {
	if _, err := tx.Exec(scannerIdentitySchema); err != nil {
		return fmt.Errorf("create scanner_identity: %w", err)
	}
	scannerUUID := uuid.NewString()
	if _, err := tx.Exec(
		"INSERT INTO scanner_identity (id, scanner_uuid, scanner_name) VALUES (1, ?, ?)",
		scannerUUID,
		initialScannerName(scannerUUID),
	); err != nil {
		return fmt.Errorf("initialize scanner identity: %w", err)
	}
	return nil
}

func migrateToVersion3(tx *sql.Tx) error {
	if _, err := tx.Exec(identityObservationSchema); err != nil {
		return fmt.Errorf("create identity observations: %w", err)
	}
	rows, err := tx.Query(`SELECT mac, hostname,
		COALESCE(created_at, last_seen, CURRENT_TIMESTAMP),
		COALESCE(last_seen, CURRENT_TIMESTAMP)
		FROM hosts WHERE trim(COALESCE(hostname, '')) != ''`)
	if err != nil {
		return fmt.Errorf("read legacy hostnames: %w", err)
	}
	type legacyHostname struct{ mac, normalized, display, firstSeen, lastSeen string }
	var hostnames []legacyHostname
	for rows.Next() {
		var mac, hostname, firstSeen, lastSeen string
		if err := rows.Scan(&mac, &hostname, &firstSeen, &lastSeen); err != nil {
			rows.Close()
			return fmt.Errorf("read legacy hostname: %w", err)
		}
		normalized, display, err := normalizeIdentityValue(hostname)
		if err == nil {
			hostnames = append(hostnames, legacyHostname{mac, normalized, display, firstSeen, lastSeen})
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close legacy hostname rows: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read legacy hostnames: %w", err)
	}
	for _, hostname := range hostnames {
		if _, err := tx.Exec(`INSERT INTO identity_observations (
			mac, source, kind, normalized_value, display_value, confidence,
			stability, first_seen, last_seen, expires_at, active
		) VALUES (?, 'nmap', 'hostname', ?, ?, 50, 'transient', ?, ?,
			datetime(?, '+30 days'), 1)`, hostname.mac, hostname.normalized,
			hostname.display, hostname.firstSeen, hostname.lastSeen,
			hostname.lastSeen); err != nil {
			return fmt.Errorf("seed legacy hostname observation: %w", err)
		}
	}
	return nil
}

func migrateToVersion4(tx *sql.Tx) error {
	if _, err := tx.Exec(pendingIdentityObservationSchema); err != nil {
		return fmt.Errorf("create pending identity observations: %w", err)
	}
	return nil
}

func migrateToVersion5(tx *sql.Tx) error {
	if _, err := tx.Exec(tcpContentResultSchema); err != nil {
		return fmt.Errorf("create TCP content results: %w", err)
	}
	return nil
}

func migrateToVersion6(tx *sql.Tx) error {
	hasScope, err := columnExists(tx, "identity_observations", "scope")
	if err != nil {
		return err
	}
	if hasScope {
		return nil
	}
	if _, err := tx.Exec(`CREATE TABLE identity_observations_v6 (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		mac TEXT NOT NULL,
		source TEXT NOT NULL,
		kind TEXT NOT NULL,
		scope TEXT NOT NULL DEFAULT '',
		normalized_value TEXT NOT NULL,
		display_value TEXT NOT NULL,
		confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
		stability TEXT NOT NULL CHECK (stability IN ('stable', 'transient')),
		evidence_json TEXT,
		observed_address TEXT,
		collection_run TEXT,
		first_seen DATETIME NOT NULL,
		last_seen DATETIME NOT NULL,
		expires_at DATETIME,
		active BOOLEAN NOT NULL DEFAULT TRUE,
		FOREIGN KEY (mac) REFERENCES hosts(mac) ON DELETE CASCADE,
		UNIQUE(mac, source, kind, normalized_value, scope)
	);
	INSERT INTO identity_observations_v6 (
		id, mac, source, kind, scope, normalized_value, display_value,
		confidence, stability, evidence_json, observed_address, collection_run,
		first_seen, last_seen, expires_at, active
	) SELECT id, mac, source, kind, '', normalized_value, display_value,
		confidence, stability, evidence_json, observed_address, collection_run,
		first_seen, last_seen, expires_at, active
		FROM identity_observations;
	DROP TABLE identity_observations;
	ALTER TABLE identity_observations_v6 RENAME TO identity_observations;
	CREATE INDEX identity_observations_active_host
		ON identity_observations(mac, active, expires_at, kind, source);`); err != nil {
		return fmt.Errorf("add endpoint scope to identity observations: %w", err)
	}
	return nil
}

func getScannerIdentity(db *sql.DB) (ScannerIdentity, error) {
	var identity ScannerIdentity
	err := db.QueryRow(`SELECT scanner_uuid, scanner_name, previous_uuid,
		uuid_changed_at, uuid_change_reason, created_at, updated_at
		FROM scanner_identity WHERE id = 1`).Scan(
		&identity.UUID,
		&identity.Name,
		&identity.PreviousUUID,
		&identity.UUIDChangedAt,
		&identity.UUIDChangeReason,
		&identity.CreatedAt,
		&identity.UpdatedAt,
	)
	if err != nil {
		return ScannerIdentity{}, fmt.Errorf("read scanner identity: %w", err)
	}
	return identity, nil
}

func replaceScannerUUID(db *sql.DB, reason string) (ScannerIdentity, error) {
	tx, err := db.Begin()
	if err != nil {
		return ScannerIdentity{}, fmt.Errorf("begin scanner UUID replacement: %w", err)
	}
	defer tx.Rollback()

	var oldUUID string
	if err := tx.QueryRow("SELECT scanner_uuid FROM scanner_identity WHERE id = 1").Scan(&oldUUID); err != nil {
		return ScannerIdentity{}, fmt.Errorf("read current scanner UUID: %w", err)
	}
	newUUID := uuid.NewString()
	if _, err := tx.Exec(`UPDATE scanner_identity
		SET scanner_uuid = ?, previous_uuid = ?, uuid_changed_at = CURRENT_TIMESTAMP,
			uuid_change_reason = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = 1`, newUUID, oldUUID, reason); err != nil {
		return ScannerIdentity{}, fmt.Errorf("replace scanner UUID: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return ScannerIdentity{}, fmt.Errorf("commit scanner UUID replacement: %w", err)
	}
	return getScannerIdentity(db)
}

func renameScanner(db *sql.DB, name string) (ScannerIdentity, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return ScannerIdentity{}, errors.New("scanner name cannot be empty")
	}
	if len(name) > 128 {
		return ScannerIdentity{}, errors.New("scanner name cannot exceed 128 bytes")
	}
	result, err := db.Exec(`UPDATE scanner_identity
		SET scanner_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1`, name)
	if err != nil {
		return ScannerIdentity{}, fmt.Errorf("rename scanner: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return ScannerIdentity{}, fmt.Errorf("inspect scanner rename: %w", err)
	}
	if rows != 1 {
		return ScannerIdentity{}, errors.New("scanner identity row is missing")
	}
	return getScannerIdentity(db)
}

func migrateSchema(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	defer tx.Rollback()

	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version > currentSchemaVersion {
		return fmt.Errorf(
			"database schema version %d is newer than supported version %d",
			version,
			currentSchemaVersion,
		)
	}

	if version < 1 {
		log.Printf("Migrating unversioned database schema to version %d", currentSchemaVersion)
		if err := migrateToVersion1(tx); err != nil {
			return fmt.Errorf("migrate schema from version %d to 1: %w", version, err)
		}
		if _, err := tx.Exec("PRAGMA user_version = 1"); err != nil {
			return fmt.Errorf("record schema version 1: %w", err)
		}
		version = 1
	}

	if version < 2 {
		log.Println("Migrating database schema from version 1 to 2")
		if err := migrateToVersion2(tx); err != nil {
			return fmt.Errorf("migrate schema from version 1 to 2: %w", err)
		}
		if _, err := tx.Exec("PRAGMA user_version = 2"); err != nil {
			return fmt.Errorf("record schema version 2: %w", err)
		}
		version = 2
	}

	if version < 3 {
		log.Println("Migrating database schema from version 2 to 3")
		if err := migrateToVersion3(tx); err != nil {
			return fmt.Errorf("migrate schema from version 2 to 3: %w", err)
		}
		if _, err := tx.Exec("PRAGMA user_version = 3"); err != nil {
			return fmt.Errorf("record schema version 3: %w", err)
		}
		version = 3
	}

	if version < 4 {
		log.Println("Migrating database schema from version 3 to 4")
		if err := migrateToVersion4(tx); err != nil {
			return fmt.Errorf("migrate schema from version 3 to 4: %w", err)
		}
		if _, err := tx.Exec("PRAGMA user_version = 4"); err != nil {
			return fmt.Errorf("record schema version 4: %w", err)
		}
		version = 4
	}

	if version < 5 {
		log.Println("Migrating database schema from version 4 to 5")
		if err := migrateToVersion5(tx); err != nil {
			return fmt.Errorf("migrate schema from version 4 to 5: %w", err)
		}
		if _, err := tx.Exec("PRAGMA user_version = 5"); err != nil {
			return fmt.Errorf("record schema version 5: %w", err)
		}
		version = 5
	}

	if version < 6 {
		log.Println("Migrating database schema from version 5 to 6")
		if err := migrateToVersion6(tx); err != nil {
			return fmt.Errorf("migrate schema from version 5 to 6: %w", err)
		}
		if _, err := tx.Exec("PRAGMA user_version = 6"); err != nil {
			return fmt.Errorf("record schema version 6: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit schema migration: %w", err)
	}
	log.Printf("Database schema is at version %d", currentSchemaVersion)
	return nil
}

func initDB(dbPath string) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)", dbPath)
	log.Printf("DEBUG: Opening SQLite connection (DSN: %s)", dsn)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	log.Println("DEBUG: SQLite connection opened successfully")

	if err := migrateSchema(db); err != nil {
		db.Close()
		return nil, err
	}
	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode = WAL").Scan(&journalMode); err != nil {
		db.Close()
		return nil, fmt.Errorf("enable WAL journal mode: %w", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		db.Close()
		return nil, fmt.Errorf("enable WAL journal mode: SQLite selected %q", journalMode)
	}

	return db, nil
}

func openReadOnlyDB(dbPath string) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database read-only: %w", err)
	}
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		db.Close()
		return nil, fmt.Errorf("read schema version: %w", err)
	}
	if version > currentSchemaVersion {
		db.Close()
		return nil, fmt.Errorf(
			"database schema version %d is newer than supported version %d",
			version,
			currentSchemaVersion,
		)
	}
	return db, nil
}
