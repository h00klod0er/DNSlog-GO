package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	_ "github.com/glebarez/go-sqlite"
	"github.com/lanyi1998/DNSlog-GO/internal/model"
)

var DB *sql.DB
var listDB *sql.DB

// List scans may traverse millions of rows. Keep them off the DNS writer.
func listConnection() *sql.DB {
	if listDB != nil {
		return listDB
	}
	return DB
}

type DnsRecord struct {
	ID         int    `json:"id"`
	QueryName  string `json:"query_name"`
	QueryType  string `json:"query_type"`
	ClientIP   string `json:"client_ip"`
	IPLocation string `json:"ip_location"`
	UserToken  string `json:"user_token"`
	CreatedAt  int64  `json:"created_at"`
}

type DomainConfig struct {
	ID        int    `json:"id"`
	Domain    string `json:"domain"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

type RecordConfig struct {
	ID          int    `json:"id"`
	Domain      string `json:"domain"` // 关联的域名
	Subdomain   string `json:"subdomain"`
	RecordType  string `json:"record_type"`
	RecordValue string `json:"record_value"`
	TTL         int    `json:"ttl"`
	IsDefault   bool   `json:"is_default"` // 是否为默认配置
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// 默认解析配置结构体
type DefaultResolutionConfig struct {
	ID          int    `json:"id"`
	Domain      string `json:"domain"`       // 关联的域名，空表示全局默认
	RecordType  string `json:"record_type"`  // 默认记录类型
	RecordValue string `json:"record_value"` // 默认记录值 (如127.0.0.1)
	TTL         int    `json:"ttl"`          // 默认TTL
	Enabled     bool   `json:"enabled"`      // 是否启用
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// SSRF记录结构
type SSRFRecord struct {
	ID         int    `json:"id"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	Headers    string `json:"headers"`
	Body       string `json:"body"`
	ClientIP   string `json:"client_ip"`
	IPLocation string `json:"ip_location"`
	UserToken  string `json:"user_token"`
	CreatedAt  int64  `json:"created_at"`
}

// RMI记录结构
type RMIRecord struct {
	ID         int    `json:"id"`
	Path       string `json:"path"`
	ClientIP   string `json:"client_ip"`
	IPLocation string `json:"ip_location"`
	UserToken  string `json:"user_token"`
	CreatedAt  int64  `json:"created_at"`
}

// LDAP记录结构
type LDAPRecord struct {
	ID         int    `json:"id"`
	BaseObject string `json:"base_object"`
	Filter     string `json:"filter"`
	Attributes string `json:"attributes"`
	ClientIP   string `json:"client_ip"`
	IPLocation string `json:"ip_location"`
	UserToken  string `json:"user_token"`
	CreatedAt  int64  `json:"created_at"`
}

// 多协议配置结构
type MultiProtocolConfig struct {
	ID        int   `json:"id"`
	Enable    bool  `json:"enable"`
	SSRFPort  int   `json:"ssrf_port"`
	RMIPort   int   `json:"rmi_port"`
	LDAPPort  int   `json:"ldap_port"`
	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
}

func InitDatabase() error {
	var err error
	DB, err = openDatabase("./dnslog.db")
	if err != nil {
		return err
	}

	if err = createTables(); err != nil {
		_ = DB.Close()
		return fmt.Errorf("failed to create tables: %v", err)
	}

	listDB, err = sql.Open("sqlite", "file:dnslog.db?mode=ro&_pragma=busy_timeout(5000)")
	if err == nil {
		listDB.SetMaxOpenConns(1)
		err = listDB.Ping()
	}
	if err != nil {
		if listDB != nil {
			_ = listDB.Close()
		}
		_ = DB.Close()
		return fmt.Errorf("open DNS history reader: %w", err)
	}
	log.Println("Database initialized successfully")
	return nil
}

func openDatabase(path string) (*sql.DB, error) {
	// SQLite has one writer. Serialize application access instead of letting
	// independent pooled writers fail with SQLITE_BUSY. Keep these pragmas in
	// the DSN so replacement connections receive the same settings.
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}
	return db, nil
}

func createTables() error {
	// DNS记录表
	dnsRecordsTable := `
	CREATE TABLE IF NOT EXISTS dns_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		query_name TEXT NOT NULL,
		query_type TEXT NOT NULL,
		client_ip TEXT NOT NULL,
		ip_location TEXT,
		user_token TEXT,
		created_at INTEGER NOT NULL
	);`

	// 域名配置表
	domainConfigTable := `
	CREATE TABLE IF NOT EXISTS domain_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain TEXT UNIQUE NOT NULL,
		enabled BOOLEAN NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);`

	// 记录配置表（A记录、TXT记录等）
	recordConfigTable := `
	CREATE TABLE IF NOT EXISTS record_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain TEXT,
		subdomain TEXT NOT NULL,
		record_type TEXT NOT NULL,
		record_value TEXT NOT NULL,
		ttl INTEGER NOT NULL DEFAULT 300,
		is_default BOOLEAN NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE(domain, subdomain, record_type)
	);`

	// 默认解析配置表
	defaultResolutionConfigTable := `
	CREATE TABLE IF NOT EXISTS default_resolution_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain TEXT,
		record_type TEXT NOT NULL,
		record_value TEXT NOT NULL,
		ttl INTEGER NOT NULL DEFAULT 300,
		enabled BOOLEAN NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE(domain, record_type)
	);`

	// 通知配置表
	notificationConfigTable := `
	CREATE TABLE IF NOT EXISTS notification_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		type TEXT NOT NULL,
		webhook_url TEXT NOT NULL,
		secret TEXT,
		enabled BOOLEAN NOT NULL DEFAULT 1,
		check_interval INTEGER NOT NULL DEFAULT 5,
		selected_domains TEXT NOT NULL DEFAULT '[]',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);`

	// SSRF记录表
	ssrfRecordsTable := `
	CREATE TABLE IF NOT EXISTS ssrf_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		method TEXT NOT NULL,
		url TEXT NOT NULL,
		headers TEXT,
		body TEXT,
		client_ip TEXT NOT NULL,
		ip_location TEXT,
		user_token TEXT,
		created_at INTEGER NOT NULL
	);`

	// RMI记录表
	rmiRecordsTable := `
	CREATE TABLE IF NOT EXISTS rmi_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		path TEXT NOT NULL,
		client_ip TEXT NOT NULL,
		ip_location TEXT,
		user_token TEXT,
		created_at INTEGER NOT NULL
	);`

	// LDAP记录表
	ldapRecordsTable := `
	CREATE TABLE IF NOT EXISTS ldap_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		base_object TEXT NOT NULL,
		filter TEXT,
		attributes TEXT,
		client_ip TEXT NOT NULL,
		ip_location TEXT,
		user_token TEXT,
		created_at INTEGER NOT NULL
	);`

	// 多协议配置表
	multiProtocolConfigTable := `
	CREATE TABLE IF NOT EXISTS multi_protocol_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		enable BOOLEAN NOT NULL DEFAULT 0,
		ssrf_port INTEGER NOT NULL,
		rmi_port INTEGER NOT NULL,
		ldap_port INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);`

	tables := []string{dnsRecordsTable, domainConfigTable, recordConfigTable, defaultResolutionConfigTable, notificationConfigTable, ssrfRecordsTable, rmiRecordsTable, ldapRecordsTable, multiProtocolConfigTable}

	for _, table := range tables {
		if _, err := DB.Exec(table); err != nil {
			return fmt.Errorf("failed to create table: %v", err)
		}
	}

	if err := RunMigrations(DB); err != nil {
		return fmt.Errorf("failed to migrate database: %w", err)
	}

	return nil
}

type schemaMigration struct {
	Version int
	Name    string
	Up      func(*sql.Tx) error
}

var schemaMigrations = []schemaMigration{
	{Version: 1, Name: "notification_check_interval", Up: migrateNotificationCheckInterval},
	{Version: 2, Name: "notification_selected_domains", Up: migrateNotificationSelectedDomains},
	{Version: 3, Name: "api_keys", Up: migrateAPIKeys},
	{Version: 4, Name: "dns_record_query_indexes", Up: migrateDNSRecordQueryIndexes},
	{Version: 5, Name: "dns_zone_counts", Up: migrateZoneCounts},
}

// RunMigrations 对旧版数据库执行可重复、事务化的增量迁移。
// 每个版本只有在事务提交后才会写入版本记录，失败时不会留下半迁移状态。
func RunMigrations(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	applied := make(map[int]bool)
	rows, err := db.Query("SELECT version FROM schema_migrations")
	if err != nil {
		return fmt.Errorf("read schema migrations: %w", err)
	}
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			rows.Close()
			return err
		}
		applied[version] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, migration := range schemaMigrations {
		if applied[migration.Version] {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", migration.Version, err)
		}
		if err := migration.Up(tx); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d (%s): %w", migration.Version, migration.Name, err)
		}
		if _, err := tx.Exec("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)", migration.Version, migration.Name, time.Now().Unix()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", migration.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", migration.Version, err)
		}
		log.Printf("Applied database migration %d: %s", migration.Version, migration.Name)
	}
	return nil
}

func migrateNotificationCheckInterval(tx *sql.Tx) error {
	exists, err := columnExists(tx, "notification_configs", "check_interval")
	if err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec("ALTER TABLE notification_configs ADD COLUMN check_interval INTEGER NOT NULL DEFAULT 5"); err != nil {
			return err
		}
	}
	_, err = tx.Exec("UPDATE notification_configs SET check_interval = 5 WHERE check_interval IS NULL OR check_interval <= 0")
	return err
}

func migrateNotificationSelectedDomains(tx *sql.Tx) error {
	exists, err := columnExists(tx, "notification_configs", "selected_domains")
	if err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec("ALTER TABLE notification_configs ADD COLUMN selected_domains TEXT NOT NULL DEFAULT '[]'"); err != nil {
			return err
		}
	}
	_, err = tx.Exec("UPDATE notification_configs SET selected_domains = '[]' WHERE selected_domains IS NULL OR TRIM(selected_domains) = '' OR LOWER(TRIM(selected_domains)) = 'null'")
	return err
}

func migrateAPIKeys(tx *sql.Tx) error {
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS api_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		key_prefix TEXT NOT NULL,
		key_hash TEXT NOT NULL UNIQUE,
		enabled BOOLEAN NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		last_used_at INTEGER NOT NULL DEFAULT 0
	)`)
	return err
}

func migrateZoneCounts(tx *sql.Tx) error {
	if _, err := tx.Exec("CREATE TABLE dns_zone_counts (zone TEXT PRIMARY KEY, total INTEGER NOT NULL)"); err != nil {
		return err
	}
	for _, change := range []struct{ event, row, delta string }{
		{"INSERT", "NEW", "+1"}, {"DELETE", "OLD", "-1"}, {"UPDATE OF query_name", "OLD", "-1"}, {"UPDATE OF query_name", "NEW", "+1"},
	} {
		name := "LOWER(RTRIM(" + change.row + ".query_name, '.'))"
		id := strings.ToLower(strings.Fields(change.event)[0] + "_" + change.row)
		_, err := tx.Exec("CREATE TRIGGER dns_zone_count_" + id + " AFTER " + change.event + " ON dns_records BEGIN UPDATE dns_zone_counts SET total = total " + change.delta + " WHERE " + name + " = zone OR " + name + " GLOB ('*.' || zone); END")
		if err != nil {
			return err
		}
	}
	return nil
}

func dnsHistoryCount(ctx context.Context, conn *sql.DB, zone, where string, args []interface{}) (int64, error) {
	var total int64
	if zone != "" {
		err := conn.QueryRowContext(ctx, "SELECT total FROM dns_zone_counts WHERE zone=?", zone).Scan(&total)
		if err != sql.ErrNoRows {
			return total, err
		}
	}
	err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM dns_records "+where, args...).Scan(&total)
	return total, err
}

func migrateDNSRecordQueryIndexes(tx *sql.Tx) error {
	for _, statement := range []string{
		`CREATE INDEX IF NOT EXISTS idx_dns_records_name_created ON dns_records (LOWER(RTRIM(query_name, '.')), created_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_dns_records_created ON dns_records (created_at DESC, id DESC)`,
	} {
		if _, err := tx.Exec(statement); err != nil {
			return err
		}
	}
	return nil
}

func columnExists(tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, dataType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// DNS记录相关操作
func InsertDnsRecord(record DnsRecord) error {
	query := `INSERT INTO dns_records (query_name, query_type, client_ip, ip_location, user_token, created_at) 
			  VALUES (?, ?, ?, ?, ?, ?)`
	_, err := DB.Exec(query, record.QueryName, record.QueryType, record.ClientIP, record.IPLocation, record.UserToken, record.CreatedAt)
	return err
}

func GetAllDnsRecords() ([]DnsRecord, error) {
	query := `SELECT id, query_name, query_type, client_ip, ip_location, user_token, created_at 
			  FROM dns_records ORDER BY created_at DESC LIMIT 1000`
	rows, err := DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []DnsRecord
	for rows.Next() {
		var record DnsRecord
		err := rows.Scan(&record.ID, &record.QueryName, &record.QueryType, &record.ClientIP,
			&record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// 分页查询结构体
type PaginationResult struct {
	Items      interface{}    `json:"items"`
	Pagination PaginationMeta `json:"pagination"`
}

type PaginationMeta struct {
	Page        int   `json:"page"`
	PageSize    int   `json:"page_size"`
	Total       int64 `json:"total"`
	TotalPages  int   `json:"total_pages"`
	From        int64 `json:"from"`
	To          int64 `json:"to"`
	HasPrevious bool  `json:"has_previous"`
	HasNext     bool  `json:"has_next"`
}

func newPaginationMeta(page, pageSize int, total int64) PaginationMeta {
	totalPages := int((total + int64(pageSize) - 1) / int64(pageSize))
	if totalPages > 0 && page > totalPages {
		page = totalPages
	}

	var from, to int64
	if total > 0 {
		from = int64((page-1)*pageSize + 1)
		to = min(int64(page*pageSize), total)
	}

	return PaginationMeta{
		Page:        page,
		PageSize:    pageSize,
		Total:       total,
		TotalPages:  totalPages,
		From:        from,
		To:          to,
		HasPrevious: page > 1,
		HasNext:     page < totalPages,
	}
}

// GetDnsRecordsWithPagination 分页获取DNS记录
func GetDnsRecordsWithPagination(ctx context.Context, page, pageSize int, domain string) (*PaginationResult, error) {
	// 构建查询条件
	var whereClause string
	var args []interface{}
	if domain != "" {
		domain = strings.Trim(strings.ToLower(domain), ".")
		whereClause, args = dnsZoneFilter(domain)
	}

	// 获取总数
	total, err := dnsHistoryCount(ctx, listConnection(), domain, whereClause, args)
	if err != nil {
		return nil, err
	}

	meta := newPaginationMeta(page, pageSize, total)
	offset := (meta.Page - 1) * pageSize

	// 获取分页数据；ID作为第二排序键，保证相同时间戳下翻页稳定。
	dataQuery := `SELECT id, query_name, query_type, client_ip, ip_location, user_token, created_at 
				  FROM dns_records ` + whereClause + ` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, pageSize, offset)

	rows, err := listConnection().QueryContext(ctx, dataQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	records := make([]DnsRecord, 0, pageSize)
	for rows.Next() {
		var record DnsRecord
		err := rows.Scan(&record.ID, &record.QueryName, &record.QueryType, &record.ClientIP,
			&record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &PaginationResult{
		Items:      records,
		Pagination: meta,
	}, nil
}

// GetSSRFRecordsWithPagination 分页获取SSRF记录
func GetSSRFRecordsWithPagination(page, pageSize int) (*PaginationResult, error) {
	// 获取总数
	var total int64
	err := DB.QueryRow("SELECT COUNT(*) FROM ssrf_records").Scan(&total)
	if err != nil {
		return nil, err
	}

	meta := newPaginationMeta(page, pageSize, total)
	offset := (meta.Page - 1) * pageSize

	// 获取分页数据
	query := `SELECT id, method, url, headers, body, client_ip, ip_location, user_token, created_at 
			  FROM ssrf_records ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	rows, err := DB.Query(query, pageSize, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	records := make([]SSRFRecord, 0, pageSize)
	for rows.Next() {
		var record SSRFRecord
		err := rows.Scan(&record.ID, &record.Method, &record.URL, &record.Headers, &record.Body,
			&record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &PaginationResult{
		Items:      records,
		Pagination: meta,
	}, nil
}

// GetRMIRecordsWithPagination 分页获取RMI记录
func GetRMIRecordsWithPagination(page, pageSize int) (*PaginationResult, error) {
	// 获取总数
	var total int64
	err := DB.QueryRow("SELECT COUNT(*) FROM rmi_records").Scan(&total)
	if err != nil {
		return nil, err
	}

	meta := newPaginationMeta(page, pageSize, total)
	offset := (meta.Page - 1) * pageSize

	// 获取分页数据
	query := `SELECT id, path, client_ip, ip_location, user_token, created_at 
			  FROM rmi_records ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	rows, err := DB.Query(query, pageSize, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	records := make([]RMIRecord, 0, pageSize)
	for rows.Next() {
		var record RMIRecord
		err := rows.Scan(&record.ID, &record.Path, &record.ClientIP, &record.IPLocation,
			&record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &PaginationResult{
		Items:      records,
		Pagination: meta,
	}, nil
}

// GetLDAPRecordsWithPagination 分页获取LDAP记录
func GetLDAPRecordsWithPagination(page, pageSize int) (*PaginationResult, error) {
	// 获取总数
	var total int64
	err := DB.QueryRow("SELECT COUNT(*) FROM ldap_records").Scan(&total)
	if err != nil {
		return nil, err
	}

	meta := newPaginationMeta(page, pageSize, total)
	offset := (meta.Page - 1) * pageSize

	// 获取分页数据
	query := `SELECT id, base_object, filter, attributes, client_ip, ip_location, user_token, created_at 
			  FROM ldap_records ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	rows, err := DB.Query(query, pageSize, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	records := make([]LDAPRecord, 0, pageSize)
	for rows.Next() {
		var record LDAPRecord
		err := rows.Scan(&record.ID, &record.BaseObject, &record.Filter, &record.Attributes,
			&record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &PaginationResult{
		Items:      records,
		Pagination: meta,
	}, nil
}

// 多协议配置相关操作
func GetMultiProtocolConfig() (*MultiProtocolConfig, error) {
	query := `SELECT id, enable, ssrf_port, rmi_port, ldap_port, created_at, updated_at 
			  FROM multi_protocol_configs ORDER BY id DESC LIMIT 1`

	var config MultiProtocolConfig
	err := DB.QueryRow(query).Scan(&config.ID, &config.Enable, &config.SSRFPort,
		&config.RMIPort, &config.LDAPPort, &config.CreatedAt, &config.UpdatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil // 没有配置记录
		}
		return nil, err
	}
	return &config, nil
}

func SaveMultiProtocolConfig(config MultiProtocolConfig) error {
	now := time.Now().Unix()

	// 检查是否已存在配置
	existingConfig, err := GetMultiProtocolConfig()
	if err != nil {
		return err
	}

	if existingConfig == nil {
		// 插入新配置
		query := `INSERT INTO multi_protocol_configs (enable, ssrf_port, rmi_port, ldap_port, created_at, updated_at) 
				  VALUES (?, ?, ?, ?, ?, ?)`
		_, err = DB.Exec(query, config.Enable, config.SSRFPort, config.RMIPort, config.LDAPPort, now, now)
	} else {
		// 更新现有配置
		query := `UPDATE multi_protocol_configs SET enable = ?, ssrf_port = ?, rmi_port = ?, ldap_port = ?, updated_at = ? 
				  WHERE id = ?`
		_, err = DB.Exec(query, config.Enable, config.SSRFPort, config.RMIPort, config.LDAPPort, now, existingConfig.ID)
	}

	return err
}

func DeleteMultiProtocolConfig() error {
	query := `DELETE FROM multi_protocol_configs`
	_, err := DB.Exec(query)
	return err
}

// 默认解析配置相关操作
func GetDefaultResolutionConfigs() ([]DefaultResolutionConfig, error) {
	query := `SELECT id, domain, record_type, record_value, ttl, enabled, created_at, updated_at 
			  FROM default_resolution_configs ORDER BY created_at DESC`
	rows, err := DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var configs []DefaultResolutionConfig
	for rows.Next() {
		var config DefaultResolutionConfig
		err := rows.Scan(&config.ID, &config.Domain, &config.RecordType, &config.RecordValue,
			&config.TTL, &config.Enabled, &config.CreatedAt, &config.UpdatedAt)
		if err != nil {
			return nil, err
		}
		configs = append(configs, config)
	}
	return configs, nil
}

func InsertDefaultResolutionConfig(config DefaultResolutionConfig) error {
	query := `INSERT INTO default_resolution_configs (domain, record_type, record_value, ttl, enabled, created_at, updated_at) 
			  VALUES (?, ?, ?, ?, ?, ?, ?)`
	now := time.Now().Unix()
	_, err := DB.Exec(query, config.Domain, config.RecordType, config.RecordValue, config.TTL, config.Enabled, now, now)
	return err
}

func UpdateDefaultResolutionConfig(id int, config DefaultResolutionConfig) error {
	query := `UPDATE default_resolution_configs SET domain = ?, record_type = ?, record_value = ?, ttl = ?, enabled = ?, updated_at = ? 
			  WHERE id = ?`
	_, err := DB.Exec(query, config.Domain, config.RecordType, config.RecordValue, config.TTL, config.Enabled, time.Now().Unix(), id)
	return err
}

func DeleteDefaultResolutionConfig(id int) error {
	query := `DELETE FROM default_resolution_configs WHERE id = ?`
	_, err := DB.Exec(query, id)
	return err
}

func GetDefaultResolutionForDomain(domain string) (*DefaultResolutionConfig, error) {
	// 先查找特定域名的默认配置
	query := `SELECT id, domain, record_type, record_value, ttl, enabled, created_at, updated_at 
			  FROM default_resolution_configs WHERE domain = ? AND enabled = 1 LIMIT 1`
	row := DB.QueryRow(query, domain)

	var config DefaultResolutionConfig
	err := row.Scan(&config.ID, &config.Domain, &config.RecordType, &config.RecordValue,
		&config.TTL, &config.Enabled, &config.CreatedAt, &config.UpdatedAt)
	if err == nil {
		return &config, nil
	}

	// 如果没有找到特定域名的配置，查找全局默认配置
	query = `SELECT id, domain, record_type, record_value, ttl, enabled, created_at, updated_at 
			 FROM default_resolution_configs WHERE domain = '' AND enabled = 1 LIMIT 1`
	row = DB.QueryRow(query)

	err = row.Scan(&config.ID, &config.Domain, &config.RecordType, &config.RecordValue,
		&config.TTL, &config.Enabled, &config.CreatedAt, &config.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &config, nil
}

// SSRF记录相关操作
func InsertSSRFRecord(record SSRFRecord) error {
	query := `INSERT INTO ssrf_records (method, url, headers, body, client_ip, ip_location, user_token, created_at) 
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := DB.Exec(query, record.Method, record.URL, record.Headers, record.Body, record.ClientIP, record.IPLocation, record.UserToken, record.CreatedAt)
	return err
}

func GetAllSSRFRecords() ([]SSRFRecord, error) {
	query := `SELECT id, method, url, headers, body, client_ip, ip_location, user_token, created_at 
			  FROM ssrf_records ORDER BY created_at DESC LIMIT 1000`
	rows, err := DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []SSRFRecord
	for rows.Next() {
		var record SSRFRecord
		err := rows.Scan(&record.ID, &record.Method, &record.URL, &record.Headers, &record.Body,
			&record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func ClearAllSSRFRecords() error {
	query := `DELETE FROM ssrf_records`
	_, err := DB.Exec(query)
	return err
}

// RMI记录相关操作
func InsertRMIRecord(record RMIRecord) error {
	query := `INSERT INTO rmi_records (path, client_ip, ip_location, user_token, created_at) 
			  VALUES (?, ?, ?, ?, ?)`
	_, err := DB.Exec(query, record.Path, record.ClientIP, record.IPLocation, record.UserToken, record.CreatedAt)
	return err
}

func GetAllRMIRecords() ([]RMIRecord, error) {
	query := `SELECT id, path, client_ip, ip_location, user_token, created_at 
			  FROM rmi_records ORDER BY created_at DESC LIMIT 1000`
	rows, err := DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []RMIRecord
	for rows.Next() {
		var record RMIRecord
		err := rows.Scan(&record.ID, &record.Path, &record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func ClearAllRMIRecords() error {
	query := `DELETE FROM rmi_records`
	_, err := DB.Exec(query)
	return err
}

// LDAP记录相关操作
func InsertLDAPRecord(record LDAPRecord) error {
	query := `INSERT INTO ldap_records (base_object, filter, attributes, client_ip, ip_location, user_token, created_at) 
			  VALUES (?, ?, ?, ?, ?, ?, ?)`
	_, err := DB.Exec(query, record.BaseObject, record.Filter, record.Attributes, record.ClientIP, record.IPLocation, record.UserToken, record.CreatedAt)
	return err
}

func GetAllLDAPRecords() ([]LDAPRecord, error) {
	query := `SELECT id, base_object, filter, attributes, client_ip, ip_location, user_token, created_at 
			  FROM ldap_records ORDER BY created_at DESC LIMIT 1000`
	rows, err := DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []LDAPRecord
	for rows.Next() {
		var record LDAPRecord
		err := rows.Scan(&record.ID, &record.BaseObject, &record.Filter, &record.Attributes,
			&record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func ClearAllLDAPRecords() error {
	query := `DELETE FROM ldap_records`
	_, err := DB.Exec(query)
	return err
}

// GetDnsRecordsBySubdomain 根据子域名查询DNS记录
func GetDnsRecordsBySubdomain(ctx context.Context, subdomain string) ([]DnsRecord, error) {
	query := `SELECT id, query_name, query_type, client_ip, ip_location, user_token, created_at 
			  FROM dns_records WHERE query_name LIKE ? ORDER BY created_at DESC LIMIT 1000`

	// 构建查询模式，支持通配符查询
	searchPattern := "%" + subdomain + "%"

	rows, err := listConnection().QueryContext(ctx, query, searchPattern)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []DnsRecord
	for rows.Next() {
		var record DnsRecord
		err := rows.Scan(&record.ID, &record.QueryName, &record.QueryType, &record.ClientIP,
			&record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func ClearAllDnsRecords() error {
	query := `DELETE FROM dns_records`
	_, err := DB.Exec(query)
	return err
}

// 域名配置相关操作
func InsertDomainConfig(domain string) error {
	query := `INSERT INTO domain_configs (domain, enabled, created_at, updated_at) VALUES (?, ?, ?, ?)`
	now := time.Now().Unix()
	_, err := DB.Exec(query, domain, true, now, now)
	return err
}

func GetDomains() ([]DomainConfig, error) {
	query := `SELECT id, domain, enabled, created_at, updated_at FROM domain_configs ORDER BY created_at DESC`
	rows, err := DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var domains []DomainConfig
	for rows.Next() {
		var domain DomainConfig
		err := rows.Scan(&domain.ID, &domain.Domain, &domain.Enabled, &domain.CreatedAt, &domain.UpdatedAt)
		if err != nil {
			return nil, err
		}
		domains = append(domains, domain)
	}
	return domains, nil
}

func UpdateDomainStatus(id int, enabled bool) error {
	query := `UPDATE domain_configs SET enabled = ?, updated_at = ? WHERE id = ?`
	_, err := DB.Exec(query, enabled, time.Now().Unix(), id)
	return err
}

// GetEnabledDomains 获取所有启用的域名
func GetEnabledDomains() ([]string, error) {
	query := `SELECT domain FROM domain_configs WHERE enabled = 1 ORDER BY created_at ASC`
	rows, err := DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var domains []string
	for rows.Next() {
		var domain string
		err := rows.Scan(&domain)
		if err != nil {
			return nil, err
		}
		domains = append(domains, domain)
	}
	return domains, nil
}

// IsValidDomain 检查域名是否在启用的域名列表中
func IsValidDomain(queryDomain string) bool {
	queryDomain = strings.Trim(strings.ToLower(strings.TrimSpace(queryDomain)), ".")
	domains, err := GetEnabledDomains()
	if err != nil {
		return false
	}

	for _, domain := range domains {
		domain = strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
		if domain != "" && (queryDomain == domain || strings.HasSuffix(queryDomain, "."+domain)) {
			return true
		}
	}
	return false
}

// HasAnyDomains 检查数据库中是否有任何域名配置
func HasAnyDomains() (bool, error) {
	query := `SELECT COUNT(*) FROM domain_configs`
	var count int
	err := DB.QueryRow(query).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// DeleteDomainConfig 删除域名配置
func DeleteDomainConfig(id int) error {
	query := `DELETE FROM domain_configs WHERE id = ?`
	_, err := DB.Exec(query, id)
	return err
}

// 记录配置相关操作
func GetRecordConfigs() ([]RecordConfig, error) {
	query := `SELECT id, domain, subdomain, record_type, record_value, ttl, is_default, created_at, updated_at 
			  FROM record_configs ORDER BY created_at DESC`
	rows, err := DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []RecordConfig
	for rows.Next() {
		var record RecordConfig
		err := rows.Scan(&record.ID, &record.Domain, &record.Subdomain, &record.RecordType, &record.RecordValue,
			&record.TTL, &record.IsDefault, &record.CreatedAt, &record.UpdatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func InsertRecordConfig(record RecordConfig) error {
	query := `INSERT INTO record_configs (domain, subdomain, record_type, record_value, ttl, is_default, created_at, updated_at) 
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	now := time.Now().Unix()
	_, err := DB.Exec(query, record.Domain, record.Subdomain, record.RecordType, record.RecordValue, record.TTL, record.IsDefault, now, now)
	return err
}

func UpdateRecordConfig(id int, record RecordConfig) error {
	query := `UPDATE record_configs SET domain = ?, subdomain = ?, record_type = ?, record_value = ?, ttl = ?, is_default = ?, updated_at = ? 
			  WHERE id = ?`
	_, err := DB.Exec(query, record.Domain, record.Subdomain, record.RecordType, record.RecordValue, record.TTL, record.IsDefault, time.Now().Unix(), id)
	return err
}

func DeleteRecordConfig(id int) error {
	query := `DELETE FROM record_configs WHERE id = ?`
	_, err := DB.Exec(query, id)
	return err
}

func GetRecordConfigByID(id int) (*RecordConfig, error) {
	query := `SELECT id, domain, subdomain, record_type, record_value, ttl, is_default, created_at, updated_at 
			  FROM record_configs WHERE id = ?`
	row := DB.QueryRow(query, id)

	var record RecordConfig
	err := row.Scan(&record.ID, &record.Domain, &record.Subdomain, &record.RecordType, &record.RecordValue,
		&record.TTL, &record.IsDefault, &record.CreatedAt, &record.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &record, nil
}

// 通知配置相关函数
func GetNotificationConfigs() ([]model.NotificationConfig, error) {
	rows, err := DB.Query("SELECT id, name, type, webhook_url, secret, enabled, check_interval, selected_domains, created_at, updated_at FROM notification_configs ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var configs []model.NotificationConfig
	for rows.Next() {
		var config model.NotificationConfig
		var selectedDomainsJSON string
		err := rows.Scan(&config.ID, &config.Name, &config.Type, &config.WebhookURL, &config.Secret, &config.Enabled, &config.CheckInterval, &selectedDomainsJSON, &config.CreatedAt, &config.UpdatedAt)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(selectedDomainsJSON), &config.SelectedDomains); err != nil {
			return nil, fmt.Errorf("invalid selected_domains for notification %d: %w", config.ID, err)
		}
		if config.SelectedDomains == nil {
			config.SelectedDomains = []string{}
		}
		configs = append(configs, config)
	}
	return configs, nil
}

func InsertNotificationConfig(config model.NotificationConfig) error {
	now := time.Now().Unix()
	// 如果没有设置检查间隔，默认为5秒
	if config.CheckInterval <= 0 {
		config.CheckInterval = 5
	}
	selectedDomainsJSON, err := json.Marshal(config.SelectedDomains)
	if err != nil {
		return err
	}
	_, err = DB.Exec("INSERT INTO notification_configs (name, type, webhook_url, secret, enabled, check_interval, selected_domains, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		config.Name, config.Type, config.WebhookURL, config.Secret, config.Enabled, config.CheckInterval, string(selectedDomainsJSON), now, now)
	return err
}

func UpdateNotificationConfig(id int, config model.NotificationConfig) error {
	now := time.Now().Unix()
	// 如果没有设置检查间隔，默认为5秒
	if config.CheckInterval <= 0 {
		config.CheckInterval = 5
	}
	selectedDomainsJSON, err := json.Marshal(config.SelectedDomains)
	if err != nil {
		return err
	}
	_, err = DB.Exec("UPDATE notification_configs SET name = ?, type = ?, webhook_url = ?, secret = ?, enabled = ?, check_interval = ?, selected_domains = ?, updated_at = ? WHERE id = ?",
		config.Name, config.Type, config.WebhookURL, config.Secret, config.Enabled, config.CheckInterval, string(selectedDomainsJSON), now, id)
	return err
}

func DeleteNotificationConfig(id int) error {
	_, err := DB.Exec("DELETE FROM notification_configs WHERE id = ?", id)
	return err
}

func GetEnabledNotificationConfigs() ([]model.NotificationConfig, error) {
	rows, err := DB.Query("SELECT id, name, type, webhook_url, secret, enabled, check_interval, selected_domains, created_at, updated_at FROM notification_configs WHERE enabled = 1")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var configs []model.NotificationConfig
	for rows.Next() {
		var config model.NotificationConfig
		var selectedDomainsJSON string
		err := rows.Scan(&config.ID, &config.Name, &config.Type, &config.WebhookURL, &config.Secret, &config.Enabled, &config.CheckInterval, &selectedDomainsJSON, &config.CreatedAt, &config.UpdatedAt)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(selectedDomainsJSON), &config.SelectedDomains); err != nil {
			return nil, fmt.Errorf("invalid selected_domains for notification %d: %w", config.ID, err)
		}
		if config.SelectedDomains == nil {
			config.SelectedDomains = []string{}
		}
		configs = append(configs, config)
	}
	return configs, nil
}

// GetDnsRecordsAfterTime 获取指定时间之后的DNS记录
func GetDnsRecordsAfterTime(afterTime int64) ([]DnsRecord, error) {
	query := `SELECT id, query_name, query_type, client_ip, ip_location, user_token, created_at 
			  FROM dns_records WHERE created_at > ? ORDER BY created_at ASC`
	rows, err := DB.Query(query, afterTime)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []DnsRecord
	for rows.Next() {
		var record DnsRecord
		err := rows.Scan(&record.ID, &record.QueryName, &record.QueryType, &record.ClientIP,
			&record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// GetSSRFRecordsAfterTime 获取指定时间之后的SSRF记录
func GetSSRFRecordsAfterTime(afterTime int64) ([]SSRFRecord, error) {
	query := `SELECT id, url, client_ip, ip_location, user_token, created_at 
			  FROM ssrf_records WHERE created_at > ? ORDER BY created_at ASC`
	rows, err := DB.Query(query, afterTime)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []SSRFRecord
	for rows.Next() {
		var record SSRFRecord
		err := rows.Scan(&record.ID, &record.URL, &record.ClientIP,
			&record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// GetRMIRecordsAfterTime 获取指定时间之后的RMI记录
func GetRMIRecordsAfterTime(afterTime int64) ([]RMIRecord, error) {
	query := `SELECT id, path, client_ip, ip_location, user_token, created_at 
			  FROM rmi_records WHERE created_at > ? ORDER BY created_at ASC`
	rows, err := DB.Query(query, afterTime)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []RMIRecord
	for rows.Next() {
		var record RMIRecord
		err := rows.Scan(&record.ID, &record.Path, &record.ClientIP,
			&record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// GetLDAPRecordsAfterTime 获取指定时间之后的LDAP记录
func GetLDAPRecordsAfterTime(afterTime int64) ([]LDAPRecord, error) {
	query := `SELECT id, base_object, filter, attributes, client_ip, ip_location, user_token, created_at 
			  FROM ldap_records WHERE created_at > ? ORDER BY created_at ASC`
	rows, err := DB.Query(query, afterTime)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []LDAPRecord
	for rows.Next() {
		var record LDAPRecord
		err := rows.Scan(&record.ID, &record.BaseObject, &record.Filter, &record.Attributes,
			&record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// GetDnsRecordsAfterID 获取指定ID之后的DNS记录
func GetDnsRecordsAfterID(lastID int64) ([]DnsRecord, error) {
	query := `SELECT id, query_name, query_type, client_ip, ip_location, user_token, created_at 
			  FROM dns_records WHERE id > ? ORDER BY id ASC LIMIT 512`
	rows, err := DB.Query(query, lastID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []DnsRecord
	for rows.Next() {
		var record DnsRecord
		err := rows.Scan(&record.ID, &record.QueryName, &record.QueryType, &record.ClientIP,
			&record.IPLocation, &record.UserToken, &record.CreatedAt)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func GetSSRFRecordsAfterID(lastID int64) ([]SSRFRecord, error) {
	rows, err := DB.Query(`SELECT id, method, url, headers, body, client_ip, ip_location, user_token, created_at
		FROM ssrf_records WHERE id > ? ORDER BY id ASC LIMIT 512`, lastID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]SSRFRecord, 0)
	for rows.Next() {
		var record SSRFRecord
		if err := rows.Scan(&record.ID, &record.Method, &record.URL, &record.Headers, &record.Body, &record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func GetRMIRecordsAfterID(lastID int64) ([]RMIRecord, error) {
	rows, err := DB.Query(`SELECT id, path, client_ip, ip_location, user_token, created_at
		FROM rmi_records WHERE id > ? ORDER BY id ASC LIMIT 512`, lastID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]RMIRecord, 0)
	for rows.Next() {
		var record RMIRecord
		if err := rows.Scan(&record.ID, &record.Path, &record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func GetLDAPRecordsAfterID(lastID int64) ([]LDAPRecord, error) {
	rows, err := DB.Query(`SELECT id, base_object, filter, attributes, client_ip, ip_location, user_token, created_at
		FROM ldap_records WHERE id > ? ORDER BY id ASC LIMIT 512`, lastID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]LDAPRecord, 0)
	for rows.Next() {
		var record LDAPRecord
		if err := rows.Scan(&record.ID, &record.BaseObject, &record.Filter, &record.Attributes, &record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

// GetLatestRecordIDs 返回各协议当前最大记录ID，新通知配置从此位置开始监听。
func GetLatestRecordIDs() (dnsID, ssrfID, rmiID, ldapID int64, err error) {
	queries := []struct {
		table string
		dest  *int64
	}{
		{"dns_records", &dnsID},
		{"ssrf_records", &ssrfID},
		{"rmi_records", &rmiID},
		{"ldap_records", &ldapID},
	}
	for _, query := range queries {
		if scanErr := DB.QueryRow("SELECT COALESCE(MAX(id), 0) FROM " + query.table).Scan(query.dest); scanErr != nil {
			return 0, 0, 0, 0, scanErr
		}
	}
	return dnsID, ssrfID, rmiID, ldapID, nil
}
