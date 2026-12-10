package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type APIKey struct {
	ID         int    `json:"id"`
	Name       string `json:"name"`
	KeyPrefix  string `json:"key_prefix"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
}

func InsertAPIKey(name, prefix, hash string) (*APIKey, error) {
	now := time.Now().Unix()
	result, err := DB.Exec(`INSERT INTO api_keys (name, key_prefix, key_hash, enabled, created_at, last_used_at)
		VALUES (?, ?, ?, 1, ?, 0)`, name, prefix, hash, now)
	if err != nil {
		return nil, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &APIKey{ID: int(id), Name: name, KeyPrefix: prefix, Enabled: true, CreatedAt: now}, nil
}

func GetAPIKeys() ([]APIKey, error) {
	rows, err := DB.Query(`SELECT id, name, key_prefix, enabled, created_at, last_used_at
		FROM api_keys ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]APIKey, 0)
	for rows.Next() {
		var key APIKey
		if err := rows.Scan(&key.ID, &key.Name, &key.KeyPrefix, &key.Enabled, &key.CreatedAt, &key.LastUsedAt); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func GetEnabledAPIKeyByHash(hash string) (*APIKey, error) {
	var key APIKey
	err := DB.QueryRow(`SELECT id, name, key_prefix, enabled, created_at, last_used_at
		FROM api_keys WHERE key_hash = ? AND enabled = 1 LIMIT 1`, hash).
		Scan(&key.ID, &key.Name, &key.KeyPrefix, &key.Enabled, &key.CreatedAt, &key.LastUsedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	// The timestamp is informational; avoid a write for every poll in the same second.
	now := time.Now().Unix()
	if key.LastUsedAt < now {
		_, _ = DB.Exec("UPDATE api_keys SET last_used_at = ? WHERE id = ? AND last_used_at < ?", now, key.ID, now)
	}
	return &key, nil
}

func UpdateAPIKeyStatus(id int, enabled bool) error {
	result, err := DB.Exec("UPDATE api_keys SET enabled = ? WHERE id = ?", enabled, id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func DeleteAPIKey(id int) error {
	result, err := DB.Exec("DELETE FROM api_keys WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func IsEnabledDomain(domain string) (bool, error) {
	domain = strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
	var count int
	err := DB.QueryRow("SELECT COUNT(*) FROM domain_configs WHERE LOWER(domain) = ? AND enabled = 1", domain).Scan(&count)
	return count > 0, err
}

// SQLite can use a per-zone partial index when the predicate matches its
// definition. Only DNS label characters are ever embedded in the statement.
func dnsZoneFilter(domain string) (string, []interface{}) {
	const name = "LOWER(RTRIM(query_name, '.'))"
	if domain != "" && len(domain) <= 253 && strings.Trim(domain, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == "" {
		return "WHERE (" + name + " = '" + domain + "' OR " + name + " GLOB '*." + domain + "')", nil
	}
	return "WHERE (" + name + " = ? OR substr(" + name + ", -length(?)) = ?)", []interface{}{domain, "." + domain, "." + domain}
}

func GetDNSRecordsForAPI(ctx context.Context, page, pageSize int, domain, queryName string) (*PaginationResult, error) {
	domain = strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
	queryName = strings.Trim(strings.ToLower(strings.TrimSpace(queryName)), ".")
	where, args := dnsZoneFilter(domain)
	conn := listConnection()
	if queryName != "" {
		conn = DB
		if queryName != domain && !strings.HasSuffix(queryName, "."+domain) {
			return nil, fmt.Errorf("query does not belong to domain")
		}
		// The boundary check above already guarantees domain membership. A single
		// equality lets SQLite use the normalized-name index without a suffix scan.
		where = "WHERE LOWER(RTRIM(query_name, '.')) = ?"
		args = []interface{}{queryName}
	}

	countZone := domain
	if queryName != "" {
		countZone = ""
	}
	total, err := dnsHistoryCount(ctx, conn, countZone, where, args)
	if err != nil {
		return nil, err
	}
	meta := newPaginationMeta(page, pageSize, total)
	queryArgs := append(append([]interface{}{}, args...), pageSize, (meta.Page-1)*pageSize)
	rows, err := conn.QueryContext(ctx, `SELECT id, query_name, query_type, client_ip, COALESCE(ip_location, ''), COALESCE(user_token, ''), created_at
		FROM dns_records `+where+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]DnsRecord, 0, pageSize)
	for rows.Next() {
		var record DnsRecord
		if err := rows.Scan(&record.ID, &record.QueryName, &record.QueryType, &record.ClientIP, &record.IPLocation, &record.UserToken, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &PaginationResult{Items: records, Pagination: meta}, nil
}
