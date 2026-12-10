package model

import "sync"

type DnsInfo struct {
	Type       string
	Subdomain  string
	Ipaddress  string
	IpLocation string
	Time       int64
}

// NotificationConfig 通知配置结构
type NotificationConfig struct {
	ID              int      `json:"id" db:"id"`
	Name            string   `json:"name" db:"name"`                         // 配置名称
	Type            string   `json:"type" db:"type"`                         // 通知类型: wechat, dingtalk, feishu
	WebhookURL      string   `json:"webhook_url" db:"webhook_url"`           // Webhook地址
	Secret          string   `json:"secret" db:"secret"`                     // 密钥（钉钉加签用）
	Enabled         bool     `json:"enabled" db:"enabled"`                   // 是否启用
	CheckInterval   int      `json:"check_interval" db:"check_interval"`     // 检查间隔（秒）
	SelectedDomains []string `json:"selected_domains" db:"selected_domains"` // 空数组表示全部域名
	CreatedAt       int64    `json:"created_at" db:"created_at"`             // 创建时间
	UpdatedAt       int64    `json:"updated_at" db:"updated_at"`             // 更新时间
}

var UserDnsDataMap = &userDnsDataMap{}

const recentDNSLimit = 4096

type dnsHistory struct {
	items []DnsInfo
	next  int
}
type userDnsDataMap struct {
	mu    sync.Mutex
	users map[string]*dnsHistory
}

func (u *userDnsDataMap) Get(token string) []DnsInfo {
	u.mu.Lock()
	defer u.mu.Unlock()
	h := u.users[token]
	if h == nil {
		return []DnsInfo{}
	}
	out := make([]DnsInfo, 0, len(h.items))
	out = append(out, h.items[h.next:]...)
	return append(out, h.items[:h.next]...)
}
func (u *userDnsDataMap) Set(token string, data DnsInfo) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.users == nil {
		u.users = make(map[string]*dnsHistory)
	}
	h := u.users[token]
	if h == nil {
		h = &dnsHistory{}
		u.users[token] = h
	}
	if len(h.items) < recentDNSLimit {
		h.items = append(h.items, data)
		return
	}
	h.items[h.next] = data
	h.next = (h.next + 1) % recentDNSLimit
}
func (u *userDnsDataMap) Clear(token string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.users, token)
}
