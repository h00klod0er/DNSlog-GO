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

type userDnsDataMap struct {
	userDnsData sync.Map
	Mu          sync.Mutex
}

func (u *userDnsDataMap) Get(token string) []DnsInfo {
	value, ok := u.userDnsData.Load(token)
	if ok {
		return value.([]DnsInfo)
	} else {
		return []DnsInfo{}
	}
}

func (u *userDnsDataMap) Set(token string, data DnsInfo) {
	u.Mu.Lock()
	defer u.Mu.Unlock()
	value, ok := u.userDnsData.Load(token)
	if ok {
		u.userDnsData.Store(token, append(value.([]DnsInfo), data))
	} else {
		u.userDnsData.Store(token, []DnsInfo{data})
	}
}

func (u *userDnsDataMap) Clear(token string) {
	u.Mu.Lock()
	defer u.Mu.Unlock()
	u.userDnsData.Delete(token)
}
