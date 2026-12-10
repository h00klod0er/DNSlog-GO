package config

var Config = &config{}

type config struct {
	Http          HttpConfig          `yaml:"Http"`
	Https         HttpsConfig         `yaml:"Https"`
	Admin         AdminConfig         `yaml:"Admin"`
	BasicAuth     BasicAuthConfig     `yaml:"BasicAuth"`
	Dns           DnsConfig           `yaml:"Dns"`
	MultiProtocol MultiProtocolConfig `yaml:"MultiProtocol"`
}

type HttpConfig struct {
	Host           string `yaml:"host"`
	Port           int    `yaml:"port"`
	ConsoleDisable bool   `yaml:"consoleDisable"`
}

type HttpsConfig struct {
	Enable bool `yaml:"enable"`
}

type MultiProtocolConfig struct {
	Enable   bool `yaml:"enable"`   // 是否启用多协议服务器
	SSRFPort int  `yaml:"ssrfPort"` // SSRF协议端口
	RMIPort  int  `yaml:"rmiPort"`  // RMI协议端口
	LDAPPort int  `yaml:"ldapPort"` // LDAP协议端口
}

type AdminConfig struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type BasicAuthConfig struct {
	Enable   *bool  `yaml:"enable"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

// Enabled 对旧配置保持兼容：未配置 enable 时默认开启Basic Auth。
func (c BasicAuthConfig) Enabled() bool {
	return c.Enable == nil || *c.Enable
}

type DnsConfig struct {
	NameServers map[string][]string `yaml:"nameServers"`
	// 废弃配置文件中的域名配置，现在从数据库读取
	// Domain  string            `yaml:"domain"`  // 已废弃
	// Domains []string          `yaml:"domains"` // 已废弃
	ARecord map[string]string `yaml:"ARecord"` // ARecord 也是键值对，使用 map[string]string
}

func (c *config) GetUserByDomain(domain string) string {
	// 现在使用JWT认证，始终返回默认用户
	return "admin"
}

// GetAllDomains 从数据库获取所有启用的域名
func (c *config) GetAllDomains() []string {
	// 这个函数现在需要从数据库读取，但为了避免循环依赖，
	// 我们将在database包中提供一个专门的函数
	// 这里返回空切片，实际使用时应该调用database.GetEnabledDomains()
	return []string{}
}

// IsValidDomain 检查域名是否在数据库配置的域名列表中
func (c *config) IsValidDomain(queryDomain string) bool {
	// 这个函数现在需要从数据库读取，但为了避免循环依赖，
	// 我们将在使用时直接调用database包的函数
	// 这里返回false，实际使用时应该调用database.IsValidDomain()
	return false
}
