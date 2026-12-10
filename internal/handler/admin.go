package handler

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
	"github.com/lanyi1998/DNSlog-GO/internal/dns"
	"github.com/lanyi1998/DNSlog-GO/internal/model"
	"github.com/lanyi1998/DNSlog-GO/internal/notification"
	"github.com/lanyi1998/DNSlog-GO/internal/security"
	"net/http"
)

// GetAvailableDomains 获取可用域名列表（需要JWT鉴权）
func GetAvailableDomains(c *gin.Context) {
	// 从JWT中获取用户token
	userToken, exists := c.Get("user_token")
	if !exists {
		c.JSON(http.StatusUnauthorized, Response{
			Code: http.StatusUnauthorized,
			Msg:  "User token not found in JWT",
		})
		return
	}

	// JWT认证已经验证了用户身份，这里只需要检查token是否存在
	if userToken.(string) == "" {
		c.JSON(http.StatusUnauthorized, Response{
			Code: http.StatusUnauthorized,
			Msg:  "Invalid user token",
		})
		return
	}

	domains, err := database.GetDomains()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get domains",
		})
		return
	}

	// 只返回启用的域名
	var enabledDomains []string
	for _, domain := range domains {
		if domain.Enabled {
			enabledDomains = append(enabledDomains, domain.Domain)
		}
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "Success",
		Data: enabledDomains,
	})
}

// AdminLogin 管理员登录
func AdminLogin(c *gin.Context) {
	var loginData struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}

	if err := c.ShouldBindJSON(&loginData); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	if loginData.Username == config.Config.Admin.Username && loginData.Password == config.Config.Admin.Password {
		c.JSON(http.StatusOK, Response{
			Code: http.StatusOK,
			Msg:  SUCCESS,
			Data: gin.H{"token": "admin_authenticated"},
		})
	} else {
		c.JSON(http.StatusUnauthorized, Response{
			Code: http.StatusUnauthorized,
			Msg:  "Invalid credentials",
		})
	}
}

// GetDomains 获取所有域名配置
func GetDomains(c *gin.Context) {
	domains, err := database.GetDomains()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get domains",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: domains,
	})
}

// AddDomain 添加新域名
func AddDomain(c *gin.Context) {
	var domainData struct {
		Domain string `json:"domain"`
	}

	if err := c.ShouldBindJSON(&domainData); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	if err := database.InsertDomainConfig(domainData.Domain); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to add domain",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// DeleteDomain 删除域名
func DeleteDomain(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid domain ID",
		})
		return
	}

	if err := database.DeleteDomainConfig(id); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to delete domain",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// UpdateDomainStatus 更新域名状态
func UpdateDomainStatus(c *gin.Context) {
	var statusData struct {
		ID      int  `json:"id"`
		Enabled bool `json:"enabled"`
	}

	if err := c.ShouldBindJSON(&statusData); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	if err := database.UpdateDomainStatus(statusData.ID, statusData.Enabled); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to update domain status",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// GetRecordConfigs 获取域名的记录配置
func GetRecordConfigs(c *gin.Context) {
	records, err := database.GetRecordConfigs()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get record configs",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: records,
	})
}

// AddOrUpdateRecordConfig 添加或更新记录配置
func AddOrUpdateRecordConfig(c *gin.Context) {
	var recordData struct {
		Domain    string `json:"domain"`
		Subdomain string `json:"subdomain"`
		Type      string `json:"type"`
		Value     string `json:"value"`
		TTL       int    `json:"ttl"`
		IsDefault bool   `json:"is_default"`
	}

	if err := c.ShouldBindJSON(&recordData); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	// 设置默认TTL
	if recordData.TTL == 0 {
		recordData.TTL = 300
	}

	record := database.RecordConfig{
		Domain:      recordData.Domain,
		Subdomain:   recordData.Subdomain,
		RecordType:  recordData.Type,
		RecordValue: recordData.Value,
		TTL:         recordData.TTL,
		IsDefault:   recordData.IsDefault,
	}

	if err := database.InsertRecordConfig(record); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to save record config",
		})
		return
	}

	// 实时刷新DNS记录
	if record.RecordType == "A" {
		err := dns.SetARecord("", record.Subdomain, record.RecordValue, record.Domain)
		if err != nil {
			// 记录日志但不影响响应，因为数据库已经保存成功
			fmt.Printf("Warning: Failed to set A record in DNS server: %v\n", err)
		}
	} else if record.RecordType == "TXT" {
		dns.SetTXTRecord("", record.Subdomain, record.RecordValue, record.Domain)
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// DeleteRecordConfig 删除记录配置
func DeleteRecordConfig(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid record ID",
		})
		return
	}

	// 先获取记录信息，用于从DNS服务器中删除
	record, err := database.GetRecordConfigByID(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get record config",
		})
		return
	}

	if err := database.DeleteRecordConfig(id); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to delete record config",
		})
		return
	}

	// 从DNS服务器中删除记录
	if record != nil {
		var suffix string
		suffix = fmt.Sprintf("%s.%s.", record.Subdomain, record.Domain)

		if record.RecordType == "A" {
			dns.DnsARecordMap.Delete(suffix)
		} else if record.RecordType == "TXT" {
			dns.DnsTXTRecordMap.Delete(suffix)
		}
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// UpdateRecordConfig 更新记录配置
func UpdateRecordConfig(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid record ID",
		})
		return
	}

	var recordData struct {
		Domain    string `json:"domain"`
		Subdomain string `json:"subdomain"`
		Type      string `json:"type"`
		Value     string `json:"value"`
		TTL       int    `json:"ttl"`
		IsDefault bool   `json:"is_default"`
	}

	if err := c.ShouldBindJSON(&recordData); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	// 设置默认TTL
	if recordData.TTL == 0 {
		recordData.TTL = 300
	}

	record := database.RecordConfig{
		Domain:      recordData.Domain,
		Subdomain:   recordData.Subdomain,
		RecordType:  recordData.Type,
		RecordValue: recordData.Value,
		TTL:         recordData.TTL,
		IsDefault:   recordData.IsDefault,
	}

	if err := database.UpdateRecordConfig(id, record); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to update record config",
		})
		return
	}

	// 实时刷新DNS记录
	if record.RecordType == "A" {
		err := dns.SetARecord("", record.Subdomain, record.RecordValue, record.Domain)
		if err != nil {
			// 记录日志但不影响响应，因为数据库已经更新成功
			fmt.Printf("Warning: Failed to set A record in DNS server: %v\n", err)
		}
	} else if record.RecordType == "TXT" {
		dns.SetTXTRecord("", record.Subdomain, record.RecordValue, record.Domain)
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// GetDnsRecords 获取DNS记录
func GetDnsRecords(c *gin.Context) {
	// 获取分页参数
	pageStr := c.DefaultQuery("page", "1")
	pageSizeStr := c.DefaultQuery("page_size", "20")
	domain := c.Query("domain")

	page, err := strconv.Atoi(pageStr)
	if err != nil || page < 1 {
		page = 1
	}

	pageSize, err := strconv.Atoi(pageSizeStr)
	if err != nil || pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	// 使用分页查询
	result, err := database.GetDnsRecordsWithPagination(c.Request.Context(), page, pageSize, domain)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get DNS records",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: result,
	})
}

// GetSSRFRecords 获取SSRF记录
func GetSSRFRecords(c *gin.Context) {
	// 获取分页参数
	pageStr := c.DefaultQuery("page", "1")
	pageSizeStr := c.DefaultQuery("page_size", "20")

	page, err := strconv.Atoi(pageStr)
	if err != nil || page < 1 {
		page = 1
	}

	pageSize, err := strconv.Atoi(pageSizeStr)
	if err != nil || pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	// 使用分页查询
	result, err := database.GetSSRFRecordsWithPagination(page, pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get SSRF records",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: result,
	})
}

// GetRMIRecords 获取RMI记录
func GetRMIRecords(c *gin.Context) {
	// 获取分页参数
	pageStr := c.DefaultQuery("page", "1")
	pageSizeStr := c.DefaultQuery("page_size", "20")

	page, err := strconv.Atoi(pageStr)
	if err != nil || page < 1 {
		page = 1
	}

	pageSize, err := strconv.Atoi(pageSizeStr)
	if err != nil || pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	// 使用分页查询
	result, err := database.GetRMIRecordsWithPagination(page, pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get RMI records",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: result,
	})
}

// GetLDAPRecords 获取LDAP记录
func GetLDAPRecords(c *gin.Context) {
	// 获取分页参数
	pageStr := c.DefaultQuery("page", "1")
	pageSizeStr := c.DefaultQuery("page_size", "20")

	page, err := strconv.Atoi(pageStr)
	if err != nil || page < 1 {
		page = 1
	}

	pageSize, err := strconv.Atoi(pageSizeStr)
	if err != nil || pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	// 使用分页查询
	result, err := database.GetLDAPRecordsWithPagination(page, pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get LDAP records",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: result,
	})
}

// ClearSSRFRecords 清空SSRF记录
func ClearSSRFRecords(c *gin.Context) {
	fmt.Printf("ClearSSRFRecords called - Method: %s, Path: %s\n", c.Request.Method, c.Request.URL.Path)

	err := database.ClearAllSSRFRecords()
	if err != nil {
		fmt.Printf("Error clearing SSRF records: %v\n", err)
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to clear SSRF records",
		})
		return
	}

	fmt.Println("SSRF records cleared successfully")
	response := Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	}
	fmt.Printf("Sending response: %+v\n", response)

	c.Header("Content-Type", "application/json")
	c.JSON(http.StatusOK, response)
	fmt.Println("Response sent successfully")
}

// ClearRMIRecords 清空RMI记录
func ClearRMIRecords(c *gin.Context) {
	err := database.ClearAllRMIRecords()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to clear RMI records",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// ClearLDAPRecords 清空LDAP记录
func ClearLDAPRecords(c *gin.Context) {
	err := database.ClearAllLDAPRecords()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to clear LDAP records",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// ClearDnsRecords 清空DNS记录
func ClearDnsRecords(c *gin.Context) {
	err := database.ClearAllDnsRecords()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to clear DNS records",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "DNS records cleared successfully",
	})
}

// 通知配置相关接口
func GetNotificationConfigs(c *gin.Context) {
	configs, err := database.GetNotificationConfigs()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get notification configs",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "Success",
		Data: configs,
	})
}

func AddNotificationConfig(c *gin.Context) {
	var config model.NotificationConfig
	if err := c.ShouldBindJSON(&config); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	// 验证必填字段
	if config.Name == "" || config.Type == "" || config.WebhookURL == "" {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Name, type and webhook_url are required",
		})
		return
	}

	// 验证通知类型
	if config.Type != "wechat" && config.Type != "dingtalk" && config.Type != "feishu" {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid notification type. Must be wechat, dingtalk or feishu",
		})
		return
	}
	if err := normalizeNotificationDomains(&config); err != nil {
		c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: err.Error()})
		return
	}

	err := database.InsertNotificationConfig(config)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to add notification config",
		})
		return
	}

	// 触发通知服务立即刷新配置
	if svc := notification.GetService(); svc != nil {
		svc.RefreshNow()
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "Notification config added successfully",
	})
}

func UpdateNotificationConfig(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid ID",
		})
		return
	}

	var config model.NotificationConfig
	if err := c.ShouldBindJSON(&config); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	// 验证必填字段
	if config.Name == "" || config.Type == "" || config.WebhookURL == "" {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Name, type and webhook_url are required",
		})
		return
	}

	// 验证通知类型
	if config.Type != "wechat" && config.Type != "dingtalk" && config.Type != "feishu" {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid notification type. Must be wechat, dingtalk or feishu",
		})
		return
	}
	if err := normalizeNotificationDomains(&config); err != nil {
		c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: err.Error()})
		return
	}

	err = database.UpdateNotificationConfig(id, config)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to update notification config",
		})
		return
	}

	// 触发通知服务立即刷新配置
	if svc := notification.GetService(); svc != nil {
		svc.RefreshNow()
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "Notification config updated successfully",
	})
}

func DeleteNotificationConfig(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid ID",
		})
		return
	}

	err = database.DeleteNotificationConfig(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to delete notification config",
		})
		return
	}

	// 触发通知服务立即刷新配置
	if svc := notification.GetService(); svc != nil {
		svc.RefreshNow()
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "Notification config deleted successfully",
	})
}

// normalizeNotificationDomains 规范化并校验通知配置的域名范围。
// 空数组表示匹配全部已配置域名，以兼容历史通知配置。
func normalizeNotificationDomains(config *model.NotificationConfig) error {
	domains, err := database.GetDomains()
	if err != nil {
		return fmt.Errorf("读取域名配置失败")
	}

	configured := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		configured[strings.Trim(strings.ToLower(domain.Domain), ".")] = struct{}{}
	}

	seen := make(map[string]struct{}, len(config.SelectedDomains))
	normalized := make([]string, 0, len(config.SelectedDomains))
	for _, domain := range config.SelectedDomains {
		domain = strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
		if domain == "" {
			continue
		}
		if _, ok := configured[domain]; !ok {
			return fmt.Errorf("域名 %s 不在当前域名配置中", domain)
		}
		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}
		normalized = append(normalized, domain)
	}
	config.SelectedDomains = normalized
	return nil
}

// GetRandomPrefixes 获取当前随机前缀
func GetRandomPrefixes(c *gin.Context) {
	prefixManager := security.GetInstance()
	prefixes := prefixManager.GetAllPrefixes()

	// 解析当前访问的 Host（IP/域名），忽略管理端口
	host := c.Request.Host
	if strings.Contains(host, ":") {
		if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
			host = h
		}
	}

	// 从数据库读取多协议端口配置，若不存在则回退到当前配置
	ssrfPort := config.Config.MultiProtocol.SSRFPort
	rmiPort := config.Config.MultiProtocol.RMIPort
	ldapPort := config.Config.MultiProtocol.LDAPPort
	if mpCfg, err := database.GetMultiProtocolConfig(); err == nil && mpCfg != nil {
		ssrfPort = mpCfg.SSRFPort
		rmiPort = mpCfg.RMIPort
		ldapPort = mpCfg.LDAPPort
	}

	result := map[string]interface{}{
		"prefixes": prefixes,
		// 为兼容旧前端：保留单个port字段，返回SSRF端口
		"port": ssrfPort,
		"urls": map[string]string{
			"ssrf": fmt.Sprintf("http://%s:%d/%s", host, ssrfPort, prefixes["ssrf"]),
			"rmi":  fmt.Sprintf("rmi://%s:%d/%s", host, rmiPort, prefixes["rmi"]),
			"ldap": fmt.Sprintf("ldap://%s:%d/%s", host, ldapPort, prefixes["ldap"]),
		},
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: result,
	})
}

// GetDefaultResolutionConfigs 获取默认解析配置
func GetDefaultResolutionConfigs(c *gin.Context) {
	configs, err := database.GetDefaultResolutionConfigs()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to get default resolution configs",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: configs,
	})
}

// AddDefaultResolutionConfig 添加默认解析配置
func AddDefaultResolutionConfig(c *gin.Context) {
	var configData struct {
		Domain      string `json:"domain"`
		RecordType  string `json:"record_type"`
		RecordValue string `json:"record_value"`
		TTL         int    `json:"ttl"`
		Enabled     bool   `json:"enabled"`
	}

	if err := c.ShouldBindJSON(&configData); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	// 设置默认TTL
	if configData.TTL == 0 {
		configData.TTL = 300
	}

	config := database.DefaultResolutionConfig{
		Domain:      configData.Domain,
		RecordType:  configData.RecordType,
		RecordValue: configData.RecordValue,
		TTL:         configData.TTL,
		Enabled:     configData.Enabled,
	}

	if err := database.InsertDefaultResolutionConfig(config); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to save default resolution config",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// UpdateDefaultResolutionConfig 更新默认解析配置
func UpdateDefaultResolutionConfig(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid config ID",
		})
		return
	}

	var configData struct {
		Domain      string `json:"domain"`
		RecordType  string `json:"record_type"`
		RecordValue string `json:"record_value"`
		TTL         int    `json:"ttl"`
		Enabled     bool   `json:"enabled"`
	}

	if err := c.ShouldBindJSON(&configData); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request data",
		})
		return
	}

	// 设置默认TTL
	if configData.TTL == 0 {
		configData.TTL = 300
	}

	config := database.DefaultResolutionConfig{
		Domain:      configData.Domain,
		RecordType:  configData.RecordType,
		RecordValue: configData.RecordValue,
		TTL:         configData.TTL,
		Enabled:     configData.Enabled,
	}

	if err := database.UpdateDefaultResolutionConfig(id, config); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to update default resolution config",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

// DeleteDefaultResolutionConfig 删除默认解析配置
func DeleteDefaultResolutionConfig(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid config ID",
		})
		return
	}

	if err := database.DeleteDefaultResolutionConfig(id); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "Failed to delete default resolution config",
		})
		return
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}
