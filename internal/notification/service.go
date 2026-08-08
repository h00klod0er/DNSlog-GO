package notification

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lanyi1998/DNSlog-GO/internal/database"
	"github.com/lanyi1998/DNSlog-GO/internal/logger"
	"github.com/lanyi1998/DNSlog-GO/internal/model"
	"go.uber.org/zap"
)

// 默认通知服务的全局引用，便于在其他模块触发刷新
var defaultService *NotificationService

// SetService 设置全局通知服务实例
func SetService(s *NotificationService) {
	defaultService = s
}

// GetService 获取全局通知服务实例
func GetService() *NotificationService {
	return defaultService
}

// MessageTemplate 消息模板结构
type MessageTemplate struct {
	Time       string `json:"time"`
	Domain     string `json:"domain"`
	QueryType  string `json:"query_type"`
	ClientIP   string `json:"client_ip"`
	IPLocation string `json:"ip_location"`
}

// WeChatMessage 企业微信消息结构
type WeChatMessage struct {
	MsgType string `json:"msgtype"`
	Text    struct {
		Content string `json:"content"`
	} `json:"text"`
}

// DingTalkMessage 钉钉消息结构
type DingTalkMessage struct {
	MsgType string `json:"msgtype"`
	Text    struct {
		Content string `json:"content"`
	} `json:"text"`
}

// FeiShuMessage 飞书消息结构
type FeiShuMessage struct {
	MsgType string `json:"msg_type"`
	Content struct {
		Text string `json:"text"`
	} `json:"content"`
}

// NotificationService 通知服务
type NotificationService struct {
	lastProcessedTime int64 // 改为使用时间戳
	lastSSRFTime      int64 // 改为使用时间戳
	lastRMITime       int64 // 改为使用时间戳
	lastLDAPTime      int64 // 改为使用时间戳
	stopChan          chan struct{}
	mutex             sync.RWMutex
	isRunning         bool
	// 每个配置的定时器与控制
	configTickers   map[int]*time.Ticker
	configCancels   map[int]context.CancelFunc
	configIntervals map[int]time.Duration
	configCursors   map[int]notificationCursor
}

type notificationCursor struct {
	DNSID  int64
	SSRFID int64
	RMIID  int64
	LDAPID int64
}

// NewNotificationService 创建通知服务实例
func NewNotificationService() *NotificationService {
	return &NotificationService{
		lastProcessedTime: time.Now().Unix(), // 初始化为当前时间
		lastSSRFTime:      time.Now().Unix(),
		lastRMITime:       time.Now().Unix(),
		lastLDAPTime:      time.Now().Unix(),
		stopChan:          make(chan struct{}),
		isRunning:         false,
		configTickers:     make(map[int]*time.Ticker),
		configCancels:     make(map[int]context.CancelFunc),
		configIntervals:   make(map[int]time.Duration),
		configCursors:     make(map[int]notificationCursor),
	}
}

// Start 启动通知服务
func (ns *NotificationService) Start() error {
	ns.mutex.Lock()
	defer ns.mutex.Unlock()

	if ns.isRunning {
		return fmt.Errorf("通知服务已经在运行")
	}
	// Stop 会关闭该通道；重新启动时必须创建新的广播通道。
	ns.stopChan = make(chan struct{})

	// 初始化时间戳为当前时间
	currentTime := time.Now().Unix()
	ns.lastProcessedTime = currentTime
	ns.lastSSRFTime = currentTime
	ns.lastRMITime = currentTime
	ns.lastLDAPTime = currentTime

	ns.isRunning = true
	logger.Logger.Info("通知服务启动", zap.Int64("初始时间戳", currentTime))

	// 启动配置更新定时器
	go ns.updateConfigTickers()

	return nil
}

// Stop 停止通知服务
func (ns *NotificationService) Stop() {
	ns.mutex.Lock()
	defer ns.mutex.Unlock()

	if !ns.isRunning {
		return
	}

	// 停止所有定时器并取消协程
	for id, ticker := range ns.configTickers {
		if ticker != nil {
			ticker.Stop()
		}
		if cancel, ok := ns.configCancels[id]; ok && cancel != nil {
			cancel()
		}
	}
	ns.configTickers = make(map[int]*time.Ticker)
	ns.configCancels = make(map[int]context.CancelFunc)
	ns.configIntervals = make(map[int]time.Duration)
	ns.configCursors = make(map[int]notificationCursor)

	// 关闭通道会广播给所有检查协程，而且在没有检查协程时也不会阻塞。
	close(ns.stopChan)
	ns.isRunning = false
	logger.Logger.Info("通知服务已停止")
}

// manageConfigs 管理配置和定时器
func (ns *NotificationService) manageConfigs() {
	// 主循环定时器，每5秒检查一次配置变化
	mainTicker := time.NewTicker(5 * time.Second)
	defer mainTicker.Stop()

	for {
		select {
		case <-mainTicker.C:
			ns.updateConfigTickers()
		case <-ns.stopChan:
			return
		}
	}
}

// RefreshNow 立即刷新通知配置，使新增/修改/删除实时生效
func (ns *NotificationService) RefreshNow() {
	if ns == nil {
		return
	}
	ns.updateConfigTickers()
}

// updateConfigTickers 更新配置定时器
func (ns *NotificationService) updateConfigTickers() {
	configs, err := database.GetEnabledNotificationConfigs()
	if err != nil {
		logger.Logger.Error("获取通知配置失败", zap.Error(err))
		return
	}

	ns.mutex.Lock()
	defer ns.mutex.Unlock()

	// 创建新的配置ID集合
	activeConfigIDs := make(map[int]bool)

	// 为每个启用的配置创建或更新定时器
	for _, config := range configs {
		activeConfigIDs[config.ID] = true

		// 确保检查间隔为正数，最小值为1秒
		checkInterval := config.CheckInterval
		if checkInterval <= 0 {
			checkInterval = 5 // 默认5秒
		}
		desired := time.Duration(checkInterval) * time.Second

		// 如果定时器不存在，创建新的定时器与取消函数
		if _, exists := ns.configTickers[config.ID]; !exists {
			dnsID, ssrfID, rmiID, ldapID, err := database.GetLatestRecordIDs()
			if err != nil {
				logger.Logger.Error("初始化通知游标失败", zap.Int("configID", config.ID), zap.Error(err))
				continue
			}
			newTicker := time.NewTicker(desired)
			ctx, cancel := context.WithCancel(context.Background())
			ns.configTickers[config.ID] = newTicker
			ns.configCancels[config.ID] = cancel
			ns.configIntervals[config.ID] = desired
			ns.configCursors[config.ID] = notificationCursor{DNSID: dnsID, SSRFID: ssrfID, RMIID: rmiID, LDAPID: ldapID}

			// 启动该配置的检查协程
			go ns.runConfigChecker(config.ID, newTicker, ctx)

			logger.Logger.Info("为配置创建定时器",
				zap.Int("configID", config.ID),
				zap.String("configName", config.Name),
				zap.Int("interval", checkInterval))
		} else {
			// 仅在间隔发生变化时重建定时器与协程
			prev := ns.configIntervals[config.ID]
			if prev != desired {
				if cancel, ok := ns.configCancels[config.ID]; ok && cancel != nil {
					cancel() // 先取消旧协程
				}
				if ticker := ns.configTickers[config.ID]; ticker != nil {
					ticker.Stop()
				}
				newTicker := time.NewTicker(desired)
				ctx, cancel := context.WithCancel(context.Background())
				ns.configTickers[config.ID] = newTicker
				ns.configCancels[config.ID] = cancel
				ns.configIntervals[config.ID] = desired

				go ns.runConfigChecker(config.ID, newTicker, ctx)

				logger.Logger.Info("更新配置定时器",
					zap.Int("configID", config.ID),
					zap.String("configName", config.Name),
					zap.Int("interval", checkInterval))
			}
		}
	}

	// 停止不再活跃的配置定时器
	for configID, ticker := range ns.configTickers {
		if !activeConfigIDs[configID] {
			if ticker != nil {
				ticker.Stop()
			}
			if cancel, ok := ns.configCancels[configID]; ok && cancel != nil {
				cancel()
			}
			delete(ns.configTickers, configID)
			delete(ns.configCancels, configID)
			delete(ns.configIntervals, configID)
			delete(ns.configCursors, configID)
			logger.Logger.Info("停止配置定时器", zap.Int("configID", configID))
		}
	}
}

// runConfigChecker 运行特定配置的检查器
func (ns *NotificationService) runConfigChecker(configID int, ticker *time.Ticker, ctx context.Context) {
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			ns.checkAndSendNotificationsForConfig(configID)
		case <-ctx.Done():
			return
		case <-ns.stopChan:
			return
		}
	}
}

// checkAndSendNotificationsForConfig 为特定配置检查并发送通知
func (ns *NotificationService) checkAndSendNotificationsForConfig(configID int) {
	// 获取该配置
	configs, err := database.GetEnabledNotificationConfigs()
	if err != nil {
		logger.Logger.Error("获取通知配置失败", zap.Error(err))
		return
	}

	var targetConfig *model.NotificationConfig
	for _, config := range configs {
		if config.ID == configID {
			targetConfig = &config
			break
		}
	}

	if targetConfig == nil {
		return
	}

	ns.mutex.RLock()
	cursor, ok := ns.configCursors[configID]
	ns.mutex.RUnlock()
	if !ok {
		return
	}

	// 每个Webhook使用独立ID游标，避免不同检查间隔或筛选条件互相吞记录。
	allDNSRecords, err := database.GetDnsRecordsAfterID(cursor.DNSID)
	if err != nil {
		logger.Logger.Error("获取DNS记录失败", zap.Error(err))
		return
	}
	ssrfRecords, err := database.GetSSRFRecordsAfterID(cursor.SSRFID)
	if err != nil {
		logger.Logger.Error("获取SSRF记录失败", zap.Error(err))
		return
	}
	rmiRecords, err := database.GetRMIRecordsAfterID(cursor.RMIID)
	if err != nil {
		logger.Logger.Error("获取RMI记录失败", zap.Error(err))
		return
	}
	ldapRecords, err := database.GetLDAPRecordsAfterID(cursor.LDAPID)
	if err != nil {
		logger.Logger.Error("获取LDAP记录失败", zap.Error(err))
		return
	}
	dnsRecords := filterDNSRecords(allDNSRecords, targetConfig.SelectedDomains)

	logger.Logger.Info("检查记录",
		zap.String("config", targetConfig.Name),
		zap.Int("dnsCount", len(dnsRecords)),
		zap.Int("ssrfCount", len(ssrfRecords)),
		zap.Int("rmiCount", len(rmiRecords)),
		zap.Int("ldapCount", len(ldapRecords)),
		zap.Strings("selectedDomains", targetConfig.SelectedDomains))

	// 如果有新记录，发送通知
	if len(dnsRecords) > 0 || len(ssrfRecords) > 0 || len(rmiRecords) > 0 || len(ldapRecords) > 0 {
		message := ns.formatMessage(dnsRecords, ssrfRecords, rmiRecords, ldapRecords)
		if err := ns.sendMessage(*targetConfig, message); err != nil {
			logger.Logger.Error("发送通知失败",
				zap.String("config", targetConfig.Name),
				zap.Error(err))
		} else {
			logger.Logger.Info("通知发送成功",
				zap.String("config", targetConfig.Name),
				zap.Int("totalRecords", len(dnsRecords)+len(ssrfRecords)+len(rmiRecords)+len(ldapRecords)))
			ns.advanceConfigCursor(configID, allDNSRecords, ssrfRecords, rmiRecords, ldapRecords)
		}
	} else {
		// 只有被筛掉的DNS记录时也要推进游标，避免重复扫描。
		ns.advanceConfigCursor(configID, allDNSRecords, ssrfRecords, rmiRecords, ldapRecords)
	}
}

func filterDNSRecords(records []database.DnsRecord, selectedDomains []string) []database.DnsRecord {
	if len(selectedDomains) == 0 {
		return records
	}
	selected := make(map[string]struct{}, len(selectedDomains))
	for _, domain := range selectedDomains {
		selected[strings.Trim(strings.ToLower(domain), ".")] = struct{}{}
	}
	filtered := make([]database.DnsRecord, 0, len(records))
	for _, record := range records {
		queryName := strings.Trim(strings.ToLower(record.QueryName), ".")
		for domain := range selected {
			if queryName == domain || strings.HasSuffix(queryName, "."+domain) {
				filtered = append(filtered, record)
				break
			}
		}
	}
	return filtered
}

func (ns *NotificationService) advanceConfigCursor(configID int, dnsRecords []database.DnsRecord, ssrfRecords []database.SSRFRecord, rmiRecords []database.RMIRecord, ldapRecords []database.LDAPRecord) {
	ns.mutex.Lock()
	defer ns.mutex.Unlock()
	cursor, ok := ns.configCursors[configID]
	if !ok {
		return
	}
	if len(dnsRecords) > 0 {
		cursor.DNSID = int64(dnsRecords[len(dnsRecords)-1].ID)
	}
	if len(ssrfRecords) > 0 {
		cursor.SSRFID = int64(ssrfRecords[len(ssrfRecords)-1].ID)
	}
	if len(rmiRecords) > 0 {
		cursor.RMIID = int64(rmiRecords[len(rmiRecords)-1].ID)
	}
	if len(ldapRecords) > 0 {
		cursor.LDAPID = int64(ldapRecords[len(ldapRecords)-1].ID)
	}
	ns.configCursors[configID] = cursor
}

// checkAndSendNotifications 检查并发送通知
func (ns *NotificationService) checkAndSendNotifications() {
	// 获取新的DNS记录
	newRecords, err := ns.getNewDNSRecords()
	if err != nil {
		logger.Logger.Error("获取新DNS记录失败", zap.Error(err))
		return
	}

	if len(newRecords) == 0 {
		return // 没有新记录
	}

	// 获取启用的通知配置
	configs, err := database.GetEnabledNotificationConfigs()
	if err != nil {
		logger.Logger.Error("获取通知配置失败", zap.Error(err))
		return
	}

	if len(configs) == 0 {
		// 更新最后处理的时间戳，即使没有通知配置
		ns.updateLastProcessedTimes(newRecords, nil, nil, nil)
		return
	}

	// 批量发送通知
	message := ns.formatBatchMessage(newRecords)
	for _, config := range configs {
		go func(cfg model.NotificationConfig) {
			if err := ns.sendMessage(cfg, message); err != nil {
				logger.Logger.Error("发送通知失败",
					zap.String("configName", cfg.Name),
					zap.Error(err))
			}
		}(config)
	}

	// 更新最后处理的记录时间戳
	ns.updateLastProcessedTimes(newRecords, nil, nil, nil)

	logger.Logger.Info("批量发送DNS通知",
		zap.Int("recordCount", len(newRecords)),
		zap.Int("configCount", len(configs)))
}

// getNewDNSRecords 获取新的DNS记录
func (ns *NotificationService) getNewDNSRecords() ([]database.DnsRecord, error) {
	ns.mutex.RLock()
	lastTime := ns.lastProcessedTime
	ns.mutex.RUnlock()

	return database.GetDnsRecordsAfterTime(lastTime)
}

// getNewSSRFRecords 获取新的SSRF记录
func (ns *NotificationService) getNewSSRFRecords() ([]database.SSRFRecord, error) {
	ns.mutex.RLock()
	lastTime := ns.lastSSRFTime
	ns.mutex.RUnlock()

	return database.GetSSRFRecordsAfterTime(lastTime)
}

// getNewRMIRecords 获取新的RMI记录
func (ns *NotificationService) getNewRMIRecords() ([]database.RMIRecord, error) {
	ns.mutex.RLock()
	lastTime := ns.lastRMITime
	ns.mutex.RUnlock()

	return database.GetRMIRecordsAfterTime(lastTime)
}

// getNewLDAPRecords 获取新的LDAP记录
func (ns *NotificationService) getNewLDAPRecords() ([]database.LDAPRecord, error) {
	ns.mutex.RLock()
	lastTime := ns.lastLDAPTime
	ns.mutex.RUnlock()

	return database.GetLDAPRecordsAfterTime(lastTime)
}

// updateLastProcessedTimes 更新所有记录类型的最后处理时间戳
func (ns *NotificationService) updateLastProcessedTimes(dnsRecords []database.DnsRecord, ssrfRecords []database.SSRFRecord, rmiRecords []database.RMIRecord, ldapRecords []database.LDAPRecord) {
	ns.mutex.Lock()
	defer ns.mutex.Unlock()

	// 更新DNS记录时间戳
	if len(dnsRecords) > 0 {
		lastRecord := dnsRecords[len(dnsRecords)-1]
		ns.lastProcessedTime = lastRecord.CreatedAt
		log.Printf("更新DNS记录时间戳: %d", ns.lastProcessedTime)
	}

	// 更新SSRF记录时间戳
	if len(ssrfRecords) > 0 {
		lastRecord := ssrfRecords[len(ssrfRecords)-1]
		ns.lastSSRFTime = lastRecord.CreatedAt
		log.Printf("更新SSRF记录时间戳: %d", ns.lastSSRFTime)
	}

	// 更新RMI记录时间戳
	if len(rmiRecords) > 0 {
		lastRecord := rmiRecords[len(rmiRecords)-1]
		ns.lastRMITime = lastRecord.CreatedAt
		log.Printf("更新RMI记录时间戳: %d", ns.lastRMITime)
	}

	// 更新LDAP记录时间戳
	if len(ldapRecords) > 0 {
		lastRecord := ldapRecords[len(ldapRecords)-1]
		ns.lastLDAPTime = lastRecord.CreatedAt
		log.Printf("更新LDAP记录时间戳: %d", ns.lastLDAPTime)
	}
}

// formatMessage 格式化所有类型的记录消息
func (ns *NotificationService) formatMessage(dnsRecords []database.DnsRecord, ssrfRecords []database.SSRFRecord, rmiRecords []database.RMIRecord, ldapRecords []database.LDAPRecord) string {
	var message string

	if len(dnsRecords) > 0 {
		message += ns.formatBatchMessage(dnsRecords)
	}

	if len(ssrfRecords) > 0 {
		if message != "" {
			message += "\n\n"
		}
		message += ns.formatSSRFMessage(ssrfRecords)
	}

	if len(rmiRecords) > 0 {
		if message != "" {
			message += "\n\n"
		}
		message += ns.formatRMIMessage(rmiRecords)
	}

	if len(ldapRecords) > 0 {
		if message != "" {
			message += "\n\n"
		}
		message += ns.formatLDAPMessage(ldapRecords)
	}

	return message
}

// formatBatchMessage 格式化批量消息内容
func (ns *NotificationService) formatBatchMessage(records []database.DnsRecord) string {
	if len(records) == 0 {
		return ""
	}

	message := fmt.Sprintf("🚨 DNS查询批量告警 (%d条记录)\n\n", len(records))

	for i, record := range records {
		if i >= 10 { // 最多显示10条记录
			message += fmt.Sprintf("... 还有 %d 条记录\n", len(records)-10)
			break
		}

		timeStr := time.Unix(record.CreatedAt, 0).Format("15:04:05")
		message += fmt.Sprintf("🔸 [%s] %s (%s) - %s %s\n",
			timeStr,
			record.QueryName,
			record.QueryType,
			record.ClientIP,
			record.IPLocation,
		)
	}

	message += fmt.Sprintf("\n⏰ 检测时间: %s", time.Now().Format("2006-01-02 15:04:05"))
	return message
}

// formatSSRFMessage 格式化SSRF消息
func (ns *NotificationService) formatSSRFMessage(records []database.SSRFRecord) string {
	if len(records) == 0 {
		return ""
	}

	message := fmt.Sprintf("🚨 SSRF请求批量告警 (%d条记录)\n\n", len(records))

	for i, record := range records {
		if i >= 10 { // 最多显示10条记录
			message += fmt.Sprintf("... 还有 %d 条记录\n", len(records)-10)
			break
		}

		timeStr := time.Unix(record.CreatedAt, 0).Format("15:04:05")
		message += fmt.Sprintf("🔸 [%s] %s %s - %s %s\n",
			timeStr,
			record.Method,
			record.URL,
			record.ClientIP,
			record.IPLocation,
		)
	}

	message += fmt.Sprintf("\n⏰ 检测时间: %s", time.Now().Format("2006-01-02 15:04:05"))
	return message
}

// formatRMIMessage 格式化RMI消息
func (ns *NotificationService) formatRMIMessage(records []database.RMIRecord) string {
	if len(records) == 0 {
		return ""
	}

	message := fmt.Sprintf("🚨 RMI连接批量告警 (%d条记录)\n\n", len(records))

	for i, record := range records {
		if i >= 10 { // 最多显示10条记录
			message += fmt.Sprintf("... 还有 %d 条记录\n", len(records)-10)
			break
		}

		timeStr := time.Unix(record.CreatedAt, 0).Format("15:04:05")
		message += fmt.Sprintf("🔸 [%s] RMI路径: %s - %s %s\n",
			timeStr,
			record.Path,
			record.ClientIP,
			record.IPLocation,
		)
	}

	message += fmt.Sprintf("\n⏰ 检测时间: %s", time.Now().Format("2006-01-02 15:04:05"))
	return message
}

// formatLDAPMessage 格式化LDAP消息
func (ns *NotificationService) formatLDAPMessage(records []database.LDAPRecord) string {
	if len(records) == 0 {
		return ""
	}

	message := fmt.Sprintf("🚨 LDAP查询批量告警 (%d条记录)\n\n", len(records))

	for i, record := range records {
		if i >= 10 { // 最多显示10条记录
			message += fmt.Sprintf("... 还有 %d 条记录\n", len(records)-10)
			break
		}

		timeStr := time.Unix(record.CreatedAt, 0).Format("15:04:05")
		message += fmt.Sprintf("🔸 [%s] Base: %s, Filter: %s - %s %s\n",
			timeStr,
			record.BaseObject,
			record.Filter,
			record.ClientIP,
			record.IPLocation,
		)
	}

	message += fmt.Sprintf("\n⏰ 检测时间: %s", time.Now().Format("2006-01-02 15:04:05"))
	return message
}

// sendMessage 发送消息到指定平台
func (ns *NotificationService) sendMessage(config model.NotificationConfig, message string) error {
	switch config.Type {
	case "wechat":
		return ns.sendWeChatMessage(config, message)
	case "dingtalk":
		return ns.sendDingTalkMessage(config, message)
	case "feishu":
		return ns.sendFeiShuMessage(config, message)
	default:
		return fmt.Errorf("不支持的通知类型: %s", config.Type)
	}
}

// sendWeChatMessage 发送企业微信消息
func (ns *NotificationService) sendWeChatMessage(config model.NotificationConfig, message string) error {
	wechatMsg := WeChatMessage{
		MsgType: "text",
	}
	wechatMsg.Text.Content = message

	return ns.sendHTTPMessage(config.WebhookURL, wechatMsg)
}

// sendDingTalkMessage 发送钉钉消息
func (ns *NotificationService) sendDingTalkMessage(config model.NotificationConfig, message string) error {
	dingMsg := DingTalkMessage{
		MsgType: "text",
	}
	dingMsg.Text.Content = message

	// 如果有加签密钥，需要计算签名
	webhookURL := config.WebhookURL
	if config.Secret != "" {
		timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
		sign := ns.calculateDingTalkSign(timestamp, config.Secret)
		webhookURL = fmt.Sprintf("%s&timestamp=%s&sign=%s", webhookURL, timestamp, sign)
	}

	return ns.sendHTTPMessage(webhookURL, dingMsg)
}

// sendFeiShuMessage 发送飞书消息
func (ns *NotificationService) sendFeiShuMessage(config model.NotificationConfig, message string) error {
	feishuMsg := FeiShuMessage{
		MsgType: "text",
	}
	feishuMsg.Content.Text = message

	return ns.sendHTTPMessage(config.WebhookURL, feishuMsg)
}

// calculateDingTalkSign 计算钉钉加签
func (ns *NotificationService) calculateDingTalkSign(timestamp, secret string) string {
	stringToSign := timestamp + "\n" + secret
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// sendHTTPMessage 发送HTTP消息
func (ns *NotificationService) sendHTTPMessage(webhookURL string, message interface{}) error {
	jsonData, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("序列化消息失败: %v", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(webhookURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("发送HTTP请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP请求失败，状态码: %d", resp.StatusCode)
	}

	return nil
}
