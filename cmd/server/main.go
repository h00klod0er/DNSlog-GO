package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/auth"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
	"github.com/lanyi1998/DNSlog-GO/internal/dns"
	"github.com/lanyi1998/DNSlog-GO/internal/handler"
	"github.com/lanyi1998/DNSlog-GO/internal/logger"
	"github.com/lanyi1998/DNSlog-GO/internal/notification"
	"github.com/lanyi1998/DNSlog-GO/internal/router"
	"github.com/lanyi1998/DNSlog-GO/internal/security"
	"go.uber.org/zap"
	"gopkg.in/yaml.v2"
)

// 全局变量用于管理多协议服务器
var (
	multiProtocolServer *http.Server
	httpsServer         *http.Server
	multiProtocolMutex  sync.RWMutex
	restartChan         = make(chan struct{}, 1)
)

func startHTTPSServer(httpHandler http.Handler) error {
	if !config.Config.Https.Enable {
		return nil
	}
	port := config.Config.Http.Port
	if port < 1 || port > 65535 {
		return fmt.Errorf("管理端口必须在1-65535范围内")
	}
	tlsConfig, certificateInfo, err := security.GenerateEphemeralTLSConfig()
	if err != nil {
		return fmt.Errorf("生成HTTPS临时证书失败: %w", err)
	}
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("监听HTTPS端口失败: %w", err)
	}
	httpsServer = &http.Server{
		Addr:      fmt.Sprintf(":%d", port),
		Handler:   httpHandler,
		TLSConfig: tlsConfig,
	}
	logger.Logger.Info("HTTPS管理服务器启动成功",
		zap.Int("port", port),
		zap.String("certificate_fingerprint_sha256", certificateInfo.Fingerprint),
		zap.String("certificate_private_ip", certificateInfo.PrivateIP),
		zap.String("certificate_machine_description", certificateInfo.MachineDescription),
		zap.Time("certificate_not_after", certificateInfo.NotAfter))
	return httpsServer.Serve(tls.NewListener(listener, tlsConfig))
}

func stopHTTPSServer() {
	if httpsServer == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpsServer.Shutdown(ctx); err != nil {
		logger.Logger.Warn("停止HTTPS管理服务器超时", zap.Error(err))
	}
	httpsServer = nil
}

// isPortAvailable 检查端口是否可用
func isPortAvailable(port int) bool {
	address := fmt.Sprintf(":%d", port)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return false
	}
	defer listener.Close()
	return true
}

// getProcessUsingPort 获取占用端口的进程信息（跨平台）
func getProcessUsingPort(port int) string {
	var cmd *exec.Cmd

	switch runtime.GOOS {
	case "windows":
		// Windows: 使用 netstat 命令
		cmd = exec.Command("netstat", "-ano")
	case "linux", "darwin":
		// Linux/macOS: 使用 lsof 命令
		cmd = exec.Command("lsof", "-i", fmt.Sprintf(":%d", port))
	default:
		return fmt.Sprintf("端口 %d 已被占用（无法获取进程信息，不支持的操作系统: %s）", port, runtime.GOOS)
	}

	output, err := cmd.Output()
	if err != nil {
		return fmt.Sprintf("端口 %d 已被占用（无法获取进程信息: %v）", port, err)
	}

	return parsePortOutput(string(output), port)
}

// parsePortOutput 解析端口占用信息
func parsePortOutput(output string, port int) string {
	lines := strings.Split(output, "\n")
	portStr := fmt.Sprintf(":%d", port)

	switch runtime.GOOS {
	case "windows":
		// Windows netstat 输出格式解析
		for _, line := range lines {
			if strings.Contains(line, portStr) && strings.Contains(line, "LISTENING") {
				fields := strings.Fields(line)
				if len(fields) >= 5 {
					pid := fields[len(fields)-1]
					processName := getProcessNameByPID(pid)
					return fmt.Sprintf("端口 %d 被进程占用 (PID: %s, 进程: %s)", port, pid, processName)
				}
			}
		}
	case "linux", "darwin":
		// Linux/macOS lsof 输出格式解析
		for _, line := range lines {
			if strings.Contains(line, portStr) {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					processName := fields[0]
					pid := fields[1]
					return fmt.Sprintf("端口 %d 被进程占用 (PID: %s, 进程: %s)", port, pid, processName)
				}
			}
		}
	}

	return fmt.Sprintf("端口 %d 已被占用", port)
}

// getProcessNameByPID 根据PID获取进程名称（Windows）
func getProcessNameByPID(pid string) string {
	if runtime.GOOS != "windows" {
		return "unknown"
	}

	cmd := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %s", pid), "/FO", "CSV", "/NH")
	output, err := cmd.Output()
	if err != nil {
		return "unknown"
	}

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.Contains(line, pid) {
			// CSV格式: "进程名","PID","会话名","会话#","内存使用"
			fields := strings.Split(line, ",")
			if len(fields) >= 1 {
				processName := strings.Trim(fields[0], "\"")
				return processName
			}
		}
	}

	return "unknown"
}

func readConfig() {
	file, err := os.ReadFile("config.yaml")
	if err != nil {
		logger.Logger.Panic("Failed to read config file", zap.Error(err))
	}
	err = yaml.Unmarshal(file, &config.Config)
	if err != nil {
		logger.Logger.Panic("Failed to unmarshal config", zap.Error(err))
	}
}

// loadMultiProtocolConfig 加载多协议配置，优先从数据库读取，不存在时从YAML读取
func loadMultiProtocolConfig() error {
	// 尝试从数据库读取配置
	dbConfig, err := database.GetMultiProtocolConfig()
	if err != nil {
		logger.Logger.Error("从数据库读取多协议配置失败", zap.Error(err))
		return err
	}

	if dbConfig != nil {
		// 数据库中存在配置，使用数据库配置
		config.Config.MultiProtocol.Enable = dbConfig.Enable
		config.Config.MultiProtocol.SSRFPort = dbConfig.SSRFPort
		config.Config.MultiProtocol.RMIPort = dbConfig.RMIPort
		config.Config.MultiProtocol.LDAPPort = dbConfig.LDAPPort
		logger.Logger.Info("已从数据库加载多协议配置",
			zap.Bool("enable", dbConfig.Enable),
			zap.Int("ssrf_port", dbConfig.SSRFPort),
			zap.Int("rmi_port", dbConfig.RMIPort),
			zap.Int("ldap_port", dbConfig.LDAPPort))
	} else {
		// 数据库中不存在配置，使用YAML配置并保存到数据库
		logger.Logger.Info("数据库中无多协议配置，使用YAML配置并保存到数据库")
		dbConfig = &database.MultiProtocolConfig{
			Enable:   config.Config.MultiProtocol.Enable,
			SSRFPort: config.Config.MultiProtocol.SSRFPort,
			RMIPort:  config.Config.MultiProtocol.RMIPort,
			LDAPPort: config.Config.MultiProtocol.LDAPPort,
		}

		if err := database.SaveMultiProtocolConfig(*dbConfig); err != nil {
			logger.Logger.Error("保存多协议配置到数据库失败", zap.Error(err))
			return err
		}
		logger.Logger.Info("已将YAML配置保存到数据库")
	}

	return nil
}

// checkAndConfigureDomains 检查并配置域名
func checkAndConfigureDomains() {
	hasDomains, err := database.HasAnyDomains()
	if err != nil {
		logger.Logger.Panic("Failed to check domain configs", zap.Error(err))
	}

	if !hasDomains {
		fmt.Println("=== DNSlog-GO 首次启动配置 ===")
		fmt.Println("检测到数据库中没有域名配置，请配置至少一个DNS域名才能继续。")
		fmt.Println("示例: example.com, test.org, mydnslog.net")
		fmt.Println()

		reader := bufio.NewReader(os.Stdin)
		for {
			fmt.Print("请输入DNS域名: ")
			domain, err := reader.ReadString('\n')
			if err != nil {
				fmt.Printf("读取输入失败: %v\n", err)
				continue
			}

			domain = strings.TrimSpace(domain)
			if domain == "" {
				fmt.Println("域名不能为空，请重新输入。")
				continue
			}

			// 简单的域名格式验证
			if !strings.Contains(domain, ".") {
				fmt.Println("请输入有效的域名格式（如: example.com）")
				continue
			}

			// 插入域名到数据库
			err = database.InsertDomainConfig(domain)
			if err != nil {
				fmt.Printf("保存域名配置失败: %v\n", err)
				continue
			}

			fmt.Printf("域名 '%s' 配置成功！\n", domain)
			fmt.Println("您可以稍后在管理后台添加更多域名。")
			fmt.Println()
			break
		}
	}
}

// startMultiProtocolServer 启动多协议服务器
func startMultiProtocolServer() error {
	multiProtocolMutex.Lock()
	defer multiProtocolMutex.Unlock()

	// 重启前先释放全部协议监听器，否则端口检查会把本进程误判为外部冲突。
	if multiProtocolServer != nil {
		logger.Logger.Info("停止现有的多协议服务器...")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := multiProtocolServer.Shutdown(ctx); err != nil {
			logger.Logger.Warn("停止SSRF服务器超时", zap.Error(err))
		}
		cancel()
		multiProtocolServer = nil
	}
	handler.StopRMIServer()
	handler.StopLDAPServer()
	// 等待监听端口完全释放。
	time.Sleep(100 * time.Millisecond)

	if !config.Config.MultiProtocol.Enable {
		logger.Logger.Info("多协议服务器已禁用")
		return nil
	}

	// 只检查非SSRF端口是否可用（SSRF端口将由我们的服务器使用）
	portsToCheck := []int{
		config.Config.MultiProtocol.RMIPort,
		config.Config.MultiProtocol.LDAPPort,
	}

	var conflictPorts []int
	for _, port := range portsToCheck {
		if !isPortAvailable(port) {
			conflictPorts = append(conflictPorts, port)
		}
	}

	// 如果有端口冲突，检查是否是数据库配置导致的
	if len(conflictPorts) > 0 {
		// 检查当前配置是否来自数据库
		dbConfig, err := database.GetMultiProtocolConfig()
		if err == nil && dbConfig != nil {
			// 配置来自数据库，提示用户并清除数据库配置
			logger.Logger.Warn("检测到端口冲突，配置来自数据库，将清除数据库配置并从YAML重新加载",
				zap.Ints("conflict_ports", conflictPorts))

			// 清除数据库配置
			if err := database.DeleteMultiProtocolConfig(); err != nil {
				logger.Logger.Error("清除数据库多协议配置失败", zap.Error(err))
				return fmt.Errorf("端口冲突且无法清除数据库配置: %v", err)
			}

			// 重新从YAML加载配置
			logger.Logger.Info("已清除数据库配置，正在从YAML重新加载配置")
			if err := loadMultiProtocolConfig(); err != nil {
				return fmt.Errorf("重新加载配置失败: %v", err)
			}

			// 重新检查端口（仍然只检查非SSRF端口）
			newConflictPorts := []int{}
			newPortsToCheck := []int{
				config.Config.MultiProtocol.RMIPort,
				config.Config.MultiProtocol.LDAPPort,
			}

			for _, port := range newPortsToCheck {
				if !isPortAvailable(port) {
					newConflictPorts = append(newConflictPorts, port)
				}
			}

			if len(newConflictPorts) > 0 {
				errorMsg := fmt.Sprintf("端口冲突: %v 被占用，已清除数据库配置并从YAML重新加载，但仍存在冲突", newConflictPorts)
				logger.Logger.Error(errorMsg)
				return errors.New(errorMsg)
			}

			logger.Logger.Info("端口冲突已解决，使用YAML配置继续启动")
		} else {
			// 配置来自YAML，直接报错
			errorMsg := fmt.Sprintf("端口冲突: %v 被占用", conflictPorts)
			logger.Logger.Error(errorMsg)
			return errors.New(errorMsg)
		}
	}

	multiProtocolPort := config.Config.MultiProtocol.SSRFPort

	// 创建新的多协议路由和服务器（SSRF HTTP服务器）
	multiProtocolRouter := router.SetupMultiProtocolRouter()

	multiProtocolServer = &http.Server{
		Addr:    fmt.Sprintf(":%d", multiProtocolPort),
		Handler: multiProtocolRouter,
	}

	logger.Logger.Info("多协议服务器启动中...", zap.Int("port", multiProtocolPort))

	// 启动SSRF HTTP服务器
	go func() {
		if err := multiProtocolServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Logger.Error("SSRF服务器启动失败", zap.Error(err))
		}
	}()

	// 启动独立的RMI服务器
	go func() {
		rmiPort := config.Config.MultiProtocol.RMIPort
		logger.Logger.Info("RMI服务器启动中...", zap.Int("port", rmiPort))
		if err := handler.StartRMIServer(rmiPort); err != nil {
			logger.Logger.Error("RMI服务器启动失败", zap.Error(err))
		}
	}()

	// 启动独立的LDAP服务器
	go func() {
		ldapPort := config.Config.MultiProtocol.LDAPPort
		logger.Logger.Info("LDAP服务器启动中...", zap.Int("port", ldapPort))
		if err := handler.StartLDAPServer(ldapPort); err != nil {
			logger.Logger.Error("LDAP服务器启动失败", zap.Error(err))
		}
	}()

	// 等待一小段时间确保服务器启动
	time.Sleep(100 * time.Millisecond)

	// 再次检查端口是否真的被我们的服务器占用
	if isPortAvailable(multiProtocolPort) {
		return fmt.Errorf("SSRF服务器启动失败，端口 %d 未被正确占用", multiProtocolPort)
	}

	logger.Logger.Info("多协议服务器启动成功", zap.Int("ssrf_port", multiProtocolPort), zap.Int("rmi_port", config.Config.MultiProtocol.RMIPort), zap.Int("ldap_port", config.Config.MultiProtocol.LDAPPort))
	return nil
}

// isSSRFServerRunning 检查SSRF服务器是否正在运行
func isSSRFServerRunning() bool {
	multiProtocolMutex.RLock()
	defer multiProtocolMutex.RUnlock()
	return multiProtocolServer != nil
}

// stopMultiProtocolServer 停止多协议服务器
func stopMultiProtocolServer() {
	multiProtocolMutex.Lock()
	defer multiProtocolMutex.Unlock()

	if multiProtocolServer != nil {
		logger.Logger.Info("停止多协议服务器...")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := multiProtocolServer.Shutdown(ctx); err != nil {
			logger.Logger.Warn("停止SSRF服务器超时", zap.Error(err))
		}
		multiProtocolServer = nil
	}

	// 即使SSRF服务启动失败，也必须释放可能已经启动的TCP监听器。
	handler.StopRMIServer()
	handler.StopLDAPServer()
	logger.Logger.Info("多协议服务器已停止")
}

// TriggerRestart 触发多协议服务器重启（供其他包调用）
func TriggerRestart() {
	select {
	case restartChan <- struct{}{}:
		// 成功发送重启信号
	default:
		// 通道已满，忽略
	}
}

func main() {
	logger.InitLogger()
	defer logger.Sync()
	readConfig()

	// 初始化JWT密钥
	if err := auth.InitJWTSecret(); err != nil {
		logger.Logger.Panic("Failed to initialize JWT secret", zap.Error(err))
	}
	logger.Logger.Info("JWT secret initialized", zap.String("secret_hex", auth.GetJWTSecretHex()[:16]+"..."))

	// 初始化数据库
	if err := database.InitDatabase(); err != nil {
		logger.Logger.Panic("Failed to initialize database", zap.Error(err))
	}

	// 设置重启函数
	handler.RestartFunc = TriggerRestart

	// 设置SSRF服务器状态检查函数
	handler.IsSSRFServerRunningFunc = isSSRFServerRunning

	// 加载多协议配置（优先从数据库读取）
	if err := loadMultiProtocolConfig(); err != nil {
		logger.Logger.Panic("Failed to load multi-protocol config", zap.Error(err))
	}

	// 检查并配置域名（首次启动时）
	checkAndConfigureDomains()

	// 启动通知服务
	notificationService := notification.NewNotificationService()
	// 注入到全局，供管理接口实时刷新使用
	notification.SetService(notificationService)
	notificationService.Start()
	logger.Logger.Info("Notification service started")

	// 启动前缀管理服务
	prefixManager := security.GetInstance()
	prefixManager.Start()
	logger.Logger.Info("Prefix manager started")

	// 启动DNS服务器
	go dns.ListingDnsServer()
	gin.SetMode(gin.ReleaseMode)

	// 创建管理界面路由
	adminRouter := router.SetupRouter()

	// 启动多协议服务器
	if err := startMultiProtocolServer(); err != nil {
		logger.Logger.Error("多协议服务器启动失败", zap.Error(err))
		// 不要panic，继续启动HTTP管理服务器
	}
	// 设置信号处理
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// 启动信号和重启监听协程
	go func() {
		for {
			select {
			case sig := <-sigChan:
				switch sig {
				case syscall.SIGINT, syscall.SIGTERM:
					logger.Logger.Info("收到终止信号，正在关闭服务器...")
					stopMultiProtocolServer()
					stopHTTPSServer()
					os.Exit(0)
				}
			case <-restartChan:
				logger.Logger.Info("收到重启信号，重启多协议服务器...")
				// 重新读取配置
				readConfig()
				// 重新加载多协议配置
				if err := loadMultiProtocolConfig(); err != nil {
					logger.Logger.Error("重新加载多协议配置失败", zap.Error(err))
				}
				// 重启多协议服务器
				if err := startMultiProtocolServer(); err != nil {
					logger.Logger.Error("多协议服务器重启失败", zap.Error(err))
				} else {
					logger.Logger.Info("多协议服务器重启完成")
				}
			}
		}
	}()

	// HTTPS启用时直接替换管理端HTTP，始终使用Http.port，避免同一服务暴露两个端口。
	httpPort := config.Config.Http.Port
	if config.Config.Https.Enable {
		logger.Logger.Info("HTTPS管理服务器启动中...", zap.Int("port", httpPort))
		if err := startHTTPSServer(adminRouter); err != nil && err != http.ErrServerClosed {
			logger.Logger.Panic("HTTPS管理服务器启动失败", zap.Error(err))
		}
		return
	}

	logger.Logger.Info("HTTP管理服务器启动中...", zap.Int("port", httpPort))

	// 启动HTTP管理服务器（阻塞主线程）
	httpAddr := fmt.Sprintf(":%d", httpPort)
	err := adminRouter.Run(httpAddr)
	if err != nil {
		logger.Logger.Panic("HTTP管理服务器启动失败", zap.Error(err))
	}
}
