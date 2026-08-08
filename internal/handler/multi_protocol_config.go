package handler

import (
	"fmt"
	"net"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
)

// RestartFunc 重启函数类型
var RestartFunc func()

// IsSSRFServerRunningFunc 检查SSRF服务器运行状态的函数
var IsSSRFServerRunningFunc func() bool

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

// MultiProtocolConfigResponse 多协议配置响应结构
type MultiProtocolConfigResponse struct {
	Enable   bool `json:"enable"`
	SSRFPort int  `json:"ssrf_port"`
	RMIPort  int  `json:"rmi_port"`
	LDAPPort int  `json:"ldap_port"`
}

// MultiProtocolConfigRequest 多协议配置请求
type MultiProtocolConfigRequest struct {
	Enable   bool `json:"enable"`
	SSRFPort int  `json:"ssrf_port"`
	RMIPort  int  `json:"rmi_port"`
	LDAPPort int  `json:"ldap_port"`
}

// GetMultiProtocolConfig 获取多协议配置
func GetMultiProtocolConfig(c *gin.Context) {
	// 优先从数据库读取配置
	dbConfig, err := database.GetMultiProtocolConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "获取配置失败: " + err.Error(),
		})
		return
	}
	
	var configData MultiProtocolConfigResponse
	if dbConfig != nil {
		// 使用数据库配置
		configData = MultiProtocolConfigResponse{
			Enable:   dbConfig.Enable,
			SSRFPort: dbConfig.SSRFPort,
			RMIPort:  dbConfig.RMIPort,
			LDAPPort: dbConfig.LDAPPort,
		}
	} else {
		// 使用内存中的配置（来自YAML）
		configData = MultiProtocolConfigResponse{
			Enable:   config.Config.MultiProtocol.Enable,
			SSRFPort: config.Config.MultiProtocol.SSRFPort,
			RMIPort:  config.Config.MultiProtocol.RMIPort,
			LDAPPort: config.Config.MultiProtocol.LDAPPort,
		}
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "Success",
		Data: configData,
	})
}

// UpdateMultiProtocolConfig 更新多协议配置
func UpdateMultiProtocolConfig(c *gin.Context) {
	var req MultiProtocolConfigRequest
	
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request format: " + err.Error(),
		})
		return
	}

	// 验证端口范围
	if req.SSRFPort < 1 || req.SSRFPort > 65535 {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "SSRF端口必须在1-65535范围内",
		})
		return
	}

	if req.RMIPort < 1 || req.RMIPort > 65535 {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "RMI端口必须在1-65535范围内",
		})
		return
	}

	if req.LDAPPort < 1 || req.LDAPPort > 65535 {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "LDAP端口必须在1-65535范围内",
		})
		return
	}

	// 检查端口冲突
	if req.SSRFPort == req.RMIPort || req.SSRFPort == req.LDAPPort || req.RMIPort == req.LDAPPort {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "端口不能重复",
		})
		return
	}

	// 检查与HTTP端口冲突
	httpPort := config.Config.Http.Port
	if req.SSRFPort == httpPort || req.RMIPort == httpPort || req.LDAPPort == httpPort {
		c.JSON(http.StatusBadRequest, Response{
			Code: http.StatusBadRequest,
			Msg:  "端口不能与HTTP服务端口冲突",
		})
		return
	}

	// 检查端口是否被占用（仅在启用多协议服务时检查）
	if req.Enable {
		var occupiedPorts []int
		
		if !isPortAvailable(req.SSRFPort) {
			occupiedPorts = append(occupiedPorts, req.SSRFPort)
		}
		if !isPortAvailable(req.RMIPort) {
			occupiedPorts = append(occupiedPorts, req.RMIPort)
		}
		if !isPortAvailable(req.LDAPPort) {
			occupiedPorts = append(occupiedPorts, req.LDAPPort)
		}
		
		if len(occupiedPorts) > 0 {
			var errorMsg string
			if len(occupiedPorts) == 1 {
				errorMsg = fmt.Sprintf("端口 %d 已被占用，请选择其他端口或停止占用该端口的进程", occupiedPorts[0])
			} else {
				errorMsg = fmt.Sprintf("端口 %v 已被占用，请选择其他端口或停止占用这些端口的进程", occupiedPorts)
			}
			
			c.JSON(http.StatusBadRequest, Response{
				Code: http.StatusBadRequest,
				Msg:  errorMsg,
			})
			return
		}
	}

	// 保存配置到数据库
	dbConfig := database.MultiProtocolConfig{
		Enable:   req.Enable,
		SSRFPort: req.SSRFPort,
		RMIPort:  req.RMIPort,
		LDAPPort: req.LDAPPort,
	}
	
	if err := database.SaveMultiProtocolConfig(dbConfig); err != nil {
		c.JSON(http.StatusInternalServerError, Response{
			Code: http.StatusInternalServerError,
			Msg:  "保存配置失败: " + err.Error(),
		})
		return
	}

	// 同时更新内存中的配置
	config.Config.MultiProtocol.Enable = req.Enable
	config.Config.MultiProtocol.SSRFPort = req.SSRFPort
	config.Config.MultiProtocol.RMIPort = req.RMIPort
	config.Config.MultiProtocol.LDAPPort = req.LDAPPort

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "多协议配置更新成功，重启服务后生效",
	})
}

// GetMultiProtocolStatus 获取多协议服务状态
func GetMultiProtocolStatus(c *gin.Context) {
	// 检查端口状态
	var portStatus []map[string]interface{}
	var warnings []string
	
	if config.Config.MultiProtocol.Enable {
		// 检查SSRF端口
		ssrfAvailable := isPortAvailable(config.Config.MultiProtocol.SSRFPort)
		ssrfRunning := IsSSRFServerRunningFunc != nil && IsSSRFServerRunningFunc()
		
		var ssrfStatus string
		if ssrfRunning {
			ssrfStatus = "服务占用"
		} else if ssrfAvailable {
			ssrfStatus = "端口空闲"
		} else {
			ssrfStatus = "端口被占用"
		}
		
		portStatus = append(portStatus, map[string]interface{}{
			"name":      "SSRF",
			"port":      config.Config.MultiProtocol.SSRFPort,
			"available": ssrfAvailable,
			"running":   ssrfRunning,
			"status":    ssrfStatus,
		})
		
		// 检查RMI端口
		rmiAvailable := isPortAvailable(config.Config.MultiProtocol.RMIPort)
		rmiRunning := IsRMIServerRunning()
		
		var rmiStatus string
		if rmiRunning {
			rmiStatus = "服务占用"
		} else if rmiAvailable {
			rmiStatus = "端口空闲"
		} else {
			rmiStatus = "端口被占用"
		}
		
		portStatus = append(portStatus, map[string]interface{}{
			"name":      "RMI",
			"port":      config.Config.MultiProtocol.RMIPort,
			"available": rmiAvailable,
			"running":   rmiRunning,
			"status":    rmiStatus,
		})
		
		// 检查LDAP端口
		ldapAvailable := isPortAvailable(config.Config.MultiProtocol.LDAPPort)
		ldapRunning := IsLDAPServerRunning()
		
		var ldapStatus string
		if ldapRunning {
			ldapStatus = "服务占用"
		} else if ldapAvailable {
			ldapStatus = "端口空闲"
		} else {
			ldapStatus = "端口被占用"
		}
		
		portStatus = append(portStatus, map[string]interface{}{
			"name":      "LDAP",
			"port":      config.Config.MultiProtocol.LDAPPort,
			"available": ldapAvailable,
			"running":   ldapRunning,
			"status":    ldapStatus,
		})
		
		// 检查是否有端口被外部进程占用
		externallyOccupied := (!ssrfAvailable && !ssrfRunning) || 
							 (!rmiAvailable && !rmiRunning) || 
							 (!ldapAvailable && !ldapRunning)
		
		if externallyOccupied {
			warnings = append(warnings, "部分端口被外部进程占用，多协议服务可能无法正常启动")
		}
	}
	
	status := map[string]interface{}{
		"enabled":     config.Config.MultiProtocol.Enable,
		"ssrf_port":   config.Config.MultiProtocol.SSRFPort,
		"rmi_port":    config.Config.MultiProtocol.RMIPort,
		"ldap_port":   config.Config.MultiProtocol.LDAPPort,
		"port_status": portStatus,
		"warnings":    warnings,
		"status":      func() string {
			if !config.Config.MultiProtocol.Enable {
				return "多协议服务已禁用"
			} else if len(warnings) > 0 {
				return "配置已加载，但存在端口冲突"
			} else {
				return "配置已加载，端口状态正常"
			}
		}(),
		"note": "配置更改需要重启服务才能生效",
	}

	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "Success",
		Data: status,
	})
}

// RestartMultiProtocolServer 重启多协议服务器
func RestartMultiProtocolServer(c *gin.Context) {
	// 返回成功响应，告知客户端重启操作已开始
	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "多协议服务器重启指令已发送，请稍等片刻后刷新页面查看状态",
	})

	// 在响应发送后执行重启操作
	go func() {
		// 调用重启函数（如果已设置）
		if RestartFunc != nil {
			RestartFunc()
		}
	}()
}