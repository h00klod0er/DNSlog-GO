package handler

import (
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/auth"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
)

// LoginRequest 登录请求结构
type LoginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

// LoginResponse 登录响应
type LoginResponse struct {
	Success              bool   `json:"success"`
	Message              string `json:"message"`
	JWTToken             string `json:"jwt_token,omitempty"`
	BasicAuthCredentials string `json:"basic_auth_credentials,omitempty"`
}

// Login 处理用户登录
func Login(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, LoginResponse{
			Success: false,
			Message: "请求参数错误",
		})
		return
	}

	// 从配置文件读取用户名密码进行验证
	if req.Username != config.Config.Admin.Username || req.Password != config.Config.Admin.Password {
		c.JSON(http.StatusUnauthorized, LoginResponse{
			Success: false,
			Message: "用户名或密码错误",
		})
		return
	}

	// 生成JWT token
	jwtToken, err := auth.GenerateJWT("admin")
	if err != nil {
		c.JSON(http.StatusInternalServerError, LoginResponse{
			Success: false,
			Message: "生成token失败",
		})
		return
	}

	// 编码BA认证信息
	basicAuthCredentials := base64.StdEncoding.EncodeToString([]byte(config.Config.BasicAuth.Username + ":" + config.Config.BasicAuth.Password))

	c.JSON(http.StatusOK, LoginResponse{
		Success:              true,
		Message:              "登录成功",
		JWTToken:             jwtToken,
		BasicAuthCredentials: basicAuthCredentials,
	})
}

// VerifyJWT 验证JWT token
func VerifyJWT(c *gin.Context) {
	var tokenString string
	
	// 首先尝试从X-JWT-Token头部获取token（用于BA+JWT双重认证场景）
	tokenString = c.GetHeader("X-JWT-Token")
	
	// 如果X-JWT-Token头部没有token，则从Authorization头部获取Bearer token
	if tokenString == "" {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "缺少Authorization头或X-JWT-Token头"})
			return
		}

		// 检查Bearer前缀
		const bearerPrefix = "Bearer "
		if !strings.HasPrefix(authHeader, bearerPrefix) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "无效的Authorization格式"})
			return
		}

		// 提取token
		tokenString = authHeader[len(bearerPrefix):]
	}
	
	if tokenString == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Token不能为空"})
		return
	}

	userToken, err := auth.ValidateJWT(tokenString)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "无效的token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":       200,
		"success":    true,
		"user_token": userToken,
	})
}