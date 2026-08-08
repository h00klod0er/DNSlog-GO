package middleware

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
)

// BasicAuth BA认证中间件
func BasicAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		// 对外DNS回显接口只使用API Key认证，不叠加BA/JWT。
		if strings.HasPrefix(c.Request.URL.Path, "/api/v1/") {
			c.Next()
			return
		}
		if !config.Config.BasicAuth.Enabled() {
			c.Next()
			return
		}
		// 获取Authorization头
		auth := c.GetHeader("Authorization")
		if auth == "" {
			// 如果没有Authorization头，要求客户端提供认证
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.JSON(http.StatusUnauthorized, gin.H{
				"code": http.StatusUnauthorized,
				"msg":  "Unauthorized",
			})
			c.Abort()
			return
		}

		// 检查是否是Basic认证
		if !strings.HasPrefix(auth, "Basic ") {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.JSON(http.StatusUnauthorized, gin.H{
				"code": http.StatusUnauthorized,
				"msg":  "Unauthorized",
			})
			c.Abort()
			return
		}

		// 解码Base64编码的用户名:密码
		payload, err := base64.StdEncoding.DecodeString(auth[6:])
		if err != nil {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.JSON(http.StatusUnauthorized, gin.H{
				"code": http.StatusUnauthorized,
				"msg":  "Unauthorized",
			})
			c.Abort()
			return
		}

		// 分割用户名和密码
		pair := string(payload)
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) != 2 {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.JSON(http.StatusUnauthorized, gin.H{
				"code": http.StatusUnauthorized,
				"msg":  "Unauthorized",
			})
			c.Abort()
			return
		}

		username := parts[0]
		password := parts[1]

		// 验证用户名和密码（使用constant time comparison防止时序攻击）
		expectedUsername := config.Config.BasicAuth.Username
		expectedPassword := config.Config.BasicAuth.Password

		usernameMatch := subtle.ConstantTimeCompare([]byte(username), []byte(expectedUsername)) == 1
		passwordMatch := subtle.ConstantTimeCompare([]byte(password), []byte(expectedPassword)) == 1

		if !usernameMatch || !passwordMatch {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.JSON(http.StatusUnauthorized, gin.H{
				"code": http.StatusUnauthorized,
				"msg":  "Unauthorized",
			})
			c.Abort()
			return
		}

		// 认证成功，继续处理请求
		c.Next()
	}
}

// BasicAuthForHTML BA认证中间件（用于HTML页面）
func BasicAuthForHTML() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !config.Config.BasicAuth.Enabled() {
			c.Next()
			return
		}
		// 获取Authorization头
		auth := c.GetHeader("Authorization")
		if auth == "" {
			// 如果没有Authorization头，要求客户端提供认证
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.String(http.StatusUnauthorized, "Unauthorized")
			c.Abort()
			return
		}

		// 检查是否是Basic认证
		if !strings.HasPrefix(auth, "Basic ") {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.String(http.StatusUnauthorized, "Unauthorized")
			c.Abort()
			return
		}

		// 解码Base64编码的用户名:密码
		payload, err := base64.StdEncoding.DecodeString(auth[6:])
		if err != nil {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.String(http.StatusUnauthorized, "Unauthorized")
			c.Abort()
			return
		}

		// 分割用户名和密码
		pair := string(payload)
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) != 2 {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.String(http.StatusUnauthorized, "Unauthorized")
			c.Abort()
			return
		}

		username := parts[0]
		password := parts[1]

		// 验证用户名和密码（使用constant time comparison防止时序攻击）
		expectedUsername := config.Config.BasicAuth.Username
		expectedPassword := config.Config.BasicAuth.Password

		usernameMatch := subtle.ConstantTimeCompare([]byte(username), []byte(expectedUsername)) == 1
		passwordMatch := subtle.ConstantTimeCompare([]byte(password), []byte(expectedPassword)) == 1

		if !usernameMatch || !passwordMatch {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.String(http.StatusUnauthorized, "Unauthorized")
			c.Abort()
			return
		}

		// 认证成功，继续处理请求
		c.Next()
	}
}
