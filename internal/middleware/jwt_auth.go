package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/auth"
)

// JWTAuth JWT认证中间件（强制认证）
func JWTAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		var tokenString string
		
		// 首先尝试从X-JWT-Token头部获取token（用于BA+JWT双重认证场景）
		tokenString = c.GetHeader("X-JWT-Token")
		
		// 如果X-JWT-Token头部没有token，则从Authorization头部获取
		if tokenString == "" {
			authHeader := c.GetHeader("Authorization")
			if authHeader == "" {
				c.JSON(http.StatusUnauthorized, gin.H{
					"code": http.StatusUnauthorized,
					"msg":  "Authorization header or X-JWT-Token header is required",
				})
				c.Abort()
				return
			}

			// 检查Bearer前缀
			const bearerPrefix = "Bearer "
			if !strings.HasPrefix(authHeader, bearerPrefix) {
				c.JSON(http.StatusUnauthorized, gin.H{
					"code": http.StatusUnauthorized,
					"msg":  "Authorization header must start with Bearer",
				})
				c.Abort()
				return
			}

			// 提取token
			tokenString = authHeader[len(bearerPrefix):]
		}
		
		if tokenString == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"code": http.StatusUnauthorized,
				"msg":  "Token is required",
			})
			c.Abort()
			return
		}

		// 验证JWT token
		userToken, err := auth.ValidateJWT(tokenString)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"code": http.StatusUnauthorized,
				"msg":  "Invalid or expired token",
			})
			c.Abort()
			return
		}

		// 将用户token存储到上下文中
		c.Set("user_token", userToken)
		c.Next()
	}
}

// OptionalJWTAuth 可选的JWT认证中间件（用于某些可以匿名访问的接口）
func OptionalJWTAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			tokenString := strings.TrimPrefix(authHeader, "Bearer ")
			if tokenString != "" {
				userToken, err := auth.ValidateJWT(tokenString)
				if err == nil {
					c.Set("user_token", userToken)
				}
			}
		}
		c.Next()
	}
}