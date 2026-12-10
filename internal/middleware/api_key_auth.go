package middleware

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
)

func APIKeyAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		apiKey := strings.TrimSpace(c.GetHeader("X-API-Key"))
		if apiKey == "" {
			authorization := c.GetHeader("Authorization")
			if strings.HasPrefix(authorization, "ApiKey ") {
				apiKey = strings.TrimSpace(strings.TrimPrefix(authorization, "ApiKey "))
			}
		}
		if apiKey == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": http.StatusUnauthorized, "msg": "X-API-Key header is required"})
			return
		}
		sum := sha256.Sum256([]byte(apiKey))
		key, err := database.GetEnabledAPIKeyByHash(hex.EncodeToString(sum[:]))
		if err != nil {
			c.Header("Retry-After", "1")
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"code": http.StatusServiceUnavailable, "msg": "Authentication service temporarily unavailable; retry later"})
			return
		}
		if key == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": http.StatusUnauthorized, "msg": "Invalid or disabled API key"})
			return
		}
		c.Set("api_key_id", key.ID)
		c.Next()
	}
}
