package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
)

func GetAPIKeys(c *gin.Context) {
	keys, err := database.GetAPIKeys()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Code: http.StatusInternalServerError, Msg: "Failed to get API keys"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: http.StatusOK, Msg: SUCCESS, Data: keys})
}

func CreateAPIKey(c *gin.Context) {
	var request struct {
		Name string `json:"name"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || strings.TrimSpace(request.Name) == "" {
		c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: "API key name is required"})
		return
	}
	if len([]rune(request.Name)) > 100 {
		c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: "API key name is too long"})
		return
	}
	randomBytes := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Code: http.StatusInternalServerError, Msg: "Failed to generate API key"})
		return
	}
	plainKey := "dlg_" + base64.RawURLEncoding.EncodeToString(randomBytes)
	hash := sha256.Sum256([]byte(plainKey))
	prefix := plainKey[:12] + "..."
	key, err := database.InsertAPIKey(strings.TrimSpace(request.Name), prefix, hex.EncodeToString(hash[:]))
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Code: http.StatusInternalServerError, Msg: "Failed to create API key"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: http.StatusOK, Msg: SUCCESS, Data: gin.H{"api_key": plainKey, "key": key}})
}

func UpdateAPIKeyStatus(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: "Invalid API key ID"})
		return
	}
	var request struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: "Invalid request data"})
		return
	}
	if err := database.UpdateAPIKeyStatus(id, request.Enabled); err != nil {
		c.JSON(http.StatusNotFound, Response{Code: http.StatusNotFound, Msg: "API key not found"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: http.StatusOK, Msg: SUCCESS})
}

func DeleteAPIKey(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: "Invalid API key ID"})
		return
	}
	if err := database.DeleteAPIKey(id); err != nil {
		c.JSON(http.StatusNotFound, Response{Code: http.StatusNotFound, Msg: "API key not found"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: http.StatusOK, Msg: SUCCESS})
}

// QueryDNSRecordsByAPIKey 是仅受API Key保护的DNS回显查询接口。
func QueryDNSRecordsByAPIKey(c *gin.Context) {
	domain := strings.Trim(strings.ToLower(strings.TrimSpace(c.Query("domain"))), ".")
	if domain == "" {
		c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: "domain is required"})
		return
	}
	exists, err := database.IsEnabledDomain(domain)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Code: http.StatusInternalServerError, Msg: "Failed to validate domain"})
		return
	}
	if !exists {
		c.JSON(http.StatusNotFound, Response{Code: http.StatusNotFound, Msg: "Domain is not configured or disabled"})
		return
	}
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}
	result, err := database.GetDNSRecordsForAPI(c.Request.Context(), page, pageSize, domain, c.Query("query"))
	if err != nil {
		if strings.Contains(err.Error(), "does not belong") {
			c.JSON(http.StatusBadRequest, Response{Code: http.StatusBadRequest, Msg: err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, Response{Code: http.StatusInternalServerError, Msg: "Failed to query DNS records"})
		return
	}
	c.JSON(http.StatusOK, Response{Code: http.StatusOK, Msg: SUCCESS, Data: result})
}
