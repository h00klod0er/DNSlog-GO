package router

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
)

func TestAdminPageContainsNotificationDomainControls(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldUsername := config.Config.BasicAuth.Username
	oldPassword := config.Config.BasicAuth.Password
	oldEnable := config.Config.BasicAuth.Enable
	oldDisabled := config.Config.Http.ConsoleDisable
	t.Cleanup(func() {
		config.Config.BasicAuth.Username = oldUsername
		config.Config.BasicAuth.Password = oldPassword
		config.Config.BasicAuth.Enable = oldEnable
		config.Config.Http.ConsoleDisable = oldDisabled
	})
	config.Config.BasicAuth.Username = "test"
	config.Config.BasicAuth.Password = "secret"
	enabled := true
	config.Config.BasicAuth.Enable = &enabled
	config.Config.Http.ConsoleDisable = false

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/admin", nil)
	credentials := base64.StdEncoding.EncodeToString([]byte("test:secret"))
	request.Header.Set("Authorization", "Basic "+credentials)
	SetupRouter().ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /admin status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	page := recorder.Body.String()
	for _, expected := range []string{"发送域名（可多选）", "notificationForm.selected_domains", "selectAllNotificationDomains", "清空（发送全部）", "API Key 管理", "DNS 回显 API 调用说明", "/api/v1/dns-records"} {
		if !strings.Contains(page, expected) {
			t.Fatalf("admin page does not contain %q", expected)
		}
	}
}

func TestBasicAuthCanBeDisabledButJWTRemainsRequired(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldEnable := config.Config.BasicAuth.Enable
	oldDisabled := config.Config.Http.ConsoleDisable
	t.Cleanup(func() {
		config.Config.BasicAuth.Enable = oldEnable
		config.Config.Http.ConsoleDisable = oldDisabled
	})
	disabled := false
	config.Config.BasicAuth.Enable = &disabled
	config.Config.Http.ConsoleDisable = false
	router := SetupRouter()

	loginRecorder := httptest.NewRecorder()
	router.ServeHTTP(loginRecorder, httptest.NewRequest(http.MethodGet, "/login", nil))
	if loginRecorder.Code != http.StatusOK {
		t.Fatalf("GET /login without Basic Auth status=%d", loginRecorder.Code)
	}

	apiRecorder := httptest.NewRecorder()
	router.ServeHTTP(apiRecorder, httptest.NewRequest(http.MethodGet, "/api/domains", nil))
	if apiRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/domains without JWT status=%d, want 401", apiRecorder.Code)
	}
}
