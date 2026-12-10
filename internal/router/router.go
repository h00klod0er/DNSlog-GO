package router

import (
	"embed"
	"encoding/base64"
	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
	"github.com/lanyi1998/DNSlog-GO/internal/handler"
	"github.com/lanyi1998/DNSlog-GO/internal/middleware"
	"html/template"
	"io/fs"
	"net/http"
)

//go:embed resources/template/*.html
var tmplFS embed.FS

//go:embed resources/js/*.js resources/css/*.css
var staticFS embed.FS

func SetupRouter() *gin.Engine {
	r := gin.New()
	// 全局启用 BasicAuth，所有路径都需先通过BA认证
	r.Use(middleware.BasicAuth())

	if !config.Config.Http.ConsoleDisable {
		tmpl := template.Must(template.New("").Delims("[[", "]]").ParseFS(tmplFS, "resources/template/*.html"))
		r.SetHTMLTemplate(tmpl)
		// 修改静态文件服务配置，使用子文件系统
		jsFiles, _ := fs.Sub(staticFS, "resources/js")
		r.StaticFS("/js", http.FS(jsFiles))
		cssFiles, _ := fs.Sub(staticFS, "resources/css")
		r.StaticFS("/css", http.FS(cssFiles))

		// 登录页面 - 需要BA认证保护
		r.GET("/login", middleware.BasicAuthForHTML(), func(c *gin.Context) {
			// 将BA认证信息编码后传递给模板
			basicAuthCredentials := base64.StdEncoding.EncodeToString([]byte(config.Config.BasicAuth.Username + ":" + config.Config.BasicAuth.Password))

			c.HTML(200, "login.html", gin.H{
				"basicAuthCredentials": basicAuthCredentials,
			})
		})

		// 根路径 - 渲染 index 跳转页（已由全局BA保护）
		r.GET("/", func(c *gin.Context) {
			c.HTML(200, "index.html", gin.H{})
		})

		// 管理后台页面 - 需要BA认证保护
		adminPages := r.Group("/", middleware.BasicAuthForHTML())
		{
			adminPages.GET("/admin", func(c *gin.Context) {
				// 将BA认证信息编码后传递给模板
				basicAuthCredentials := base64.StdEncoding.EncodeToString([]byte(config.Config.BasicAuth.Username + ":" + config.Config.BasicAuth.Password))

				c.HTML(200, "admin.html", gin.H{
					"title":                "DNSlog 管理后台",
					"basicAuthCredentials": basicAuthCredentials,
				})
			})

			adminPages.GET("/dashboard", func(c *gin.Context) {
				// 将BA认证信息编码后传递给模板
				basicAuthCredentials := base64.StdEncoding.EncodeToString([]byte(config.Config.BasicAuth.Username + ":" + config.Config.BasicAuth.Password))

				c.HTML(200, "index.html", gin.H{
					"basicAuthCredentials": basicAuthCredentials,
				})
			})
		}
	}

	api := r.Group("/api")

	// 公开接口 - 不需要鉴权（但仍需要BA认证保护）
	publicApi := api.Group("/", middleware.BasicAuth())
	{
		publicApi.POST("/login", handler.Login)
		publicApi.GET("/verify-jwt", handler.VerifyJWT)
	}

	// 对外DNS回显接口仅验证API Key，不受BA或JWT限制。
	apiV1 := api.Group("/v1", middleware.APIKeyAuth())
	{
		apiV1.GET("/dns-records", handler.QueryDNSRecordsByAPIKey)
	}

	// 注意：IP查询接口需同时启用 BA 与 JWT 鉴权，故不再公开

	// 需要BA认证 + JWT鉴权的接口 - 所有管理功能API都需要双重认证
	adminApi := api.Group("/", middleware.BasicAuth(), middleware.JWTAuth())
	{
		// IP归属地查询接口
		adminApi.GET("/ip", handler.Query)
		adminApi.GET("/ip/:ip", handler.Query)

		// DNS数据相关接口
		adminApi.Any("/getDnsData", handler.GetDnsData)
		adminApi.Any("/clean", handler.Clean)
		adminApi.Any("/getDnsData_clear", handler.GetDnsDataAndClean)

		// DNS验证接口
		adminApi.Any("/verifyDns", handler.VerifyDns)
		adminApi.Any("/bulkVerifyDns", handler.BulkVerifyDns)

		// HTTP验证接口
		adminApi.Any("/verifyHttp", handler.VerifyHttp)
		adminApi.Any("/bulkVerifyHttp", handler.BulkVerifyHttp)

		// 记录设置接口
		adminApi.Any("/setARecord", handler.SetARecord)
		adminApi.Any("/setTXTRecord", handler.SetTXTRecord)

		// 域名管理接口
		adminApi.GET("/available-domains", handler.GetAvailableDomains)
		adminApi.GET("/domains", handler.GetDomains)
		adminApi.POST("/domains", handler.AddDomain)
		adminApi.PUT("/domains/status", handler.UpdateDomainStatus)
		adminApi.DELETE("/domains/:id", handler.DeleteDomain)

		// 记录配置接口
		adminApi.GET("/records", handler.GetRecordConfigs)
		adminApi.POST("/records", handler.AddOrUpdateRecordConfig)
		adminApi.PUT("/records/:id", handler.UpdateRecordConfig)
		adminApi.DELETE("/records/:id", handler.DeleteRecordConfig)

		// 默认解析配置接口
		adminApi.GET("/default-configs", handler.GetDefaultResolutionConfigs)
		adminApi.POST("/default-configs", handler.AddDefaultResolutionConfig)
		adminApi.PUT("/default-configs/:id", handler.UpdateDefaultResolutionConfig)
		adminApi.DELETE("/default-configs/:id", handler.DeleteDefaultResolutionConfig)

		// DNS记录查询接口
		adminApi.GET("/dns-records", handler.GetDnsRecords)
		adminApi.GET("/dns-records/clear", handler.ClearDnsRecords)

		// SSRF记录查询接口
		adminApi.GET("/ssrf-records", handler.GetSSRFRecords)
		adminApi.GET("/ssrf-records/clear", handler.ClearSSRFRecords)

		// RMI记录查询接口
		adminApi.GET("/rmi-records", handler.GetRMIRecords)
		adminApi.GET("/rmi-records/clear", handler.ClearRMIRecords)

		// LDAP记录查询接口
		adminApi.GET("/ldap-records", handler.GetLDAPRecords)
		adminApi.GET("/ldap-records/clear", handler.ClearLDAPRecords)

		// 通知配置接口
		adminApi.GET("/notifications", handler.GetNotificationConfigs)
		adminApi.POST("/notifications", handler.AddNotificationConfig)
		adminApi.PUT("/notifications/:id", handler.UpdateNotificationConfig)
		adminApi.DELETE("/notifications/:id", handler.DeleteNotificationConfig)

		// API Key管理接口（仅管理员）
		adminApi.GET("/api-keys", handler.GetAPIKeys)
		adminApi.POST("/api-keys", handler.CreateAPIKey)
		adminApi.PUT("/api-keys/:id/status", handler.UpdateAPIKeyStatus)
		adminApi.DELETE("/api-keys/:id", handler.DeleteAPIKey)

		// 随机前缀接口
		adminApi.GET("/random-prefixes", handler.GetRandomPrefixes)

		// 多协议配置接口
		adminApi.GET("/multi-protocol-config", handler.GetMultiProtocolConfig)
		adminApi.PUT("/multi-protocol-config", handler.UpdateMultiProtocolConfig)
		adminApi.GET("/multi-protocol-status", handler.GetMultiProtocolStatus)
		adminApi.POST("/multi-protocol-restart", handler.RestartMultiProtocolServer)
	}

	r.NoRoute(handler.NoRoute)
	return r
}
