package router

import (
	"net/http"
	"strings"
	"time"
	"fmt"
	"math/rand"

	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
	"github.com/lanyi1998/DNSlog-GO/internal/ipwry"
	"github.com/lanyi1998/DNSlog-GO/internal/security"
)

// SetupMultiProtocolRouter 创建多协议服务器的独立路由引擎
// 专门用于SSRF检测，伪装成正常的nginx服务器
func SetupMultiProtocolRouter() *gin.Engine {
	r := gin.New()
	
	// 添加基本的中间件
	r.Use(gin.Recovery())
	
	// 添加中间件来伪装响应头
	r.Use(func(c *gin.Context) {
		// 大幅扩展服务器版本随机化
		servers := []string{
			// Nginx 版本 (更广泛的版本范围)
			"nginx/1.10.3", "nginx/1.12.2", "nginx/1.14.0", "nginx/1.14.2", "nginx/1.16.1", 
			"nginx/1.18.0", "nginx/1.20.1", "nginx/1.20.2", "nginx/1.22.0", "nginx/1.22.1", 
			"nginx/1.24.0", "nginx/1.25.1", "nginx/1.25.2", "nginx/1.25.3", "nginx/1.26.0",
			
			// Apache 版本 (更广泛的版本范围)
			"Apache/2.2.15", "Apache/2.2.34", "Apache/2.4.6", "Apache/2.4.18", "Apache/2.4.25",
			"Apache/2.4.29", "Apache/2.4.37", "Apache/2.4.41", "Apache/2.4.46", "Apache/2.4.48",
			"Apache/2.4.51", "Apache/2.4.52", "Apache/2.4.54", "Apache/2.4.57", "Apache/2.4.58",
			
			// Microsoft IIS 版本
			"Microsoft-IIS/6.0", "Microsoft-IIS/7.0", "Microsoft-IIS/7.5", "Microsoft-IIS/8.0", 
			"Microsoft-IIS/8.5", "Microsoft-IIS/10.0",
			
			// OpenResty 版本
			"OpenResty/1.15.8.3", "OpenResty/1.17.8.2", "OpenResty/1.19.3.2", "OpenResty/1.19.9.1", 
			"OpenResty/1.21.4.1", "OpenResty/1.21.4.2", "OpenResty/1.25.3.1",
			
			// Cloudflare 版本
			"cloudflare", "cloudflare-nginx",
			
			// 其他常见服务器
			"LiteSpeed", "Caddy/2.6.4", "Caddy/2.7.6", "Tengine/2.3.3", "Tengine/3.0.0",
		}
		c.Header("Server", servers[rand.Intn(len(servers))])
		
		// 大幅扩展PHP版本随机化
		phpVersions := []string{
			// PHP 5.x 系列
			"PHP/5.4.16", "PHP/5.5.38", "PHP/5.6.30", "PHP/5.6.40", 
			
			// PHP 7.x 系列 (更全面)
			"PHP/7.0.33", "PHP/7.1.33", "PHP/7.2.34", "PHP/7.3.33", "PHP/7.4.3", 
			"PHP/7.4.16", "PHP/7.4.21", "PHP/7.4.28", "PHP/7.4.30", "PHP/7.4.33",
			
			// PHP 8.x 系列 (更全面)
			"PHP/8.0.0", "PHP/8.0.8", "PHP/8.0.13", "PHP/8.0.20", "PHP/8.0.28", "PHP/8.0.30",
			"PHP/8.1.0", "PHP/8.1.6", "PHP/8.1.12", "PHP/8.1.20", "PHP/8.1.27", "PHP/8.1.29",
			"PHP/8.2.0", "PHP/8.2.7", "PHP/8.2.12", "PHP/8.2.18", "PHP/8.2.20", "PHP/8.2.24",
			"PHP/8.3.0", "PHP/8.3.6", "PHP/8.3.8", "PHP/8.3.11", "PHP/8.3.12", "PHP/8.3.13",
		}
		c.Header("X-Powered-By", phpVersions[rand.Intn(len(phpVersions))])
		
		// 大幅扩展缓存控制随机化
		cacheControls := []string{
			"no-cache", "no-store", "must-revalidate", "public, max-age=3600", 
			"private, max-age=0", "public, max-age=86400", "no-cache, no-store", 
			"max-age=0, no-cache, no-store, must-revalidate", "public, max-age=31536000",
			"private, no-cache", "public, s-maxage=600", "no-transform",
		}
		c.Header("Cache-Control", cacheControls[rand.Intn(len(cacheControls))])
		
		// 随机添加更多真实的安全和业务相关头部
		securityHeaders := []string{
			"X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection", 
			"Strict-Transport-Security", "Content-Security-Policy", "Referrer-Policy",
			"X-Permitted-Cross-Domain-Policies", "X-Download-Options",
		}
		
		businessHeaders := []string{
			"X-Request-ID", "X-Correlation-ID", "X-Trace-ID", "X-Session-ID", 
			"X-API-Version", "X-Rate-Limit", "X-Cache-Status", "X-Load-Balancer",
		}
		
		// 随机添加1-3个安全头部
		numSecHeaders := rand.Intn(3) + 1
		for i := 0; i < numSecHeaders; i++ {
			headerName := securityHeaders[rand.Intn(len(securityHeaders))]
			headerValues := map[string][]string{
				"X-Content-Type-Options": {"nosniff"},
				"X-XSS-Protection": {"1; mode=block", "0"},
				"Strict-Transport-Security": {"max-age=31536000", "max-age=31536000; includeSubDomains"},
				"Content-Security-Policy": {"default-src 'self'", "script-src 'self' 'unsafe-inline'"},
				"Referrer-Policy": {"strict-origin-when-cross-origin", "no-referrer", "same-origin"},
				"X-Permitted-Cross-Domain-Policies": {"none", "master-only"},
				"X-Download-Options": {"noopen"},
			}
			if values, exists := headerValues[headerName]; exists {
				c.Header(headerName, values[rand.Intn(len(values))])
			}
		}
		
		// 随机添加1-2个业务头部
		numBizHeaders := rand.Intn(2) + 1
		for i := 0; i < numBizHeaders; i++ {
			headerName := businessHeaders[rand.Intn(len(businessHeaders))]
			// 生成随机ID
			randomID := fmt.Sprintf("%x", rand.Uint64())
			c.Header(headerName, randomID)
		}
		
		// 设置当前时间
		c.Header("Date", time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))
		c.Next()
	})

	// 使用NoRoute处理所有路径，进行SSRF检查
	r.NoRoute(func(c *gin.Context) {
		// 获取SSRF前缀
		prefixManager := security.GetInstance()
		expectedPrefix := prefixManager.GetSSRFPrefix()
		
		// 检查URL路径是否匹配随机前缀
		if strings.HasPrefix(c.Request.URL.Path, "/"+expectedPrefix) || strings.Contains(c.Request.Host, expectedPrefix) {
			// 记录SSRF请求
			clientIP := c.ClientIP()
			ipLocation, _ := ipwry.Query(clientIP)
			
			// 格式化请求头
			headers := ""
			for key, values := range c.Request.Header {
				for _, value := range values {
					headers += fmt.Sprintf("%s: %s\n", key, value)
				}
			}
			
			// 直接保存到数据库
			ssrfRecord := database.SSRFRecord{
				Method:     c.Request.Method,
				URL:        c.Request.URL.String(),
				Headers:    headers,
				Body:       "", // 暂时不记录请求体
				ClientIP:   clientIP,
				IPLocation: ipLocation,
				UserToken:  "admin",
				CreatedAt:  time.Now().Unix(),
			}
			database.InsertSSRFRecord(ssrfRecord)
		}
		
		// 无论是否匹配SSRF，都返回通用的JSON 404响应，伪装成正常的API服务
		// 随机选择不同的 JSON 错误响应格式，模拟真实的 API 服务
		jsonResponses := []string{
			`{"error":"endpoint not found","service":"multi-protocol-server"}`,
			`{"status":404,"message":"Not Found","error":"The requested resource was not found"}`,
			`{"code":404,"msg":"Resource not found","data":null}`,
			`{"success":false,"error":"Endpoint does not exist","timestamp":` + fmt.Sprintf("%d", time.Now().Unix()) + `}`,
			`{"error":{"code":404,"message":"Route not found"},"request_id":"` + fmt.Sprintf("%x", rand.Uint32()) + `"}`,
			`{"status":"error","code":404,"message":"API endpoint not available"}`,
			`{"result":"error","reason":"Invalid endpoint","status_code":404}`,
		}
		
		selectedResponse := jsonResponses[rand.Intn(len(jsonResponses))]
		c.Header("Content-Type", "application/json")
		c.Data(http.StatusNotFound, "application/json", []byte(selectedResponse))
	})
	
	return r
}