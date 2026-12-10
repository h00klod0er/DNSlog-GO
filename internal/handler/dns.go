package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/lanyi1998/DNSlog-GO/internal/dns"
	"github.com/lanyi1998/DNSlog-GO/internal/model"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
	"net/http"
)

// GetDnsData 获取DNS数据
func GetDnsData(c *gin.Context) {
	// 获取查询参数
	subdomain := c.Query("subdomain")
	
	if subdomain != "" {
		// 如果指定了子域名参数，从数据库查询匹配的记录
		records, err := database.GetDnsRecordsBySubdomain(c.Request.Context(), subdomain)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{
				Code: http.StatusInternalServerError,
				Msg:  "Failed to query DNS records",
			})
			return
		}
		
		// 转换为前端需要的格式
		var dnsData []map[string]interface{}
		for _, record := range records {
			dnsData = append(dnsData, map[string]interface{}{
				"type":       record.QueryType,
				"subdomain":  record.QueryName,
				"ipaddress":  record.ClientIP,
				"time":       record.CreatedAt,
				"iplocation": record.IPLocation,
			})
		}
		
		c.JSON(http.StatusOK, Response{
			Code: http.StatusOK,
			Msg:  SUCCESS,
			Data: dnsData,
		})
		return
	}
	
	// 如果没有指定子域名参数，返回内存中的数据（保持向后兼容）
	userToken := c.GetString("user_token")
	if userToken == "" {
		userToken = "admin" // 默认用户
	}
	
	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: model.UserDnsDataMap.Get(userToken),
	})
}

func GetDnsDataAndClean(c *gin.Context) {
	userToken := c.GetString("user_token")
	if userToken == "" {
		userToken = "admin" // 默认用户
	}
	
	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: model.UserDnsDataMap.Get(userToken),
	})
	model.UserDnsDataMap.Clear(userToken)
}

func Clean(c *gin.Context) {
	userToken := c.GetString("user_token")
	if userToken == "" {
		userToken = "admin" // 默认用户
	}
	
	model.UserDnsDataMap.Clear(userToken)
	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}

type VerifyDnsReq struct {
	Query string `json:"query"`
}

func VerifyDns(c *gin.Context) {
	var req VerifyDnsReq
	if err := c.BindJSON(&req); err != nil {
		c.JSON(http.StatusOK, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request body",
		})
		return
	}
	
	userToken := c.GetString("user_token")
	if userToken == "" {
		userToken = "admin" // 默认用户
	}
	
	data := model.UserDnsDataMap.Get(userToken)
	for _, v := range data {
		if v.Subdomain == req.Query {
			c.JSON(http.StatusOK, Response{
				Code: http.StatusOK,
				Msg:  SUCCESS,
				Data: map[string]interface{}{
					"subdomain": v.Subdomain,
					"ipaddress": v.Ipaddress,
					"time":      v.Time,
					"type":      v.Type,
				},
			})
			return
		}
	}
	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  "Not Found",
	})
}

type BulkVerifyDnsReq struct {
	Subdomain []string `json:"subdomain"`
}

func BulkVerifyDns(c *gin.Context) {
	var req BulkVerifyDnsReq
	if err := c.BindJSON(&req); err != nil {
		c.JSON(http.StatusOK, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request body",
		})
	}
	data := model.UserDnsDataMap.Get(c.GetString("token"))
	var verifyData []string
	for _, s := range req.Subdomain {
		for _, v := range data {
			if s == v.Subdomain {
				verifyData = append(verifyData, v.Subdomain)
			}
		}
	}
	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
		Data: verifyData,
	})
}

type SetARecordReq struct {
	Domain string `json:"domain"`
	Ip     string `json:"ip"`
}

func SetARecord(c *gin.Context) {
	var req SetARecordReq
	if err := c.BindJSON(&req); err != nil {
		c.JSON(http.StatusOK, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request body",
		})
	}
	// 不指定特定域名，为所有配置的域名设置A记录
	if err := dns.SetARecord(c.GetString("token"), req.Domain, req.Ip); err != nil {
		c.JSON(http.StatusOK, Response{
			Code: http.StatusInternalServerError,
			Msg:  err.Error(),
		})
	} else {
		c.JSON(http.StatusOK, Response{
			Code: http.StatusOK,
			Msg:  SUCCESS,
		})
	}
}

type SetTXTRecordReq struct {
	Domain string `json:"domain"`
	Txt    string `json:"txt"`
}

func SetTXTRecord(c *gin.Context) {
	var req SetTXTRecordReq
	if err := c.BindJSON(&req); err != nil {
		c.JSON(http.StatusOK, Response{
			Code: http.StatusBadRequest,
			Msg:  "Invalid request body",
		})
		return
	}
	if req.Domain == "" || req.Txt == "" {
		c.JSON(http.StatusOK, Response{
			Code: http.StatusBadRequest,
			Msg:  "Domain and TXT must not be empty",
		})
		return
	}
	// 不指定特定域名，为所有配置的域名设置TXT记录
	dns.SetTXTRecord(c.GetString("token"), req.Domain, req.Txt)
	c.JSON(http.StatusOK, Response{
		Code: http.StatusOK,
		Msg:  SUCCESS,
	})
}