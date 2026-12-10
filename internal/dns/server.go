package dns

import (
	"errors"
	"fmt"
	"github.com/lanyi1998/DNSlog-GO/internal/config"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
	"github.com/lanyi1998/DNSlog-GO/internal/ipwry"
	"github.com/lanyi1998/DNSlog-GO/internal/logger"
	"github.com/lanyi1998/DNSlog-GO/internal/model"
	"go.uber.org/zap"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"strings"
	"sync"
	"time"
)

var DnsARecordMap = sync.Map{}
var DnsTXTRecordMap = sync.Map{}

// ListingDnsServer 监听dns端口
func ListingDnsServer() {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 53})
	if err != nil {
		logger.Logger.Error("Dns port Listen error", zap.Error(err))
		return
	}
	defer conn.Close()
	logger.Logger.Info("DNS Listing start success...")

	// 从数据库获取所有启用的域名并设置A记录
	allDomains, err := database.GetEnabledDomains()
	if err != nil {
		logger.Logger.Error("Failed to get enabled domains", zap.Error(err))
		return
	}

	// 1. 加载配置文件中的静态A记录
	for _, domain := range allDomains {
		for k, v := range config.Config.Dns.ARecord {
			err := SetARecord("", k, v, domain)
			if err != nil {
				logger.Logger.Error("DNS SetARecord error", zap.Error(err), zap.String("domain", domain))
			}
		}
	}

	// 2. 加载数据库中的记录配置
	recordConfigs, err := database.GetRecordConfigs()
	if err != nil {
		logger.Logger.Error("Failed to get record configs", zap.Error(err))
	} else {
		logger.Logger.Info("Loading record configs from database", zap.Int("count", len(recordConfigs)))
		for _, record := range recordConfigs {
			if record.RecordType == "A" {
				// 为A记录设置DNS解析
				err := SetARecord("", record.Subdomain, record.RecordValue, record.Domain)
				if err != nil {
					logger.Logger.Error("Failed to set A record from config",
						zap.Error(err),
						zap.String("domain", record.Domain),
						zap.String("subdomain", record.Subdomain),
						zap.String("value", record.RecordValue))
				} else {
					logger.Logger.Info("Set A record from config",
						zap.String("domain", record.Domain),
						zap.String("subdomain", record.Subdomain),
						zap.String("value", record.RecordValue))
				}
			} else if record.RecordType == "TXT" {
				// 为TXT记录设置DNS解析
				SetTXTRecord("", record.Subdomain, record.RecordValue, record.Domain)
				logger.Logger.Info("Set TXT record from config",
					zap.String("domain", record.Domain),
					zap.String("subdomain", record.Subdomain),
					zap.String("value", record.RecordValue))
			}
		}
	}

	workers := make(chan struct{}, 64)
	for {
		buf := make([]byte, 512)
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			logger.Logger.Error("DNS read error", zap.Error(err))
			continue
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(buf[:n]); err != nil {
			logger.Logger.Error("DNS unpack error", zap.Error(err))
			continue
		}
		workers <- struct{}{}
		go func() {
			defer func() { <-workers }()
			serverDNS(addr, conn, msg)
		}()
	}
}

func serverDNS(addr *net.UDPAddr, conn *net.UDPConn, msg dnsmessage.Message) {
	logger.Logger.Debug("Processing DNS request",
		zap.String("from", addr.String()),
		zap.Int("questions", len(msg.Questions)),
		zap.Uint16("id", msg.ID))

	if len(msg.Questions) < 1 {
		return
	}
	question := msg.Questions[0]
	var (
		queryNameStr = strings.ToLower(question.Name.String())
		queryType    = question.Type
		queryName, _ = dnsmessage.NewName(queryNameStr)
		resource     dnsmessage.Resource
	)

	logger.Logger.Debug("DNS query details",
		zap.String("query_name", queryNameStr),
		zap.String("query_type", queryType.String()),
		zap.Uint16("id", msg.ID))

	// This is an authoritative server, not a recursive resolver. Delegated
	// resolvers must be able to identify answers for our configured zones.
	msg.Authoritative = database.IsValidDomain(queryNameStr)
	msg.RecursionAvailable = false
	//过滤非绑定域名请求 - 支持多域名
	if msg.Authoritative {
		user := "admin"
		IpLocation, _ := ipwry.Query(addr.IP.String())

		// 根据实际查询类型设置记录类型
		var recordType string
		switch queryType {
		case dnsmessage.TypeA:
			recordType = "A"
		case dnsmessage.TypeAAAA:
			recordType = "AAAA"
		case dnsmessage.TypeTXT:
			recordType = "TXT"
		case dnsmessage.TypeCNAME:
			recordType = "CNAME"
		case dnsmessage.TypeMX:
			recordType = "MX"
		case dnsmessage.TypeNS:
			recordType = "NS"
		default:
			recordType = queryType.String()
		}

		dnsInfo := model.DnsInfo{
			Type:       recordType,
			Subdomain:  queryNameStr[:len(queryNameStr)-1],
			Ipaddress:  addr.IP.String(),
			Time:       time.Now().Unix(),
			IpLocation: IpLocation,
		}
		model.UserDnsDataMap.Set(user, dnsInfo)

		// 同时保存到数据库
		dbRecord := database.DnsRecord{
			QueryName:  dnsInfo.Subdomain,
			QueryType:  dnsInfo.Type,
			ClientIP:   dnsInfo.Ipaddress,
			IPLocation: dnsInfo.IpLocation,
			UserToken:  user,
			CreatedAt:  dnsInfo.Time,
		}
		if err := database.InsertDnsRecord(dbRecord); err != nil {
			logger.Logger.Error("Failed to insert DNS record to database", zap.Error(err))
		}
	}

	if msg.Authoritative && (queryType == dnsmessage.TypeNS || queryType == dnsmessage.TypeSOA) {
		if answers := apexAnswers(queryName, queryType); len(answers) != 0 {
			msg.Answers = answers
			msg.Response = true
			Response(addr, conn, msg)
			return
		}
	}

	switch queryType {
	case dnsmessage.TypeA:
		var DnsValue interface{}
		var matchedKey string
		DnsARecordMap.Range(func(key, value interface{}) bool {
			keyStr := key.(string)
			logger.Logger.Debug("Checking DNS A record", zap.String("key", keyStr), zap.String("query", queryNameStr))
			if strings.HasSuffix(queryNameStr, keyStr) {
				DnsValue = value.([4]byte)
				matchedKey = keyStr
				return false
			}
			return true
		})
		if DnsValue != nil {
			logger.Logger.Debug("Found matching A record", zap.String("key", matchedKey), zap.String("query", queryNameStr))
			resource = NewAResource(queryName, DnsValue.([4]byte))
		} else {
			// 没有找到精确匹配，尝试查询默认解析配置
			logger.Logger.Debug("No matching A record found, checking default resolution config", zap.String("query", queryNameStr))

			// 提取域名部分 - 从查询名称中提取根域名
			var targetDomain string
			queryParts := strings.Split(strings.TrimSuffix(queryNameStr, "."), ".")
			if len(queryParts) >= 2 {
				// 取最后两部分作为域名 (例如: test.dnslog.example.com -> example.com)
				targetDomain = strings.Join(queryParts[len(queryParts)-2:], ".")
			}

			logger.Logger.Debug("Extracted domain for default config lookup", zap.String("domain", targetDomain))

			// 查询默认解析配置
			defaultConfig, err := database.GetDefaultResolutionForDomain(targetDomain)
			if err == nil && defaultConfig != nil && defaultConfig.RecordType == "A" {
				// 解析IP地址
				ip := net.ParseIP(defaultConfig.RecordValue)
				if ip != nil && ip.To4() != nil {
					ipBytes := ip.To4()
					logger.Logger.Debug("Using default resolution config",
						zap.String("domain", targetDomain),
						zap.String("ip", defaultConfig.RecordValue))
					resource = NewAResource(queryName, [4]byte{ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3]})
				} else {
					logger.Logger.Warn("Invalid IP in default config, using fallback",
						zap.String("ip", defaultConfig.RecordValue))
					resource = NewAResource(queryName, [4]byte{127, 0, 0, 1})
				}
			} else {
				logger.Logger.Debug("No default resolution config found, using fallback",
					zap.String("domain", targetDomain),
					zap.Error(err))
				resource = NewAResource(queryName, [4]byte{127, 0, 0, 1})
			}
		}
	case dnsmessage.TypeTXT:
		var txtValue interface{}
		DnsTXTRecordMap.Range(func(key, value interface{}) bool {
			if strings.HasSuffix(queryNameStr, key.(string)) {
				txtValue = value.(string)
				return false
			}
			return true
		})
		if txtValue != nil {
			resource = dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  queryName,
					Class: dnsmessage.ClassINET,
					TTL:   0,
				},
				Body: &dnsmessage.TXTResource{
					TXT: []string{txtValue.(string)},
				},
			}
		} else {
			resource = dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  queryName,
					Class: dnsmessage.ClassINET,
					TTL:   0,
				},
				Body: &dnsmessage.TXTResource{
					TXT: []string{""},
				},
			}
		}
	default:
		// 对于不支持的查询类型，返回空响应而不是默认A记录
		logger.Logger.Debug("Unsupported query type, returning empty response",
			zap.String("query_type", queryType.String()),
			zap.String("query_name", queryNameStr))
		// 直接返回，不添加任何答案
		msg.Response = true
		Response(addr, conn, msg)
		return
	}

	// send response
	msg.Response = true
	logger.Logger.Debug("Before adding answer", zap.Int("existing_answers", len(msg.Answers)))
	msg.Answers = append(msg.Answers, resource)
	logger.Logger.Debug("After adding answer", zap.Int("total_answers", len(msg.Answers)))
	Response(addr, conn, msg)
}

// Return the child zone's own delegation records at its apex.
func apexAnswers(zone dnsmessage.Name, typ dnsmessage.Type) []dnsmessage.Resource {
	key := strings.TrimSuffix(zone.String(), ".")
	header := dnsmessage.ResourceHeader{Name: zone, Class: dnsmessage.ClassINET, TTL: 300}
	var answers []dnsmessage.Resource
	for _, host := range config.Config.Dns.NameServers[key] {
		server, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
		if err != nil || server.String() == "." {
			continue
		}
		if typ == dnsmessage.TypeSOA {
			mailbox, err := dnsmessage.NewName("hostmaster." + zone.String())
			if err != nil {
				return nil
			}
			return []dnsmessage.Resource{{Header: header, Body: &dnsmessage.SOAResource{
				NS: server, MBox: mailbox, Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 60,
			}}}
		}
		answers = append(answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.NSResource{NS: server}})
	}
	return answers
}

func Response(addr *net.UDPAddr, conn *net.UDPConn, msg dnsmessage.Message) {
	packed, err := msg.Pack()
	if err != nil {
		logger.Logger.Error("DNS pack error", zap.Error(err))
		return
	}
	if _, err := conn.WriteToUDP(packed, addr); err != nil {
		logger.Logger.Error("DNS write error", zap.Error(err))
	}
}

func NewAResource(query dnsmessage.Name, a [4]byte) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  query,
			Class: dnsmessage.ClassINET,
			TTL:   0,
		},
		Body: &dnsmessage.AResource{
			A: a,
		},
	}
}

// SetARecord 设置A记录 - 支持多域名
func SetARecord(token, domain, ipAddress string, targetDomain ...string) error {
	ip := net.ParseIP(ipAddress)
	if ip == nil {
		return errors.New("invalid IP address")
	}
	ipv4 := ip.To4()
	if ipv4 == nil {
		return errors.New("invalid IPv4 address")
	}
	var result [4]byte
	copy(result[:], ipv4)

	// 如果没有指定目标域名，则为所有配置的域名设置记录
	var domains []string
	if len(targetDomain) > 0 && targetDomain[0] != "" {
		domains = []string{targetDomain[0]}
	} else {
		domains = config.Config.GetAllDomains()
	}

	for _, configDomain := range domains {
		var suffix string
		if token == "" {
			suffix = fmt.Sprintf("%s.%s.", domain, configDomain)
		} else {
			// 现在使用默认子域名，不再基于用户配置
			suffix = fmt.Sprintf("%s.dnslog.%s.", domain, configDomain)
		}
		DnsARecordMap.Store(suffix, result)
	}
	return nil
}

// SetTXTRecord 设置TXT记录 - 支持多域名
func SetTXTRecord(token, domain, txt string, targetDomain ...string) {
	// 如果没有指定目标域名，则为所有配置的域名设置记录
	var domains []string
	if len(targetDomain) > 0 && targetDomain[0] != "" {
		domains = []string{targetDomain[0]}
	} else {
		domains = config.Config.GetAllDomains()
	}

	for _, configDomain := range domains {
		var suffix string
		if token == "" {
			suffix = fmt.Sprintf("%s.%s.", domain, configDomain)
		} else {
			// 现在使用默认子域名，不再基于用户配置
			suffix = fmt.Sprintf("%s.dnslog.%s.", domain, configDomain)
		}
		DnsTXTRecordMap.Store(suffix, txt)
	}
}
