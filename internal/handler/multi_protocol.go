package handler

import (
	"bufio"
	"fmt"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
	"github.com/lanyi1998/DNSlog-GO/internal/ipwry"
	"github.com/lanyi1998/DNSlog-GO/internal/security"
	"github.com/lanyi1998/DNSlog-GO/pkg/ldap"
	"github.com/lanyi1998/DNSlog-GO/pkg/rmi"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

var (
	rmiListener  net.Listener
	ldapListener net.Listener
	serverMutex  sync.RWMutex
)

// StartRMIServer 启动独立的RMI服务器
func StartRMIServer(port int) error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}

	// 保存监听器引用
	serverMutex.Lock()
	rmiListener = listener
	serverMutex.Unlock()

	for {
		conn, err := listener.Accept()
		if err != nil {
			// 监听器被关闭时会返回错误，这是正常的
			return nil
		}

		go handleRMIConnection(conn)
	}
}

// StartLDAPServer 启动独立的LDAP服务器
func StartLDAPServer(port int) error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}

	// 保存监听器引用
	serverMutex.Lock()
	ldapListener = listener
	serverMutex.Unlock()

	for {
		conn, err := listener.Accept()
		if err != nil {
			// 监听器被关闭时会返回错误，这是正常的
			return nil
		}

		go handleLDAPConnection(conn)
	}
}

// StopRMIServer 停止RMI服务器
func StopRMIServer() {
	serverMutex.Lock()
	defer serverMutex.Unlock()

	if rmiListener != nil {
		rmiListener.Close()
		rmiListener = nil
	}
}

// StopLDAPServer 停止LDAP服务器
func StopLDAPServer() {
	serverMutex.Lock()
	defer serverMutex.Unlock()

	if ldapListener != nil {
		ldapListener.Close()
		ldapListener = nil
	}
}

// IsRMIServerRunning 检查RMI服务器是否正在运行
func IsRMIServerRunning() bool {
	serverMutex.RLock()
	defer serverMutex.RUnlock()
	return rmiListener != nil
}

// IsLDAPServerRunning 检查LDAP服务器是否正在运行
func IsLDAPServerRunning() bool {
	serverMutex.RLock()
	defer serverMutex.RUnlock()
	return ldapListener != nil
}

// handleRMIConnection 处理RMI连接
func handleRMIConnection(conn net.Conn) {
	defer conn.Close()
	defer recoverProtocolPanic("RMI", conn)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	rmiClient := rmi.Client{}
	path := rmiClient.HandleJRMI(conn, reader)

	if path != "" {
		prefixManager := security.GetInstance()
		expectedPrefix := prefixManager.GetRMIPrefix()

		// 只记录匹配随机前缀的请求
		if strings.HasPrefix(path, expectedPrefix) {
			ipStr := remoteIP(conn)
			IpLocation, _ := ipwry.Query(ipStr)

			// 直接保存到数据库
			rmiRecord := database.RMIRecord{
				Path:       path,
				ClientIP:   ipStr,
				IPLocation: IpLocation,
				UserToken:  "admin",
				CreatedAt:  time.Now().Unix(),
			}
			if err := database.InsertRMIRecord(rmiRecord); err != nil {
				fmt.Printf("Failed to insert RMI record: %v\n", err)
			}
		}
	}
}

// handleLDAPConnection 处理LDAP连接
func handleLDAPConnection(conn net.Conn) {
	defer conn.Close()
	defer recoverProtocolPanic("LDAP", conn)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	ldapClient := ldap.Client{}
	searchReq, _ := ldapClient.HandleLDAP(conn, reader)

	if searchReq != nil {
		baseObject := searchReq.BaseObject
		prefixManager := security.GetInstance()
		expectedPrefix := prefixManager.GetLDAPPrefix()

		// 只记录匹配随机前缀的请求
		if strings.HasPrefix(baseObject, expectedPrefix) {
			ipStr := remoteIP(conn)
			IpLocation, _ := ipwry.Query(ipStr)

			// 直接保存到数据库
			ldapRecord := database.LDAPRecord{
				BaseObject: baseObject,
				Filter:     fmt.Sprintf("%v", searchReq.Filter),
				Attributes: strings.Join(searchReq.Attributes, ","),
				ClientIP:   ipStr,
				IPLocation: IpLocation,
				UserToken:  "admin",
				CreatedAt:  time.Now().Unix(),
			}
			if err := database.InsertLDAPRecord(ldapRecord); err != nil {
				fmt.Printf("Failed to insert LDAP record: %v\n", err)
			}
		}
	}
}

func remoteIP(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

func recoverProtocolPanic(protocol string, conn net.Conn) {
	if recovered := recover(); recovered != nil {
		fmt.Printf("Recovered %s protocol panic from %s: %v\n%s", protocol, conn.RemoteAddr(), recovered, debug.Stack())
	}
}
