package security

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// PrefixManager 管理随机前缀的服务
type PrefixManager struct {
	ssrfPrefix string
	rmiPrefix  string
	ldapPrefix string
	mutex      sync.RWMutex
	
	// 前缀更新间隔（默认30分钟）
	updateInterval time.Duration
	stopChan       chan bool
}

var (
	instance *PrefixManager
	once     sync.Once
)

// GetInstance 获取PrefixManager单例
func GetInstance() *PrefixManager {
	once.Do(func() {
		instance = &PrefixManager{
			updateInterval: 30 * time.Minute, // 30分钟更新一次
			stopChan:       make(chan bool),
		}
		instance.generateAllPrefixes()
	})
	return instance
}

// generateRandomPrefix 生成指定长度的随机前缀
func (pm *PrefixManager) generateRandomPrefix(length int) string {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		// 如果随机数生成失败，使用时间戳作为备选
		return hex.EncodeToString([]byte(time.Now().String()))[:length*2]
	}
	return hex.EncodeToString(bytes)
}

// generateAllPrefixes 生成所有协议的随机前缀
func (pm *PrefixManager) generateAllPrefixes() {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()
	
	// 生成32字符长度的随机前缀
	pm.ssrfPrefix = pm.generateRandomPrefix(16)
	pm.rmiPrefix = pm.generateRandomPrefix(16)
	pm.ldapPrefix = pm.generateRandomPrefix(16)
}

// GetSSRFPrefix 获取SSRF随机前缀
func (pm *PrefixManager) GetSSRFPrefix() string {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()
	return pm.ssrfPrefix
}

// GetRMIPrefix 获取RMI随机前缀
func (pm *PrefixManager) GetRMIPrefix() string {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()
	return pm.rmiPrefix
}

// GetLDAPPrefix 获取LDAP随机前缀
func (pm *PrefixManager) GetLDAPPrefix() string {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()
	return pm.ldapPrefix
}

// Start 启动前缀管理服务，定期更新前缀
func (pm *PrefixManager) Start() {
	go func() {
		ticker := time.NewTicker(pm.updateInterval)
		defer ticker.Stop()
		
		for {
			select {
			case <-ticker.C:
				pm.generateAllPrefixes()
			case <-pm.stopChan:
				return
			}
		}
	}()
}

// Stop 停止前缀管理服务
func (pm *PrefixManager) Stop() {
	close(pm.stopChan)
}

// SetUpdateInterval 设置前缀更新间隔
func (pm *PrefixManager) SetUpdateInterval(interval time.Duration) {
	pm.updateInterval = interval
}

// GetAllPrefixes 获取所有当前前缀（用于API返回）
func (pm *PrefixManager) GetAllPrefixes() map[string]string {
	pm.mutex.RLock()
	defer pm.mutex.RUnlock()
	
	return map[string]string{
		"ssrf": pm.ssrfPrefix,
		"rmi":  pm.rmiPrefix,
		"ldap": pm.ldapPrefix,
	}
}