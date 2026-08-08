package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	// JWT密钥，启动时随机生成
	jwtSecret []byte
	
	// 错误定义
	ErrInvalidToken = errors.New("invalid token")
	ErrExpiredToken = errors.New("token expired")
	ErrTokenNotFound = errors.New("token not found")
)

// Claims JWT声明结构
type Claims struct {
	UserToken string `json:"user_token"`
	jwt.RegisteredClaims
}

// InitJWTSecret 初始化JWT密钥（启动时调用）
func InitJWTSecret() error {
	// 生成32字节随机密钥
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	jwtSecret = secret
	return nil
}

// GenerateJWT 生成JWT token
func GenerateJWT(userToken string) (string, error) {
	if len(jwtSecret) == 0 {
		return "", errors.New("JWT secret not initialized")
	}

	// 设置过期时间为24小时
	expirationTime := time.Now().Add(24 * time.Hour)
	
	claims := &Claims{
		UserToken: userToken,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "dnslog-go",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(jwtSecret)
	if err != nil {
		return "", err
	}

	return tokenString, nil
}

// ValidateJWT 验证JWT token并返回用户token
func ValidateJWT(tokenString string) (string, error) {
	if len(jwtSecret) == 0 {
		return "", errors.New("JWT secret not initialized")
	}

	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		// 验证签名方法
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return jwtSecret, nil
	})

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return "", ErrExpiredToken
		}
		return "", ErrInvalidToken
	}

	if claims, ok := token.Claims.(*Claims); ok && token.Valid {
		return claims.UserToken, nil
	}

	return "", ErrInvalidToken
}

// GetJWTSecretHex 获取JWT密钥的十六进制表示（用于调试）
func GetJWTSecretHex() string {
	if len(jwtSecret) == 0 {
		return ""
	}
	return hex.EncodeToString(jwtSecret)
}

// RefreshJWT 刷新JWT token（允许在过期后一小时内刷新）
func RefreshJWT(tokenString string) (string, error) {
	if len(jwtSecret) == 0 {
		return "", errors.New("JWT secret not initialized")
	}

	// 尝试解析token（包括过期的token）
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		return jwtSecret, nil
	})

	if err != nil {
		// 如果不是因为过期导致的错误，直接返回
		if !errors.Is(err, jwt.ErrTokenExpired) {
			return "", ErrInvalidToken
		}
	}

	if claims, ok := token.Claims.(*Claims); ok {
		// 如果token有效，直接生成新token
		if token.Valid {
			return GenerateJWT(claims.UserToken)
		}
		
		// 如果token过期，检查是否在可刷新的时间窗口内（过期后1小时内可刷新）
		if time.Since(claims.ExpiresAt.Time) <= time.Hour {
			return GenerateJWT(claims.UserToken)
		}
		
		return "", ErrExpiredToken
	}

	return "", ErrInvalidToken
}