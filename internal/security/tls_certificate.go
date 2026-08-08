package security

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

type EphemeralCertificateInfo struct {
	Fingerprint        string
	PrivateIP          string
	MachineDescription string
	NotAfter           time.Time
}

func GenerateEphemeralTLSConfig() (*tls.Config, EphemeralCertificateInfo, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, EphemeralCertificateInfo{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, EphemeralCertificateInfo{}, err
	}
	randomIP, err := randomPrivateIP()
	if err != nil {
		return nil, EphemeralCertificateInfo{}, err
	}
	description, err := randomMachineDescription()
	if err != nil {
		return nil, EphemeralCertificateInfo{}, err
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   description,
			Organization: []string{"Internal Network Services"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), randomIP},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, EphemeralCertificateInfo{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, EphemeralCertificateInfo{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, EphemeralCertificateInfo{}, err
	}
	digest := sha256.Sum256(der)
	fingerprintHex := strings.ToUpper(hex.EncodeToString(digest[:]))
	fingerprintParts := make([]string, 0, len(fingerprintHex)/2)
	for i := 0; i < len(fingerprintHex); i += 2 {
		fingerprintParts = append(fingerprintParts, fingerprintHex[i:i+2])
	}
	info := EphemeralCertificateInfo{
		Fingerprint:        strings.Join(fingerprintParts, ":"),
		PrivateIP:          randomIP.String(),
		MachineDescription: description,
		NotAfter:           template.NotAfter,
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, info, nil
}

func randomPrivateIP() (net.IP, error) {
	bytes := make([]byte, 3)
	if _, err := rand.Read(bytes); err != nil {
		return nil, err
	}
	switch bytes[0] % 3 {
	case 0:
		return net.IPv4(10, bytes[1], bytes[2], 1+bytes[0]%254), nil
	case 1:
		return net.IPv4(172, 16+bytes[1]%16, bytes[2], 1+bytes[0]%254), nil
	default:
		return net.IPv4(192, 168, bytes[1], 1+bytes[2]%254), nil
	}
}

func randomMachineDescription() (string, error) {
	roles := []string{"gateway", "resolver", "storage", "monitor", "controller", "worker"}
	sites := []string{"branch", "office", "lab", "edge", "internal", "backup"}
	randomBytes := make([]byte, 4)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%s-%s", sites[int(randomBytes[0])%len(sites)], roles[int(randomBytes[1])%len(roles)], hex.EncodeToString(randomBytes[2:])), nil
}
