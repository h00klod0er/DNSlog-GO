package security

import (
	"crypto/x509"
	"net"
	"testing"
)

func TestGenerateEphemeralTLSConfig(t *testing.T) {
	firstConfig, firstInfo, err := GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	_, secondInfo, err := GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if firstInfo.Fingerprint == secondInfo.Fingerprint {
		t.Fatal("successive certificates must have different fingerprints")
	}
	if firstInfo.MachineDescription == "" {
		t.Fatal("machine description is empty")
	}
	privateIP := net.ParseIP(firstInfo.PrivateIP)
	if privateIP == nil || !privateIP.IsPrivate() {
		t.Fatalf("generated IP %q is not private", firstInfo.PrivateIP)
	}
	if len(firstConfig.Certificates) != 1 || len(firstConfig.Certificates[0].Certificate) != 1 {
		t.Fatal("TLS certificate was not loaded")
	}
	certificate, err := x509.ParseCertificate(firstConfig.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if certificate.Subject.CommonName != firstInfo.MachineDescription {
		t.Fatalf("certificate CN=%q, want %q", certificate.Subject.CommonName, firstInfo.MachineDescription)
	}
}
