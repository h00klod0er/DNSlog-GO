package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/lanyi1998/DNSlog-GO/internal/config"
	"github.com/lanyi1998/DNSlog-GO/internal/logger"
	"go.uber.org/zap"
)

func TestStartHTTPSServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()

	previousHTTPS := config.Config.Https
	previousHTTPPort := config.Config.Http.Port
	previousLogger := logger.Logger
	t.Cleanup(func() {
		stopHTTPSServer()
		config.Config.Https = previousHTTPS
		config.Config.Http.Port = previousHTTPPort
		logger.Logger = previousLogger
	})

	logger.Logger = zap.NewNop()
	config.Config.Http.Port = port
	config.Config.Https.Enable = true

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	serverError := make(chan error, 1)
	go func() { serverError <- startHTTPSServer(handler) }()

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // The server intentionally uses a self-signed certificate.
		}},
	}
	var response *http.Response
	for attempt := 0; attempt < 20; attempt++ {
		response, err = client.Get(fmt.Sprintf("https://127.0.0.1:%d/", port))
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("request HTTPS server: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("unexpected response: status=%d body=%q", response.StatusCode, body)
	}
	if response.TLS == nil || len(response.TLS.PeerCertificates) != 1 {
		t.Fatal("expected one ephemeral TLS certificate")
	}
	stopHTTPSServer()
	select {
	case err := <-serverError:
		if err != nil && err != http.ErrServerClosed {
			t.Fatalf("HTTPS server exited with error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("HTTPS server did not stop")
	}
}
