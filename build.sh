#!/bin/bash
set -e
mkdir -p build

# Build binary for macOS
env GOOS=darwin GOARCH=amd64 go build -buildvcs=false -o build/dnslog-macos ./cmd/server
zip -j -FS build/dnslog-macos.zip build/dnslog-macos config.example.yaml


# Build binary for Linux
env GOOS=linux GOARCH=amd64 go build -buildvcs=false -o build/dnslog-linux ./cmd/server
zip -j -FS build/dnslog-linux.zip build/dnslog-linux config.example.yaml

# Build binary for Windows
env GOOS=windows GOARCH=amd64 go build -buildvcs=false -o build/dnslog-windows.exe ./cmd/server
zip -j -FS build/dnslog-windows.zip build/dnslog-windows.exe config.example.yaml
