#!/bin/bash
export CGO_ENABLED=0
mkdir -p dist

echo "Building Windows (amd64)..."
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o dist/SubHunter-windows-amd64.exe .

echo "Building Linux (amd64)..."
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o dist/subhunter-linux-amd64 .

echo "Building Linux (arm64)..."
GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o dist/subhunter-linux-arm64 .

echo "Done. Binaries in ./dist/"
