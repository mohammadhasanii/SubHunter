# SubHunter v1

Subdomain discovery tool written in Go. Fetches subdomains from crt.sh, checks open ports, and detects CDN providers.

## Build

```bash
# Windows
go build -o SubHunter.exe main.go

# Linux/macOS
go build -o subhunter main.go
```

## Usage

Run the binary and enter a root domain when prompted.

```
example.com      ✓
google.com       ✓
https://...      ✗
www.example.com  ✗
```

## Output

Table with: subdomain, IP, port scan results, provider, CDN status.

Ports scanned: `80, 443, 22, 21, 25, 3306, 5432`

> Port scan is skipped for domains behind a CDN.

## Requirements

Go 1.19+
