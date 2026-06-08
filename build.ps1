# SubHunter build script

$env:CGO_ENABLED = "0"

Write-Host "Building Windows (amd64)..."
$env:GOOS = "windows"; $env:GOARCH = "amd64"
go build -ldflags="-s -w" -o dist/SubHunter-windows-amd64.exe .

Write-Host "Building Linux (amd64)..."
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go build -ldflags="-s -w" -o dist/subhunter-linux-amd64 .

Write-Host "Building Linux (arm64)..."
$env:GOOS = "linux"; $env:GOARCH = "arm64"
go build -ldflags="-s -w" -o dist/subhunter-linux-arm64 .

Write-Host "Done. Binaries in ./dist/"
