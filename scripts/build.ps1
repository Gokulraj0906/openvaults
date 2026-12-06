<#
.SYNOPSIS
  Build OpenVault on Windows without make.
.EXAMPLE
  .\scripts\build.ps1                 # bin\openvault.exe for this machine
  .\scripts\build.ps1 -Release        # every OS/arch into dist\ with SHA256SUMS
  .\scripts\build.ps1 -Test           # vet + tests first
#>
param([switch]$Release, [switch]$Test, [string]$Version = "")
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

if (-not $Version) {
    $Version = (git describe --tags --always --dirty 2>$null)
    if (-not $Version) { $Version = "0.1.0-dev" }
}
$ldflags = "-s -w -X github.com/gokulraj0906/openvaults/internal/core.Version=$Version"
$env:CGO_ENABLED = "0"

if ($Test) {
    go vet ./...; if ($LASTEXITCODE) { exit $LASTEXITCODE }
    go test ./...; if ($LASTEXITCODE) { exit $LASTEXITCODE }
}

if (-not $Release) {
    go build -trimpath -ldflags $ldflags -o bin\openvault.exe ./cmd/openvault
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    Write-Host "built bin\openvault.exe ($Version)"
    exit 0
}

$platforms = "linux/amd64","linux/arm64","linux/arm","linux/riscv64","darwin/amd64","darwin/arm64",
             "windows/amd64","windows/arm64","freebsd/amd64","freebsd/arm64","openbsd/amd64","netbsd/amd64"
New-Item -ItemType Directory -Force dist | Out-Null
foreach ($p in $platforms) {
    $os, $arch = $p.Split("/")
    $ext = if ($os -eq "windows") { ".exe" } else { "" }
    $out = "dist/openvault_${Version}_${os}_${arch}$ext"
    Write-Host "building $out"
    $env:GOOS = $os; $env:GOARCH = $arch
    go build -trimpath -ldflags $ldflags -o $out ./cmd/openvault
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
Remove-Item Env:GOOS, Env:GOARCH
Get-ChildItem dist -File | Where-Object Name -ne "SHA256SUMS" | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
} | Set-Content -Encoding ascii dist/SHA256SUMS
Write-Host "wrote dist\SHA256SUMS"
