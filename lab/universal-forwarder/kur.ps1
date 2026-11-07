# SOC Agent lab: soc_lab_forwarder uygulamasını Universal Forwarder'a kurar.
#
# Nerede çalışır : Windows VM içinde, YÖNETİCİ olarak açılmış PowerShell'de.
# Nasıl çalışır  : powershell -ExecutionPolicy Bypass -File \\VBOXSVR\socagent_lab\universal-forwarder\kur.ps1
# Ne yapar       : 1) Universal Forwarder kurulu mu bakar
#                  2) soc_lab_forwarder klasörünü forwarder'ın apps klasörüne kopyalar
#                  3) forwarder servisini yeniden başlatır (ayarlar okunur)
#                  4) host'taki Splunk'a (192.168.56.1:9997) ulaşılabiliyor mu test eder

$ErrorActionPreference = 'Stop'

$uf = 'C:\Program Files\SplunkUniversalForwarder'
if (-not (Test-Path "$uf\bin\splunk.exe")) {
    throw "Universal Forwarder bulunamadi: $uf. Once forwarder'i kur."
}

$kaynak = Join-Path $PSScriptRoot 'soc_lab_forwarder'
$hedef  = Join-Path $uf 'etc\apps\soc_lab_forwarder'

New-Item -ItemType Directory -Path $hedef -Force | Out-Null
Copy-Item -Path (Join-Path $kaynak '*') -Destination $hedef -Recurse -Force
Write-Host "1/3 Uygulama kopyalandi: $hedef"

Restart-Service -Name SplunkForwarder
Write-Host "2/3 SplunkForwarder servisi yeniden baslatildi."
Get-Service -Name SplunkForwarder | Format-Table Name, Status -AutoSize

Write-Host "3/3 Host'taki Splunk'a baglanti testi (192.168.56.1:9997):"
Test-NetConnection -ComputerName 192.168.56.1 -Port 9997 -WarningAction SilentlyContinue |
    Select-Object ComputerName, RemotePort, TcpTestSucceeded | Format-Table -AutoSize
