# Installs the configguard CLI on Windows runners (checksum + attestation verified).
$ErrorActionPreference = "Stop"
$Repo = "dennislee928/ConfigGuard"
$Dest = Join-Path $env:RUNNER_TEMP "configguard-bin"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null

if ($env:CG_BINARY) {
  Copy-Item $env:CG_BINARY (Join-Path $Dest "configguard.exe")
} else {
  $target = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
  $version = if ($env:CG_VERSION -and $env:CG_VERSION -ne "latest") { $env:CG_VERSION } else { gh release view --repo $Repo --json tagName --jq .tagName }
  if ($version -notmatch '^v[0-9]') { throw "invalid version '$version'" }
  $archive = "configguard-$version-$target.zip"
  $work = Join-Path $env:RUNNER_TEMP ("cg-" + [guid]::NewGuid())
  New-Item -ItemType Directory -Path $work | Out-Null
  gh release download $version --repo $Repo --pattern $archive --pattern SHA256SUMS --dir $work
  $expected = (Select-String -Path (Join-Path $work "SHA256SUMS") -Pattern " $([regex]::Escape($archive))$").Line.Split(" ")[0]
  $actual = (Get-FileHash (Join-Path $work $archive) -Algorithm SHA256).Hash.ToLower()
  if ($expected -ne $actual) { throw "checksum mismatch for $archive" }
  gh attestation verify (Join-Path $work $archive) --repo $Repo | Out-Null
  Expand-Archive -Path (Join-Path $work $archive) -DestinationPath $Dest -Force
}
Add-Content -Path $env:GITHUB_PATH -Value $Dest
& (Join-Path $Dest "configguard.exe") --version
