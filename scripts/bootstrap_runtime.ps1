#Requires -Version 5.1
<#
.SYNOPSIS
  Bootstrap isolated Python 3.12 runtime under _runtime\ (strictly zero C:\ writes).
#>
[CmdletBinding()]
param(
    [switch]$ForceReinstall
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
if ($ProjectRoot.Substring(0, 2).ToUpper() -eq 'C:') {
    throw "Zero-C-drive policy violation: project root cannot reside on C: ($ProjectRoot)"
}

$RuntimeDir = Join-Path $ProjectRoot '_runtime'
$Dirs = @(
    'uv_cache', 'uv_python', 'uv_tools', 'pip_cache', 'npm_cache',
    'xdg_config', 'xdg_cache', 'xdg_data', 'gcloud_config',
    'tmp', 'logs', 'auth', 'home', 'appdata', 'localappdata', 'upstream'
)
foreach ($d in $Dirs) {
    New-Item -ItemType Directory -Force -Path (Join-Path $RuntimeDir $d) | Out-Null
}
New-Item -ItemType Directory -Force -Path (Join-Path $RuntimeDir 'home\.config\colab-cli\history') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $RuntimeDir 'home\.config\colab-monitor') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $RuntimeDir 'home\colab-runs') | Out-Null

# Lock all caches, home, and temp directories strictly under _runtime\
$env:UV_CACHE_DIR = Join-Path $RuntimeDir 'uv_cache'
$env:UV_PYTHON_INSTALL_DIR = Join-Path $RuntimeDir 'uv_python'
$env:UV_TOOL_DIR = Join-Path $RuntimeDir 'uv_tools'
$env:PIP_CACHE_DIR = Join-Path $RuntimeDir 'pip_cache'
$env:NPM_CONFIG_CACHE = Join-Path $RuntimeDir 'npm_cache'
$env:XDG_CONFIG_HOME = Join-Path $RuntimeDir 'xdg_config'
$env:XDG_CACHE_HOME = Join-Path $RuntimeDir 'xdg_cache'
$env:XDG_DATA_HOME = Join-Path $RuntimeDir 'xdg_data'
$env:CLOUDSDK_CONFIG = Join-Path $RuntimeDir 'gcloud_config'
$env:TMP = Join-Path $RuntimeDir 'tmp'
$env:TEMP = Join-Path $RuntimeDir 'tmp'
$env:TMPDIR = Join-Path $RuntimeDir 'tmp'
$env:USERPROFILE = Join-Path $RuntimeDir 'home'
$env:HOME = Join-Path $RuntimeDir 'home'
$env:APPDATA = Join-Path $RuntimeDir 'appdata'
$env:LOCALAPPDATA = Join-Path $RuntimeDir 'localappdata'
$env:COLAB_PILOT_AUTH_DIR = Join-Path $RuntimeDir 'auth'
$env:PYTHON_KEYRING_BACKEND = 'colab_pilot_keyring.IsolatedFileKeyring'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONUTF8 = '1'
$env:NO_PROXY = '127.0.0.1,localhost,::1'

# Auto-detect local Clash Verge proxy 127.0.0.1:7897 if not set
if (-not $env:HTTP_PROXY -and -not $env:HTTPS_PROXY -and -not $env:COLAB_PILOT_NO_AUTO_PROXY) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect('127.0.0.1', 7897, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(350, $false) -and $tcp.Connected) {
            $env:HTTP_PROXY = 'http://127.0.0.1:7897'
            $env:HTTPS_PROXY = 'http://127.0.0.1:7897'
        }
        $tcp.Close()
    } catch { }
}

# Locate uv executable
$uvCmd = Get-Command uv -ErrorAction SilentlyContinue
if ($uvCmd) {
    $UvExe = $uvCmd.Source
} elseif (Test-Path 'C:\Users\Aurora\.local\bin\uv.exe') {
    $UvExe = 'C:\Users\Aurora\.local\bin\uv.exe'
} else {
    throw 'uv executable not found. Please install uv or add it to PATH.'
}

$VenvDir = Join-Path $RuntimeDir 'venv'
$VenvPy = Join-Path $VenvDir 'Scripts\python.exe'
$ColabExe = Join-Path $VenvDir 'Scripts\colab.exe'
$MonitorExe = Join-Path $VenvDir 'Scripts\colab-monitor.exe'

if ($ForceReinstall -or -not (Test-Path $VenvPy)) {
    Write-Host '[bootstrap] Installing isolated Python 3.12 via uv into _runtime\uv_python ...'
    & $UvExe python install 3.12
    Write-Host '[bootstrap] Creating isolated venv at _runtime\venv ...'
    & $UvExe venv --python 3.12 --seed --clear $VenvDir
}

if ($ForceReinstall -or -not (Test-Path $ColabExe) -or -not (Test-Path $MonitorExe)) {
    $MonitorSrc = Join-Path $RuntimeDir 'upstream\colab-monitor'
    if (Test-Path (Join-Path $MonitorSrc 'pyproject.toml')) {
        $MonitorSpec = $MonitorSrc
    } else {
        $MonitorSpec = 'git+https://github.com/hohieuai/colab-monitor@v0.0.2'
    }
    Write-Host '[bootstrap] Installing google-colab-cli, colab-monitor, and pytest into _runtime\venv ...'
    & $UvExe pip install --python $VenvPy google-colab-cli pytest $MonitorSpec
}

# Register src\ via .pth so direct invocations of colab.exe / colab-monitor.exe can load IsolatedFileKeyring
$SitePackages = Join-Path $VenvDir 'Lib\site-packages'
$SrcDir = Join-Path $ProjectRoot 'src'
Set-Content -Path (Join-Path $SitePackages 'colab_pilot_src.pth') -Value $SrcDir -Encoding UTF8

# Write keyringrc.cfg inside isolated XDG & LOCALAPPDATA config dirs as belt-and-suspenders guard
$KeyringCfg = "[backend]`ndefault-keyring=colab_pilot_keyring.IsolatedFileKeyring`n"
$KrDirs = @(
    (Join-Path $RuntimeDir 'xdg_config\python_keyring'),
    (Join-Path $RuntimeDir 'localappdata\Python Keyring')
)
foreach ($kd in $KrDirs) {
    New-Item -ItemType Directory -Force -Path $kd | Out-Null
    Set-Content -Path (Join-Path $kd 'keyringrc.cfg') -Value $KeyringCfg -Encoding UTF8
}

Write-Host '[bootstrap] Done! Isolated runtime is ready under _runtime\.'
