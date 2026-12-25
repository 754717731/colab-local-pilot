@echo off
setlocal EnableExtensions

set "COLAB_PILOT_ROOT=%~dp0"
if "%COLAB_PILOT_ROOT:~-1%"=="\" set "COLAB_PILOT_ROOT=%COLAB_PILOT_ROOT:~0,-1%"
set "COLAB_PILOT_RUNTIME_DIR=%COLAB_PILOT_ROOT%\_runtime"

rem === Strict Zero-C-Drive Isolation Env Vars ===
set "UV_CACHE_DIR=%COLAB_PILOT_RUNTIME_DIR%\uv_cache"
set "UV_PYTHON_INSTALL_DIR=%COLAB_PILOT_RUNTIME_DIR%\uv_python"
set "UV_TOOL_DIR=%COLAB_PILOT_RUNTIME_DIR%\uv_tools"
set "PIP_CACHE_DIR=%COLAB_PILOT_RUNTIME_DIR%\pip_cache"
set "NPM_CONFIG_CACHE=%COLAB_PILOT_RUNTIME_DIR%\npm_cache"
set "XDG_CONFIG_HOME=%COLAB_PILOT_RUNTIME_DIR%\xdg_config"
set "XDG_CACHE_HOME=%COLAB_PILOT_RUNTIME_DIR%\xdg_cache"
set "XDG_DATA_HOME=%COLAB_PILOT_RUNTIME_DIR%\xdg_data"
set "CLOUDSDK_CONFIG=%COLAB_PILOT_RUNTIME_DIR%\gcloud_config"
set "TMP=%COLAB_PILOT_RUNTIME_DIR%\tmp"
set "TEMP=%COLAB_PILOT_RUNTIME_DIR%\tmp"
set "TMPDIR=%COLAB_PILOT_RUNTIME_DIR%\tmp"
set "USERPROFILE=%COLAB_PILOT_RUNTIME_DIR%\home"
set "HOME=%COLAB_PILOT_RUNTIME_DIR%\home"
set "APPDATA=%COLAB_PILOT_RUNTIME_DIR%\appdata"
set "LOCALAPPDATA=%COLAB_PILOT_RUNTIME_DIR%\localappdata"
set "COLAB_PILOT_AUTH_DIR=%COLAB_PILOT_RUNTIME_DIR%\auth"
set "PYTHON_KEYRING_BACKEND=colab_pilot_keyring.IsolatedFileKeyring"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "NO_PROXY=127.0.0.1,localhost,::1"
set "PYTHONPATH=%COLAB_PILOT_ROOT%\src"

set "_VENV_PY=%COLAB_PILOT_RUNTIME_DIR%\venv\Scripts\python.exe"
if not exist "%_VENV_PY%" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%COLAB_PILOT_ROOT%\scripts\bootstrap_runtime.ps1"
    if errorlevel 1 exit /b %errorlevel%
)

"%_VENV_PY%" "%COLAB_PILOT_ROOT%\src\colab_pilot.py" %*
set "_EXIT=%ERRORLEVEL%"
endlocal & exit /b %_EXIT%
