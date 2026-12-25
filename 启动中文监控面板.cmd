@echo off
chcp 65001 >nul
setlocal EnableExtensions

echo ============================================================
echo   Colab Local Pilot — 正在一键启动全中文算力监控面板...
echo ============================================================

call "%~dp0colab-pilot.cmd" monitor --daemon --open --port 8765
if errorlevel 1 (
    echo.
    echo [错误] 启动失败，请检查上方提示或查看 _runtime\logs\monitor_daemon.txt
    pause
    exit /b 1
)

echo.
echo [完成] 中文监控面板已在后台常驻运行：http://127.0.0.1:8765/
echo [提示] 浏览器窗口已自动打开；本窗口将在 2 秒后自动关闭。
timeout /t 2 /nobreak >nul
endlocal
exit /b 0
