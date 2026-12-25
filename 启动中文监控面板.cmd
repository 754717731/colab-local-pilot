@echo off
chcp 65001 >nul
setlocal EnableExtensions

echo ============================================================
echo   Colab Local Pilot — 正在以无黑框模式启动全中文算力操作台...
echo ============================================================

call "%~dp0colab-pilot.cmd" monitor --daemon --open --port 8765
if errorlevel 1 (
    echo.
    echo [错误] 启动失败，请检查上方提示或查看 _runtime\logs\monitor_daemon.txt
    pause
    exit /b 1
)

echo.
echo [完成] 中文算力操作台已由无窗口 pythonw.exe 在后台静默运行：http://127.0.0.1:8765/
echo [提示] 浏览器已自动打开；关闭本窗口不影响后台面板（关页 3 分钟后自动休眠零流量）。
timeout /t 1 /nobreak >nul
endlocal
exit /b 0
