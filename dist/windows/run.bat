@echo off
chcp 65001 >nul
title ung220z-tool
cd /d "%~dp0..\.."

where python >nul 2>nul
if errorlevel 1 (
    echo.
    echo [错误] 没有找到 Python。
    echo 请先安装 Python 3.8+：https://www.python.org/downloads/
    echo 安装时务必勾选 "Add Python to PATH"。
    echo.
    pause
    exit /b 1
)

python launcher.py
echo.
echo ---------------------------------------------------------------
echo 运行结束。日志文件在同目录下的 ung220z_*.log
pause
