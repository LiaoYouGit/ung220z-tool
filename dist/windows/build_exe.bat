@echo off
chcp 65001 >nul
title 构建 ung220z.exe
cd /d "%~dp0..\.."

where python >nul 2>nul
if errorlevel 1 (
    echo [错误] 未找到 Python，请先安装 Python 3.8+ 并勾选 Add to PATH
    pause & exit /b 1
)

echo [1/3] 创建虚拟环境 .venv
if not exist .venv ( python -m venv .venv )
call .venv\Scripts\activate.bat

echo [2/3] 安装 PyInstaller
python -m pip install -q --upgrade pip
python -m pip install -q pyinstaller cryptography

echo [3/3] 打包（入口 launcher.py：菜单选择流程，默认全流程）
pyinstaller --clean --noconfirm ^
  --onefile ^
  --console ^
  --name ung220z ^
  --collect-submodules ontkit ^
  --hidden-import ontkit ^
  --hidden-import ontkit.aes ^
  --hidden-import ontkit.cli ^
  --hidden-import ontkit.core ^
  --hidden-import tewa ^
  --hidden-import ung220z ^
  --hidden-import su_gen ^
  --hidden-import cryptography ^
  --hidden-import cryptography.hazmat.primitives.ciphers ^
  launcher.py

echo.
if exist dist\ung220z.exe (
    echo 构建成功：dist\ung220z.exe
    echo 双击即可运行；菜单里选流程，默认「1) 全流程」。
) else (
    echo 构建失败，请把上面的报错发出来。
)
pause
