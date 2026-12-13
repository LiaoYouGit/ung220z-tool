#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""光猫超管密码提取工具 —— 菜单式打包入口。

双击 exe 后显示菜单，选择流程并执行；最终目标是拿到**超管密码**。
默认（直接回车）= 全流程：自动识别固件家族并提取超管密码。
仅限在你自己拥有并有权管理的设备上使用。
"""
import getpass
import os
import sys


def _setup_console():
    """Windows 控制台切到 UTF-8，避免中文乱码。"""
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _ask(prompt, default=""):
    """读一行；EOF/Ctrl-C 返回 None。空输入返回 default。"""
    try:
        s = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return s or default


def _ask_ip():
    return _ask("① 光猫地址 [192.168.1.1]: ", "192.168.1.1") or "192.168.1.1"


def _ask_pw():
    try:
        if sys.stdin.isatty():
            return getpass.getpass("③ 贴纸上的普通管理员密码（输入不显示）: ").strip()
        return input("③ 贴纸上的普通管理员密码: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def _pause():
    print()
    _ask("  按回车返回主菜单...")


# ─────────────────────────── 各流程 ───────────────────────────

def _tewa_flow(ip, mode):
    """天邑 TEWA 流程。mode: auto / telnet / login。返回退出码。"""
    import tewa
    mac = _ask("② 光猫 MAC（背面贴纸，冒号可有可无）: ")
    if not mac:
        print("  未输入 MAC，返回菜单")
        return 1
    if mode == "telnet":
        return tewa.extract(ip, mac, telnet_only=True)
    if mode == "login":
        pw = _ask_pw()
        if not pw:
            print("  未输入密码，返回菜单")
            return 1
        return tewa.extract(ip, mac, web_user="useradmin", web_pass=pw)
    # auto：Telnet 已开就直接提权；未开才提示密码走自动登录
    if tewa._probe(ip, 23, 8):
        print("  Telnet(23) 已开启，直接提权取超密")
        return tewa.extract(ip, mac, telnet_only=True)
    pw = _ask_pw()
    if not pw:
        print("  未输入密码，返回菜单")
        return 1
    return tewa.extract(ip, mac, web_user="useradmin", web_pass=pw)


def flow_full():
    """全流程：自动识别固件，再按家族提取超管密码。"""
    import ung220z
    ip = _ask_ip()
    fam, detail = ung220z.detect_family(ip)
    print("  → 识别结果：%s（%s）" % (fam, detail))
    if fam == "tewa":
        return _tewa_flow(ip, "auto")
    if fam == "unknown":
        print("  未识别出固件家族，建议走「只识别固件家族」看指纹，或用其它流程")
        return 9
    # 其它家族交给 ung220z 主流程分发（会按需询问账号/MAC 等）
    sys.argv = ["ung220z", "-i", ip]
    return ung220z.main()


def flow_tewa(mode):
    return _tewa_flow(_ask_ip(), mode)


def flow_su_gen():
    import su_gen
    su_gen.main()
    return 0


def flow_probe():
    import ontkit.cli as cli
    ip = _ask_ip()
    return _safe_main(cli.main, ["probe", "-H", ip])


def flow_zte():
    import ontkit.cli as cli
    ip = _ask_ip()
    return _safe_main(cli.main,
                      ["zte", "-H", ip, "-p", "8080",
                       "--mode", "factory", "--enable-telnet", "--extract"])


def flow_huawei():
    import ontkit.cli as cli
    ip = _ask_ip()
    return _safe_main(cli.main, ["huawei", "-H", ip])


def _safe_main(fn, argv):
    """调用子命令入口，捕获其可能的 sys.exit。"""
    try:
        return fn(argv) or 0
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 0
    except KeyboardInterrupt:
        print("\n  已中断")
        return 130


# ─────────────────────────── 菜单 ───────────────────────────

_MENU = [
    ("1", "全流程：自动识别固件并提取超管密码（默认）", flow_full),
    ("2", "天邑 TEWA：Telnet 已开，直接提权取超密", lambda: flow_tewa("telnet")),
    ("3", "天邑 TEWA：自动登录开 Telnet 再取超密（需贴纸账号密码）",
     lambda: flow_tewa("login")),
    ("4", "天邑 TEWA：su 口令生成器（仅算口令，输入 MAC）", flow_su_gen),
    ("5", "只识别固件家族（probe）", flow_probe),
    ("6", "中兴 ZTE：工厂模式开 Telnet 并提取", flow_zte),
    ("7", "华为 Huawei：登录流程", flow_huawei),
    ("0", "退出", None),
]


def _print_menu():
    print()
    print("=" * 54)
    print("  光猫超管密码提取工具")
    print("=" * 54)
    for key, desc, _ in _MENU:
        print("  %s) %s" % (key, desc))
    print("-" * 54)
    print("  ※ 仅限你自己的设备；MAC 与账号密码印在光猫背面贴纸")
    print("=" * 54)


def main():
    _setup_console()
    handlers = {k: fn for k, _, fn in _MENU}
    while True:
        _print_menu()
        choice = _ask("请选择流程 [1]: ", "1")
        if choice is None or choice == "0":
            return 0
        fn = handlers.get(choice)
        if fn is None:
            print("  无效选择：%s" % choice)
            continue
        try:
            rc = fn()
            print("\n  ―― 流程结束（退出码 %s）" % rc)
        except KeyboardInterrupt:
            print("\n  已中断")
        except Exception as e:
            print("\n  流程出现异常：%s: %s" % (type(e).__name__, e))
        _pause()


if __name__ == "__main__":
    try:
        sys.exit(main() or 0)
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(130)
