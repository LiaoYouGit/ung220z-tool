# -*- coding: utf-8 -*-
"""天邑（TEWA）su 口令生成器：输入 MAC 地址，输出 5 种算法候选。

海思平台机型（TEWA-1108V 等）用第 5 个候选。
仅用于找回自己设备的密码。
"""
import sys

from tewa import generate_a1


def main():
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    print("天邑 su 口令生成器（5 种算法，海思平台机型用第 5 个）")
    print("MAC 在光猫背面贴纸上，直接粘贴即可，如 44:D5:06:88:23:B2")
    print("输入 q 退出")
    while True:
        try:
            mac = input("\nMAC 地址: ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not mac or mac.lower() in ("q", "quit", "exit"):
            break
        cands = generate_a1(mac)
        if not cands:
            print("MAC 无效：需要 12 位十六进制（冒号/横线可有可无）")
            continue
        for i, c in enumerate(cands, 1):
            tag = "   <-- 海思平台(1108V等)用这个" if i == 5 else ""
            print("  候选%d: %s%s" % (i, c, tag))
        print()
        print("  手动开 Telnet（浏览器打开，回 status=SUCCESS 即成功）:")
        print("  http://192.168.1.1:8080/entelnet.cgi?Verification_code="
              + cands[4])
        print("  Telnet 登录后 su 提权，按候选1到5顺序试")


if __name__ == "__main__":
    main()
