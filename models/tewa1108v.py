#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""天邑 TEWA-1108V / TEWA 系（中国电信定制，TEWA 引擎）

家族：TEWA（8080 运维页 + login.cgi / telandftpcfg.cmd + MAC 推算 su 口令）
用法：python3 models/tewa1108v.py -i 192.168.1.1 -m AA:BB:CC:DD:EE:FF
原理：useradmin 登录 8080 → telandftpcfg.cmd 开 Telnet（admin/admin）
      → su（MAC 推算口令候选）→ exit 退到 > → telecomadmin get 打印超密。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tewa  # noqa: E402

if __name__ == "__main__":
    sys.argv = ["tewa.py"] + sys.argv[1:]
    sys.exit(tewa.main())
