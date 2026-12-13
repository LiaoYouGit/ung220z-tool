#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tewa_tool.py -- 天邑 TEWA 系电信光猫（TEWA-1108V 等）telecomadmin 超密提取

流程按社区公开实现移植（来源：invinciberry/tewa-modem-extractor，
恩山论坛 thread-8420737 / 8405313 实测帖）：
  1. 开 Telnet（二选一）
     A. Telnet 已开（23 可连）→ 直接进入第 2 步，无需网页账号
     B. 未开 → 运维页 http://<ip>:8080 自动登录后开 Telnet
        · 老固件：POST /login.cgi（口令 base64）→ 回显 sessionKey
          → GET /telandftpcfg.cmd?action=add&...&sessionKey=...
        · 新固件（本机型）：登录页 /usr_logon.html 用 CryptoJS-AES 登录
          （POST session_key_show.cgi 取 Sessionkey 头 → POST web_login_exe.cgi，
           web_login_password = iv_hex + AES-256-CBC 密文）→
          GET /entelnet.cgi?Verification_code=<su口令候选>
  2. Telnet admin/admin（部分固件 telnetadmin）→ su
     → 依次尝试由 MAC 推算的 su 口令（generate_a1，5 个候选）→ 提权到 #
  3. telecomadmin get → 输出 TeleAccountPassword / passwd=<超密>

需要输入：光猫背面贴纸上的 MAC 地址 + 普通管理员账号密码（一般是 useradmin）。
仅限在你自己拥有并有权管理的设备上使用。
"""

import argparse
import base64
import getpass
import json
import os
import re
import socket
import sys
import time
import urllib.parse

from ontkit.aes import aes_cbc_encrypt
from ontkit.core import Http, Telnet, log

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

WEB_PORT = 8080
WEB_USER_DEFAULT = "useradmin"

# --------------------------------------------------------------------------
# su 口令推算（generate_a1，社区公开算法，按 MAC 生成 5 个候选）
# --------------------------------------------------------------------------
_CTS = (
    "QbNUTaMecPWVSKdCgXIJRrsfYXwyqpvnDHWzQuPmAGtAxRTphBcwBnNkjbFmvVMqa"
    "FkEutSrDCxsCKjBzEyDEUJTZfHZghMHYFdeASGNaUgFtdbYRkshJHkFNXMcKdfw",
    "NXMcKdfwRkshJHkFaUgFtdbYYFdeASGNZfHZghMHzEyDEUJTDCxsCKjBaFkEutSrj"
    "bFmvVMqhBcwBnNkAGtAxRTpDHWzQuPmYXwyqpvngXIJRrsfcPWVSKdCQbNUTaMe",
    "eMaTUNbQCdKSVWPcfsrRJIXgnvpqywXYmPuQzWHDpTRxAtGAkNnBwcBhqMVvmFbjr"
    "StuEkFaBjKCsxCDTJUEDyEzHMhgZHfZNGSAedFYYbdtFgUaFkHJhskRwfdKcMXN",
    "CbntTaMGFPWTSkdCtXIYRrsfaXyyqpvRbHWAJuPSAGtacRTpVKcmBnNevbFMvSMPD"
    "FkEuRSDXCssCKjszEyDEUJCZfckghBHYFseASaNaUgFPfbYRLSubTkFKXMcKdfH",
    "gXIJRrsfNXMcKdfwYXwZqpvnQuPmDHWzAGtQxRTpjbFmvVMqDCxsjBCKzEyDEUJTH"
    "bCwBnIkZfHZghMHYASGFdeNcPWVSKdCaUgFtdbYRkshJHkFQbNUTaMeaFkLutSr",
)


def generate_a1(mac_str):
    """由 MAC 推算 su 口令候选；返回 5 个 8 字符字符串，MAC 无效返回 []。"""
    hex_clean = "".join(c for c in (mac_str or "").upper() if c in "0123456789ABCDEF")
    if len(hex_clean) < 12:
        return []
    v19 = [ord(c) for c in reversed(hex_clean[-8:])]
    v10 = next(((c - 48 | j) for j, c in enumerate(v19) if 49 <= c <= 57), 5)
    results = [[] for _ in _CTS]
    for k in range(len(v19)):
        v15 = v19[k] & v19[7 - k] if k < 4 else v19[k] | v19[k - 4]
        v16 = v15 + v10
        if v16 > 127:
            v16, v10 = k, k
        for i in range(len(_CTS)):
            results[i].append(_CTS[i][v16])
        v10 += max(k, 1)
    return ["".join(lst) for lst in results]


# --------------------------------------------------------------------------
# 第 1 步：8080 运维页登录 + 开 Telnet
# --------------------------------------------------------------------------
_SESSION_KEY_RES = (
    r"var\s+set3_sessionKey\s*=\s*['\"]?(\w+)",
    r"var\s+sessionKey\s*=\s*['\"]?(\w+)",
    r"[Ss]ession[Kk]ey\s*['\"]?\s*[:=]\s*['\"]?(\w{5,})['\"]?",
)


def _find_session_key(*pages):
    for page in pages:
        if not page:
            continue
        for pat in _SESSION_KEY_RES:
            m = re.search(pat, page)
            if m:
                return m.group(1)
    return None


def _diag(tag, page, limit=500):
    """把页面片段写进日志，便于现场适配固件差异。"""
    if not page:
        return
    snippet = " ".join(page[:limit].split())
    log("DIAG", "%s 片段: %s" % (tag, snippet))


# --------------------------------------------------------------------------
# 本固件 AES 登录（登录页 /usr_logon.html → POST /web_login_exe.cgi）
# 与老版 login.cgi（base64 口令）不同：本固件用 CryptoJS-AES-256-CBC，
# 字段 web_login_password = iv_hex + 密文_hex，web_login_name = base64(用户名)，
# 且每个请求要带 session_key_show.cgi 返回的 Sessionkey 头。
# --------------------------------------------------------------------------
def _json_data(text):
    """设备 JSON 回调取的是 ret.data；兼容无 data 包裹的响应。"""
    try:
        obj = json.loads((text or "").strip())
    except Exception:
        return None
    if isinstance(obj, dict) and isinstance(obj.get("data"), dict):
        return obj["data"]
    return obj if isinstance(obj, dict) else None


def _tewa_key_hex(pwd):
    """复刻前端 encryted_pwd 的密钥派生：每字符 2 位 hex，补 0 到 64 位。"""
    k = "".join("%02x" % (ord(c) & 0xff) for c in pwd)
    return (k + "0" * 64)[:64]


def _tewa_encrypt(pwd):
    """web_login_password 的值：iv(32hex) + AES-256-CBC 密文(hex)。"""
    key = bytes.fromhex(_tewa_key_hex(pwd))
    iv = os.urandom(16)
    return (iv + aes_cbc_encrypt(key, iv, pwd.encode("utf-8"))).hex()


def login_aes_web(cli, web_user, web_pass, timeout=8):
    """用贴纸上的普通管理员账号密码走本固件 AES 登录。

    成功返回 True（会话 Cookie + Sessionkey 头已挂到 cli）；失败返回 False。
    连错 3 次会锁定，调用前务必确认凭据正确（空凭据直接返回 False）。"""
    if not web_user or not web_pass:
        return False
    resp, status = cli.post("/session_key_show.cgi", b"")
    data = _json_data(resp) or {}
    sk = data.get("session_key") or data.get("sessionKey")
    if sk:
        cli.set_header("Sessionkey", sk)
        log("WEB", "取得 session key（%d 字符）" % len(sk))
    else:
        log("WARN", "未取得 session key（HTTP %d），仍尝试登录" % status)

    body = urllib.parse.urlencode({
        "web_login_name": base64.b64encode(web_user.encode("utf-8")).decode("ascii"),
        "web_login_password": _tewa_encrypt(web_pass),
    })
    resp, status = cli.post("/web_login_exe.cgi", body,
                            ctype="application/x-www-form-urlencoded")
    result = (_json_data(resp) or {}).get("result", "")
    log("WEB", "web_login_exe → result=%s（HTTP %d）" % (result or "?", status))
    if result in ("success_telecomadmin", "success_useradmin"):
        log("WEB", "AES 登录成功（%s）" % result)
        return True
    hints = {
        "invalid_username": "用户名不存在——核对贴纸账号（一般 useradmin）",
        "bad_password": "密码错误——核对贴纸密码",
        "invalid_password": "密码错误——核对贴纸密码",
        "three_error_login": "已触发三次错误锁定，请等 10~30 分钟再试",
        "one_user_login": "该账号已在别处登录，先退出其它会话",
        "telecomadmin_disabled_err": "telecomadmin 账号被禁用",
        "useradmin_disabled_err": "useradmin 账号被禁用",
    }
    if result in hints:
        log("WARN", hints[result])
    else:
        _diag("web_login_exe", resp or "", 300)
    return False


def login_and_enable_telnet(ip, port, web_user, web_pass, timeout=8,
                            session_key=None, candidates=None, mac_hint=""):
    """返回 (Http客户端, 验证通过的校验码或 None)。"""
    cli = Http("http://%s:%d" % (ip, port), timeout=timeout)
    login_page, lp_status = cli.get("/login.html")  # 预热会话（拿 Cookie）
    aes_ok = False
    if (not session_key and lp_status != 200
            and not _find_session_key(login_page)):
        # 本固件登录页是 AES 版（/usr_logon.html → web_login_exe.cgi）：
        # 用贴纸上的普通管理员账号密码自动登录，再开 Telnet
        if web_user and web_pass:
            log("WEB", "login.html 非标准页（HTTP %d），走本固件 AES 登录" % lp_status)
            aes_ok = login_aes_web(cli, web_user, web_pass, timeout)
        if not aes_ok:
            log("HINT", "未自动登录；Telnet 已开可用 -t，或提供浏览器 Cookie 用 --cookie")
            return None, None

    key = None
    if session_key:
        key = session_key.strip()
        log("WEB", "使用手动提供的 sessionKey=%s" % key)
    elif not aes_ok:
        sk0 = _find_session_key(login_page)
        if sk0:
            log("WEB", "login.html 预置 sessionKey=%s" % sk0)

        pwd_b64 = base64.b64encode(web_pass.encode("utf-8")).decode("ascii")
        variants = [{"username": web_user, "password": pwd_b64}]
        if sk0:
            variants.append({"username": web_user, "password": pwd_b64,
                             "sessionKey": sk0})
        variants.append({"username": web_user, "password": web_pass})

        page, status = "", 0
        for i, body in enumerate(variants):
            page, status = cli.post_form("/login.cgi", body)
            key = _find_session_key(page, login_page)
            if key:
                log("WEB", "登录成功（变体 %d/%d）sessionKey=%s"
                    % (i + 1, len(variants), key))
                break
            if "密码错误" in (page or "") or "用户名或密码" in (page or ""):
                log("WARN", "Web 登录失败——运维页账号或密码不对（HTTP %d）" % status)
                log("HINT", "账号密码在光猫背面贴纸上，一般是 useradmin")
                log("HINT", "连错 3 次会锁定，请核对贴纸后等 10~30 分钟再试")
                return None, None
            if "login.html" in (page or "")[:120].lower():
                break                                # 被踢回登录页，别再烧次数
        if not key:
            log("WARN", "login.cgi 响应（HTTP %d）里没找到 sessionKey" % status)
            _diag("login.html", login_page or "")
            _diag("login.cgi", page or "")
            if not sk0:
                log("HINT", "重跑本工具选 s 手动输入 sessionKey，")
                log("HINT", "或选 t（若你已在浏览器里手动开好 Telnet）")
                return None, None
            key = sk0                                # 用预置 key 继续碰运气
            log("INFO", "改用 login.html 预置 sessionKey=%s 继续" % key)

    if aes_ok:
        # AES 登录成功后直接走 entelnet.cgi（校验码=su 候选）开 Telnet
        cli2, verified = _try_entelnet_cgi(cli, ip, key, candidates, timeout,
                                           mac_hint=mac_hint)
        if cli2 is not None:
            return cli2, verified
        log("WARN", "已登录但 entelnet.cgi 未开启 Telnet，检查 23 端口是否已开")
        return cli, None

    qs = urllib.parse.urlencode({
        "action": "add",
        "telusername": "admin", "telpwd": "admin", "telport": 23, "telenable": 1,
        "ftpusername": web_user, "ftppwd": "ftpadmin", "ftpport": 21, "ftpenable": 1,
        "sessionKey": key,
    })
    resp, status = cli.get("/telandftpcfg.cmd?" + qs)
    if status != 200 or "login.html" in (resp or "")[:120].lower():
        # 1108V 等固件没有 telandftpcfg.cmd（boa 回 400），改试 POST 与 enableTelnet
        log("INFO", "GET telandftpcfg.cmd 失败（HTTP %d），尝试 POST 变体" % status)
        resp, status = cli.post_form("/telandftpcfg.cmd", dict(urllib.parse.parse_qsl(qs)))
        if status == 200 and "login.html" not in (resp or "")[:120].lower():
            log("WEB", "POST telandftpcfg.cmd 成功，Telnet(23)/FTP(21) 已开启")
            return cli, None
        # 1108V 实测：entelnet.cgi?Verification_code=<su口令候选> 才是开启接口
        log("WARN", "telandftpcfg.cmd 两种方式都被拒（GET/POST），"
                    "改试 entelnet.cgi（校验码=su 口令候选）")
        cli2, verified = _try_entelnet_cgi(cli, ip, key, candidates, timeout,
                                           mac_hint=mac_hint)
        if cli2 is not None:
            return cli2, verified
        log("INFO", "entelnet.cgi 未通过，最后分析 enableTelnet.html")
        return _try_enable_telnet_page(cli, ip, port, key, timeout)
    log("WEB", "Telnet(23)/FTP(21) 已开启")
    return cli, None


def _try_entelnet_cgi(cli, ip, key, candidates, timeout=8, mac_hint=""):
    """1108V/海思平台路径（恩山 8416453、路由网 luyouwang.net/15578 实测）：

    ① GET /entelnet.cgi（不带参数）→ 回显 BaseMac=(...)，可核对贴纸 MAC
    ② GET /entelnet.cgi?Verification_code=<su口令> → status=SUCCESS 开 Telnet
    校验码 = MAC 推算的 su 口令；海思平台机型用第 5 个候选（第 5 张表）。
    错误口令回 Verification code Error!；关闭 Telnet 用 /distelnet.cgi。
    返回 (cli, 验证码) 或 (None, None)。"""
    if not candidates:
        return None, None
    # 不带参数先探一下：确认接口存在 + 核对设备自报 MAC
    resp, status = cli.get("/entelnet.cgi")
    body = (resp or "")
    if status == 200 and "error" not in body.lower():
        m = re.search(r"BaseMac=\(?\s*([0-9A-Fa-f]{12})\s*\)?", body)
        if m:
            mac_seen = m.group(1).upper()
            log("DIAG", "entelnet.cgi 在线，设备自报 BaseMac=%s" % mac_seen)
            mine = "".join(c for c in (mac_hint or "").upper()
                           if c in "0123456789ABCDEF")[-12:]
            if mine and mac_seen != mine:
                log("WARN", "设备自报 MAC(%s) ≠ 输入 MAC(%s)，候选改用自报 MAC 重算"
                    % (mac_seen, mine))
                extra = generate_a1(mac_seen)
                if extra:
                    candidates = extra + [c for c in candidates if c not in extra]
        else:
            _diag("entelnet.cgi", body, 300)
    # 海思平台（第 5 种算法=第 5 张表）排最前——TEWA-7161U 实测用它
    order = (candidates[4:5] + candidates) if len(candidates) >= 5 else list(candidates)
    seen = []
    for cand in order:
        if cand in seen:
            continue                        # 算法可能产出重复候选，只试一次
        seen.append(cand)
        url = "/entelnet.cgi?Verification_code=" + urllib.parse.quote(cand)
        resp, status = cli.get(url)
        body = (resp or "")
        if status == 200 and ("login-html" in body or "usr_logon" in body
                              or 'name="loginform"' in body):
            log("WARN", "entelnet.cgi 返回登录页 → 需要已登录会话（用 --cookie 提供）")
            return None, None
        if status == 200 and "error" not in body.lower():
            # 实机成功响应 status=SUCCESS；再探测 23 端口确认真的开了
            log("INFO", "entelnet.cgi 接受候选 %s（HTTP 200%s），探测 23 端口..."
                % (cand, "，status=SUCCESS" if "success" in body.lower() else ""))
            for _ in range(5):
                if _probe(ip, 23, timeout):
                    log("WEB", "校验码 %s 验证通过，Telnet(23) 已开启" % cand)
                    return cli, cand
                time.sleep(2)
            log("WARN", "HTTP 200 但 23 端口没开，继续下一候选")
            continue
        log("INFO", "候选 %s 被拒（HTTP %d）" % (cand, status))
        if "erification" in body or "error" in body.lower():
            log("DIAG", "响应: %s" % " ".join(body[:200].split()))
        else:
            _diag("entelnet.cgi", body, 300)
    log("WARN", "所有 su 口令候选都被 entelnet.cgi 拒绝（Verification code Error）")
    log("HINT", "浏览器逐个试：http://%s:%d/entelnet.cgi?Verification_code=<候选>"
        % (ip, 8080))
    log("HINT", "不带参数访问 /entelnet.cgi 可看设备自报 BaseMac（核对贴纸）")
    log("HINT", "海思平台机型正确候选一般是第 5 个（第 5 张表）；全部被拒说明")
    log("HINT", "固件又换了算法，可查恩山 thread-8416453 或路由网 15578 帖")
    return None, None


def _try_enable_telnet_page(cli, ip, port, key, timeout=8):
    """最后兜底：分析 enableTelnet.html，能自动开就开，开不了给出浏览器指引。"""
    resp, status = cli.get("/enableTelnet.html")
    if status != 200:
        log("WARN", "/enableTelnet.html 不存在（HTTP %d）" % status)
        log("HINT", "浏览器手动逐个试 su 口令候选：")
        log("HINT", "http://%s:%d/entelnet.cgi?Verification_code=<su候选>"
            % (ip, port))
        log("HINT", "哪个候选打开后重跑本工具，模式选择处输入 t（跳过 Web 阶段）")
        return None, None
    _diag("enableTelnet.html", resp or "", 800)
    page = resp or ""
    # 页面里引用的接口（.cgi/.cmd）
    endpoints = sorted(set(re.findall(r'[A-Za-z0-9_./-]+\.(?:cgi|cmd)', page)))
    for ep in endpoints:
        log("DIAG", "页面引用接口: %s" % ep)
    # 找带 telnet 字样的提交地址，自动带上 key 试一次 GET
    links = re.findall(r"""(?:action|href|location(?:\.href)?\s*=)\s*[:=]?\s*["']?
                           ([^"'>\s]*(?:[Tt]elnet)[^"'>\s]*)""", page, re.X)
    for link in links:
        url = link if link.lower().startswith(("http", "/")) else "/" + link
        if "sessionKey" not in url:
            url += ("&" if "?" in url else "?") + "sessionKey=" + key
        log("INFO", "尝试页面提供的开启地址: %s" % url)
        r2, st2 = cli.get(url)
        if st2 == 200 and "login.html" not in (r2 or "")[:120].lower():
            log("WEB", "Telnet 已通过 %s 开启（HTTP 200）" % url.split("?")[0])
            return cli, None
        log("WARN", "%s → HTTP %d" % (url.split("?")[0], st2))
    if not links:
        log("WARN", "enableTelnet.html 是交互页面，工具无法自动开启")
    log("HINT", "浏览器登录 8080 后打开 http://%s:%d/enableTelnet.html "
                "按页面按钮开启 Telnet" % (ip, port))
    log("HINT", "开启后重跑本工具，模式选择处输入 t（跳过 Web 阶段）")
    return None, None


# --------------------------------------------------------------------------
# 第 2 步：Telnet 提权 + telecomadmin get
# --------------------------------------------------------------------------
def _connect_telnet(ip, timeout=8, retries=10):
    """telnetd 刚启动需要几秒，最多重试 10 次。"""
    for attempt in range(retries):
        try:
            return Telnet(ip, 23, timeout=timeout)
        except OSError:
            if attempt < retries - 1:
                time.sleep(2)
    return None


def _shell_login(tn, user, pw):
    if not tn.read_until_any(["ogin:", "sername:"], 10):
        return False
    tn.buf = ""
    tn.send(user)
    if tn.read_until_any(["assword:"], 6) != "assword:":
        return False
    tn.buf = ""
    tn.send(pw)
    # 提示符可能是 $（busybox）/ #（root）/ >（应用 CLI）
    return bool(tn.read_until_any(["$", "#", ">"], 8))


# telecomadmin get 的回显格式（社区两种实测）：
#   老固件  passwd=<超密>
#   海思新固件（TEWA-7161U 等）  TeleAccountPassword=<超密>
_PASSWD_RES = (
    r"passwd=(\S+)",
    r"TeleAccountPassword=(\S+)",
)


def _app_get_pwd(tn):
    """在当前提示符下直接敲 telecomadmin get。

    部分天邑固件（jonirrings/xor issue#24）telnet 登录后即是应用 CLI，
    不需要 su 就能执行；在任何提示符下尝试都无害。"""
    tn.buf = ""
    tn.send("telecomadmin get")
    tn.read_for(6)
    for pat in _PASSWD_RES:
        m = re.search(pat, tn.buf)
        if m:
            return m.group(1)
    return None


def _su_to_root(tn, candidates):
    for pwd in candidates:
        log("SU", "尝试 su 口令 %s" % pwd)
        tn.buf = ""
        tn.send("su")
        tn.read_until_any(["assword", "ocked", "$"], 8)
        text = tn.buf
        if "ocked" in text and "assword" not in text:
            m = re.search(r"after\s+(\d+)\s*second", text, re.I)
            wait = int(m.group(1)) + 1 if m else 5
            log("SU", "su 被临时锁定，等 %d 秒" % wait)
            time.sleep(wait)
            tn.read_for(2)
            tn.buf = ""
            tn.send("su")
            tn.read_until_any(["assword", "ocked"], 8)
            text = tn.buf
        if "assword" not in text:
            log("SU", "未出现密码提示，跳过")
            continue
        tn.buf = ""
        tn.send(pwd)
        got = tn.read_until_any(["# ", "\r#", "incorrect", "$"], 10)
        if got in ("# ", "\r#"):
            log("SU", "su 提权成功")
            return True
        time.sleep(2)                            # 错误口令稍等，防限速
    return False


def _get_telecomadmin(tn):
    # 大多数固件在 root(#) 提示符下直接 `telecomadmin get` 即回显超密；
    # 少数固件需 exit 退到应用 CLI(>) 再取。先试当前提示符，失败再兜底。
    tn.buf = ""
    tn.send("telecomadmin get")
    tn.read_for(6)
    for pat in _PASSWD_RES:
        m = re.search(pat, tn.buf)
        if m:
            return m.group(1)
    tn.buf = ""
    tn.send("exit")                              # 退 busybox，提示符变 >
    tn.read_until_any([">"], 15)
    tn.buf = ""
    tn.send("telecomadmin get")
    tn.read_for(6)
    for pat in _PASSWD_RES:
        m = re.search(pat, tn.buf)
        if m:
            return m.group(1)
    return None


def telnet_extract(ip, candidates, timeout=8):
    log("TELNET", "连接 %s:23 ..." % ip)
    tn = _connect_telnet(ip, timeout)
    if tn is None:
        log("WARN", "连不上 23 端口（Telnet 可能未开成功，或被网络拦截）")
        return None
    try:
        ok = False
        for tu, tp in (("admin", "admin"), ("telnetadmin", "telnetadmin")):
            log("TELNET", "登录 %s / %s" % (tu, tp))
            if _shell_login(tn, tu, tp):
                ok = True
                break
            log("WARN", "%s 登录被拒" % tu)
            try:
                tn.close()
            except Exception:
                pass
            time.sleep(1)
            tn = _connect_telnet(ip, timeout)
            if tn is None:
                return None
        if not ok:
            log("WARN", "Telnet 账号均登录失败")
            return None
        # ── 免 su 快速路径（零风险，先于 su 尝试）──
        pwd = _app_get_pwd(tn)
        if pwd:
            log("OK", "登录后直接取到超密（该固件不需要 su 提权）")
            return pwd
        log("INFO", "尝试免 su 的「;」回车技巧（来源 jonirrings/xor issue#24）")
        tn.buf = ""
        tn.send(";")
        tn.read_for(3)
        pwd = _app_get_pwd(tn)
        if pwd:
            log("OK", "「;」技巧后直接取到超密（绕过了命令过滤）")
            return pwd
        # ── 常规路径：su 提权 ──
        if not _su_to_root(tn, candidates):
            # su 全部失败 → 当前提示符下最后再试一次应用命令
            pwd = _app_get_pwd(tn)
            if pwd:
                log("OK", "su 未成功但应用命令直接返回了超密")
                return pwd
            log("WARN", "su 口令候选全部失败（MAC 可能抄错，或固件换了算法，")
            log("WARN", "比如海思平台版；可到恩山 thread-8416453 查对应算法）")
            return None
        pwd = _get_telecomadmin(tn)
        if not pwd:
            log("WARN", "telecomadmin get 未返回 passwd=/TeleAccountPassword=")
        return pwd
    finally:
        tn.close()


# --------------------------------------------------------------------------
# 编排
# --------------------------------------------------------------------------
def extract(ip, mac, web_user=WEB_USER_DEFAULT, web_pass="",
            timeout=8, web_port=WEB_PORT, session_key=None, telnet_only=False,
            cookie=None):
    candidates = generate_a1(mac)
    if not candidates:
        log("WARN", "MAC 无效（至少要 12 个十六进制字符）")
        return 1
    log("INFO", "目标 %s  MAC=%s" % (ip, mac.upper()))
    log("SU", "su 口令候选：%s" % "  ".join(candidates))

    if web_port not in (80, 8080) or not _probe(ip, web_port, timeout):
        web_port = 8080 if _probe(ip, 8080, timeout) else (
            80 if _probe(ip, 80, timeout) else 0)
    if not web_port:
        log("WARN", "80/8080 均不可达，检查网络")
        return 2
    log("PROBE", "运维页端口 :%d" % web_port)

    verified = None
    cli = None
    if telnet_only:
        log("INFO", "跳过 Web 阶段（按 Telnet 已手动开启处理）")
    elif _probe(ip, 23, timeout):
        # 关键：Telnet 已开时绝不再尝试登录，避免白白消耗登录次数被锁
        log("INFO", "Telnet(23) 已开启，跳过 Web 登录，直接提权取超密")
    elif cookie:
        # 已提供浏览器登录后的 Cookie：直接用 5 个 su 候选逐个打 entelnet.cgi
        log("INFO", "使用已登录 Cookie，逐个用 su 候选尝试 entelnet.cgi 开启 Telnet")
        cli = Http("http://%s:%d" % (ip, web_port), timeout=timeout)
        cli.set_cookie(cookie)
        cli, verified = _try_entelnet_cgi(cli, ip, None, candidates, timeout,
                                          mac_hint=mac)
        if cli is None:
            log("WARN", "entelnet.cgi 未开启 Telnet（Cookie 失效/无权限），检查 23 端口")
    else:
        cli, verified = login_and_enable_telnet(ip, web_port, web_user, web_pass,
                                                timeout, session_key=session_key,
                                                candidates=candidates, mac_hint=mac)
        if cli is None and not session_key and not _probe(ip, 23, timeout):
            # 自动拿不到 sessionKey 且 Telnet 未开 → 允许现场手动输入
            try:
                manual = input(
                    "  手动输入 sessionKey（浏览器登录 8080 后按 Ctrl+U 查源码，"
                    "搜 sessionKey；直接回车=放弃）: ").strip()
            except (EOFError, KeyboardInterrupt):
                manual = ""
            if manual:
                cli, verified = login_and_enable_telnet(
                    ip, web_port, web_user, web_pass, timeout,
                    session_key=manual, candidates=candidates, mac_hint=mac)
        if cli is None:
            log("WARN", "Web 阶段未成功（可能需要 --cookie，或已在浏览器开好 Telnet）")

    # entelnet.cgi 验证通过的校验码就是 su 口令，排到候选最前面
    if verified:
        candidates = [verified] + [c for c in candidates if c != verified]

    # Web 阶段未成功时，只要 Telnet(23) 已开，也可直接提权取超密
    if cli is None and not telnet_only and not _probe(ip, 23, timeout):
        log("WARN", "Telnet(23) 未开启；先浏览器登录 8080 开 Telnet，或提供 --cookie")
        return 4

    pwd = telnet_extract(ip, candidates, timeout)
    print()
    if pwd:
        log("OK", "telecomadmin 超密 = %s" % pwd)
        log("OK", "Web 超管: telecomadmin / %s（登录 http://%s:%d/）"
            % (pwd, ip, web_port))
        log("OK", "Web 普通: %s / <贴纸密码>" % web_user)
        return 0
    log("WARN", "未能取到超密；可把本日志发到 ung220z-tool 项目反馈")
    return 4


def _probe(ip, port, timeout=3):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True
    except Exception:
        return False
    finally:
        s.close()


def run(ip, a):
    """ung220z 调度入口：补齐交互输入后走 extract()。"""
    print()
    print("  ※ 天邑 TEWA 流程需要光猫背面贴纸上的：MAC 地址 +")
    print("    运维页账号（一般是 useradmin）和密码", flush=True)
    print("  ※ 会话钥匙：回车=自动获取；s=手动输入 sessionKey；", flush=True)
    print("    t=Telnet 已手动开好（跳过 Web 阶段）", flush=True)
    mode = ""
    try:
        mode = input("① 模式选择 [回车=自动 / s / t]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        mode = ""
    telnet_only = mode == "t"
    manual_key = ""
    if mode == "s":
        try:
            manual_key = input("   sessionKey（浏览器登录 8080 后 Ctrl+U 查源码，"
                               "搜 sessionKey）: ").strip()
        except (EOFError, KeyboardInterrupt):
            manual_key = ""
        if not manual_key:
            log("WARN", "未输入 sessionKey，改走自动模式")
    mac = (getattr(a, "mac", None) or "").strip()
    if not mac:
        try:
            mac = input("② 光猫 MAC（如 AA:BB:CC:DD:EE:FF）: ").strip()
        except (EOFError, KeyboardInterrupt):
            mac = ""
    if not mac:
        log("WARN", "未提供 MAC，退出")
        return 1
    user = (getattr(a, "user", None) or "").strip() or WEB_USER_DEFAULT
    pw = (getattr(a, "password", None) or "").strip()
    telnet_open = _probe(ip, 23, getattr(a, "timeout", 8))
    need_pw = not (telnet_only or manual_key or telnet_open)
    if telnet_open and not telnet_only:
        log("INFO", "Telnet(23) 已开启，跳过运维页账号，直接提权取超密")
    if not pw and need_pw:
        try:
            print("③ 运维页密码（光猫背面贴纸上的普通管理员密码，输入时不显示）",
                  flush=True)
            pw = (getpass.getpass("   密码: ") if sys.stdin.isatty()
                  else input("   密码: ")).strip()
        except (EOFError, KeyboardInterrupt):
            pw = ""
    if not pw and need_pw:
        log("WARN", "密码为空，退出")
        return 1
    return extract(ip, mac, web_user=user, web_pass=pw,
                   timeout=getattr(a, "timeout", 8),
                   session_key=manual_key or None, telnet_only=telnet_only)


def main():
    ap = argparse.ArgumentParser(
        description="天邑 TEWA 电信光猫 telecomadmin 超密提取")
    ap.add_argument("-i", "--ip", default="192.168.1.1")
    ap.add_argument("--port", type=int, default=WEB_PORT, help="运维页端口，默认 8080")
    ap.add_argument("-m", "--mac", default=None, help="光猫 MAC（背面贴纸）")
    ap.add_argument("-u", "--web-user", default=WEB_USER_DEFAULT)
    ap.add_argument("-p", "--web-pass", default=None,
                    help="贴纸上的普通管理员密码（Telnet 未开时用于自动登录开 Telnet）")
    ap.add_argument("-s", "--session-key", default=None,
                    help="手动提供 sessionKey（跳过自动登录）")
    ap.add_argument("--cookie", default=None,
                    help="（可选）浏览器登录 8080 后复制来的 Cookie，绕过自动登录")
    ap.add_argument("-t", "--telnet-only", action="store_true",
                    help="Telnet 已手动开启，跳过 Web 阶段")
    ap.add_argument("--timeout", type=float, default=8.0)
    a = ap.parse_args()

    mac = (a.mac or "").strip()
    if not mac:
        try:
            mac = input("光猫 MAC（背面贴纸，如 AA:BB:CC:DD:EE:FF）: ").strip()
        except (EOFError, KeyboardInterrupt):
            mac = ""
    pw = a.web_pass
    if pw is None and not a.telnet_only:
        if _probe(a.ip, 23, a.timeout):
            print("  Telnet(23) 已开启，跳过网页账号，直接提权取超密", flush=True)
        else:
            pw = getpass.getpass("运维页密码（贴纸上的普通管理员密码）: ")
    return extract(a.ip, mac, web_user=a.web_user, web_pass=(pw or "").strip(),
                   timeout=a.timeout, web_port=a.port,
                   session_key=a.session_key, telnet_only=a.telnet_only,
                   cookie=(a.cookie or "").strip() or None)


if __name__ == "__main__":
    sys.exit(main())
