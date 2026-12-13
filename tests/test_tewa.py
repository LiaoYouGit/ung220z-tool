# -*- coding: utf-8 -*-
"""天邑 TEWA 引擎单元测试：su 口令推算、会话密钥/超密解析、家族识别。"""
import unittest

import tewa
import ung220z

# 参考实现（invinciberry/tewa-modem-extractor 原版字符串表，逐字对照）
REF_CTS = [
    'QbNUTaMecPWVSKdCgXIJRrsfYXwyqpvnDHWzQuPmAGtAxRTphBcwBnNkjbFmvVMqaFkEutSrDCxsCKjBzEyDEUJTZfHZghMHYFdeASGNaUgFtdbYRkshJHkFNXMcKdfw',
    'NXMcKdfwRkshJHkFaUgFtdbYYFdeASGNZfHZghMHzEyDEUJTDCxsCKjBaFkEutSrjbFmvVMqhBcwBnNkAGtAxRTpDHWzQuPmYXwyqpvngXIJRrsfcPWVSKdCQbNUTaMe',
    'eMaTUNbQCdKSVWPcfsrRJIXgnvpqywXYmPuQzWHDpTRxAtGAkNnBwcBhqMVvmFbjrStuEkFaBjKCsxCDTJUEDyEzHMhgZHfZNGSAedFYYbdtFgUaFkHJhskRwfdKcMXN',
    'CbntTaMGFPWTSkdCtXIYRrsfaXyyqpvRbHWAJuPSAGtacRTpVKcmBnNevbFMvSMPDFkEuRSDXCssCKjszEyDEUJCZfckghBHYFseASaNaUgFPfbYRLSubTkFKXMcKdfH',
    'gXIJRrsfNXMcKdfwYXwZqpvnQuPmDHWzAGtQxRTpjbFmvVMqDCxsjBCKzEyDEUJTHbCwBnIkZfHZghMHYASGFdeNcPWVSKdCaUgFtdbYRkshJHkFQbNUTaMeaFkLutSr',
]


def ref_generate_a1(hex_str):
    hex_clean = ''.join(c for c in hex_str.upper() if c in '0123456789ABCDEF')
    if len(hex_clean) < 12:
        return []
    v19 = [ord(c) for c in reversed(hex_clean[-8:])]
    v10 = next(((c - 48 | j) for j, c in enumerate(v19) if 49 <= c <= 57), 5)
    results = [[] for _ in REF_CTS]
    for k in range(len(v19)):
        v15 = v19[k] & v19[7 - k] if k < 4 else v19[k] | v19[k - 4]
        v16 = v15 + v10
        if v16 > 127:
            v16, v10 = k, k
        for i in range(len(REF_CTS)):
            results[i].append(REF_CTS[i][v16])
        v10 += max(k, 1)
    return [''.join(lst) for lst in results]


class GenerateA1Tests(unittest.TestCase):
    def test_cts_table_matches_reference(self):
        self.assertEqual(list(tewa._CTS), REF_CTS)

    def test_candidates_match_reference_implementation(self):
        for mac in ("AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55", "a1b2c3d4e5f6",
                    "F8:65:CF:12:34:56", "112233445566"):
            self.assertEqual(tewa.generate_a1(mac), ref_generate_a1(mac),
                             "MAC %s 推算结果与参考实现不一致" % mac)

    def test_candidate_shape(self):
        cands = tewa.generate_a1("AA:BB:CC:DD:EE:FF")
        self.assertEqual(len(cands), 5)
        for c in cands:
            self.assertEqual(len(c), 8)
            self.assertTrue(c.isalpha())

    def test_separators_and_case_ignored(self):
        self.assertEqual(tewa.generate_a1("aabbcc-ddeeff"),
                         tewa.generate_a1("AA:BB:CC:DD:EE:FF"))

    def test_invalid_mac_returns_empty(self):
        self.assertEqual(tewa.generate_a1(""), [])
        self.assertEqual(tewa.generate_a1("xyz"), [])
        self.assertEqual(tewa.generate_a1(None), [])


class ParseTests(unittest.TestCase):
    def test_session_key_regex(self):
        import re
        page = "<html><script>var sessionKey='1234567890';</script></html>"
        m = re.search(r"var\s+sessionKey\s*=\s*'(\w+)'", page)
        self.assertEqual(m.group(1), "1234567890")

    def test_find_session_key_variants(self):
        cases = {
            "<script>var sessionKey='1234567890';</script>": "1234567890",
            "<script>var set3_sessionKey='42';</script>": "42",
            "<script>var sessionKey=987654321;</script>": "987654321",
            'sessionKey = "abcdef123"': "abcdef123",
        }
        for page, want in cases.items():
            self.assertEqual(tewa._find_session_key(page), want,
                             "格式未识别: %s" % page)

    def test_find_session_key_prefers_login_response(self):
        # 先查登录响应，再回退 login.html
        self.assertEqual(
            tewa._find_session_key(None, "<script>var sessionKey='777';</script>"),
            "777")

    def test_find_session_key_none(self):
        self.assertIsNone(tewa._find_session_key(""))
        self.assertIsNone(tewa._find_session_key(None))
        self.assertIsNone(tewa._find_session_key("no token here"))

    def test_passwd_regex(self):
        import re
        # 两种实机回显格式：老固件 passwd= / 海思新固件 TeleAccountPassword=
        for pat, out in (
            (tewa._PASSWD_RES[0],
             "\r\n  Name = telecomadmin\r\n  passwd=ChinaNet@xyz12\r\n> "),
            (tewa._PASSWD_RES[1],
             "\r\n  TeleAccountPassword=ChinaNet@xyz12\r\n> "),
        ):
            m = re.search(pat, out)
            self.assertIsNotNone(m, "格式未匹配: %s" % pat)
            self.assertEqual(m.group(1), "ChinaNet@xyz12")


class FamilyDetectTests(unittest.TestCase):
    def test_tewa_detection_by_title(self):
        with patch_http(("http://192.168.1.1:80/", ""), ("http://192.168.1.1:8080/",
                        "<title>中国电信智能网关</title>boaform login.cgi")):
            fam, _ = ung220z.detect_family("192.168.1.1")
        self.assertEqual(fam, "tewa")

    def test_tewa_detection_by_telandftpcfg(self):
        with patch_http(("http://192.168.1.1:80/", ""),
                        ("http://192.168.1.1:8080/", "telandftpcfg.cmd action=add")):
            fam, _ = ung220z.detect_family("192.168.1.1")
        self.assertEqual(fam, "tewa")

    def test_hsan_still_detected_without_tewa_markers(self):
        with patch_http(("http://192.168.1.1:80/", ""),
                        ("http://192.168.1.1:8080/", "webcmcc boaform index")):
            fam, _ = ung220z.detect_family("192.168.1.1")
        self.assertEqual(fam, "hsan")


class AesLoginTests(unittest.TestCase):
    def test_aes256_cbc_matches_openssl(self):
        # 向量由 Node/OpenSSL 生成：key=bytes(range(32)), iv=bytes(range(16))
        from ontkit.aes import aes_cbc_encrypt
        ct = aes_cbc_encrypt(bytes(range(32)), bytes(range(16)), b"hello tewa pwd")
        self.assertEqual(ct.hex(), "80ea4c739406431627ac9263d4d9477c")

    def test_tewa_key_hex(self):
        # 复刻前端 encryted_pwd：每字符 2 位 hex，补 0 到 64
        self.assertEqual(tewa._tewa_key_hex("test12"), "746573743132" + "0" * 52)

    def test_tewa_encrypt_format(self):
        v = tewa._tewa_encrypt("test12")
        self.assertEqual(len(v), 64)      # iv(32hex) + 1 个 AES 块(32hex)
        int(v, 16)                        # 全是十六进制

    def test_login_aes_success_and_failure(self):
        import json, base64, urllib.parse

        class Fake:
            def __init__(self, result):
                self.headers, self.result = {}, result

            def set_header(self, k, v):
                self.headers[k] = v

            def post(self, path, body, raw=False, ctype=None):
                if path == "/session_key_show.cgi":
                    return json.dumps({"retcode": "0",
                                       "data": {"session_key": "abc123"}}), 200
                q = urllib.parse.parse_qs(body)
                assert base64.b64decode(q["web_login_name"][0]).decode() == "useradmin"
                self.pw_field = q["web_login_password"][0]
                return json.dumps({"retcode": "0",
                                   "data": {"result": self.result}}), 200

        ok = Fake("success_useradmin")
        self.assertTrue(tewa.login_aes_web(ok, "useradmin", "test12"))
        self.assertEqual(ok.headers.get("Sessionkey"), "abc123")
        self.assertEqual(len(ok.pw_field), 64)

        self.assertFalse(tewa.login_aes_web(Fake("bad_password"), "useradmin", "x"))
        self.assertFalse(tewa.login_aes_web(Fake("ignored"), "", "x"))


def patch_http(port80, port8080):
    """同时桩掉 probe_port 与 http_get，返回 context manager。"""
    from unittest.mock import patch
    import contextlib

    @contextlib.contextmanager
    def ctx():
        def fake_probe(ip, port, timeout=8):
            return True
        responses = dict([port80, port8080])

        def fake_get(url, timeout=8):
            return responses[url]
        with patch.object(ung220z, "probe_port", side_effect=fake_probe), \
                patch.object(ung220z, "http_get", side_effect=fake_get):
            yield
    return ctx()


if __name__ == "__main__":
    unittest.main()
