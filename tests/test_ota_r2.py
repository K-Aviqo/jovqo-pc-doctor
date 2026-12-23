"""JOVQO OTA R2 优先链 dummy 测试（假传输层，不联网、不打包）。

覆盖：R2 manifest 严格解析（全字段/坏 sha/坏 size/资产穿越/
旧 version-only 不合格）、检查 R2 首试成功与 latest、R2 不合格
落镜像兜底、下载 R2 首试成功、R2 下载失败落 gh-proxy 兜底、
manifest sha 与 .sha256 文件不一致三方校验拒绝、来源链顺序。
运行：python3 tests/test_ota_r2.py（或 pytest）。
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import sys
import tempfile
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_OTA_PATH = ROOT / "core/ota_update.py"
if not _OTA_PATH.exists():
    _OTA_PATH = ROOT / "ota.py"
_spec = importlib.util.spec_from_file_location("ota_r2_under_test", _OTA_PATH)
mod = importlib.util.module_from_spec(_spec)
sys.modules["ota_r2_under_test"] = mod
_spec.loader.exec_module(mod)

IS_VPN = mod.REPO.endswith("jovqo-vpn")
EXE = ("jovqo-vpn-windows-v9.9.9.exe" if IS_VPN
       else "jovqo-pc-doctor-windows-v9.9.9.exe")
CURRENT = "4.2.9" if IS_VPN else "1.0.6"
PAYLOAD = (b"JOVQO-OTA-R2-" * 40_000)[:500_001]
GOOD_SHA = hashlib.sha256(PAYLOAD).hexdigest()
WRONG_SHA = hashlib.sha256(b"tampered").hexdigest()
_REPO_NAME = mod.REPO.split("/", 1)[1]
R2_MANIFEST = f"https://jovqo.pages.dev/ota/{_REPO_NAME}.json"
R2_DL = f"https://jovqo.pages.dev/ota/files/{_REPO_NAME}/9.9.9/{EXE}"
R2_SHA = R2_DL + ".sha256"
REAL_DL = f"https://github.com/{mod.REPO}/releases/download/v9.9.9/{EXE}"
REAL_SHA = REAL_DL + ".sha256"
M1, M2 = mod.MIRROR_PREFIXES
ATOM_URL = mod.RELEASES_ATOM_URL


def r2_manifest(version="9.9.9", **over) -> bytes:
    data = {"version": version, "asset": EXE, "sha256": GOOD_SHA,
            "size": len(PAYLOAD), "notes": "R2 更新说明"}
    data.update(over)
    return json.dumps(data).encode()


def atom_xml() -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><entry>
<id>tag:github.com,2008:Repository/1/v9.9.9</id>
<link rel="alternate" type="text/html"
      href="https://github.com/{mod.REPO}/releases/tag/v9.9.9"/>
<title>JOVQO v9.9.9</title><content type="html">&lt;p&gt;mirror notes&lt;/p&gt;</content>
</entry></feed>""".encode()


class FakeResp:
    def __init__(self, body: bytes):
        self.body, self.pos = body, 0
        self.status = self.code = 200
        self.headers = {"Content-Length": str(len(body))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n: int = -1) -> bytes:
        end = len(self.body) if n is None or n < 0 else min(
            len(self.body), self.pos + n)
        chunk = self.body[self.pos:end]
        self.pos = end
        return chunk


class FakeTransport:
    def __init__(self, routes: dict):
        self.routes, self.calls, self.unexpected = routes, [], []

    def __call__(self, url: str, timeout: float):
        self.calls.append((url, timeout))
        if url not in self.routes:
            self.unexpected.append(url)
            raise urllib.error.URLError("unexpected url")
        action = self.routes[url]
        if isinstance(action, Exception):
            raise action
        return FakeResp(action)

    @property
    def urls(self) -> list[str]:
        return [u for u, _t in self.calls]


@contextlib.contextmanager
def fake_net(routes: dict):
    transport = FakeTransport(routes)
    old = (mod._open_url, mod._open_url_no_redirect, mod._EMIT_INTERVAL)
    mod._open_url = mod._open_url_no_redirect = transport
    mod._EMIT_INTERVAL = 0.0
    try:
        yield transport
    finally:
        (mod._open_url, mod._open_url_no_redirect,
         mod._EMIT_INTERVAL) = old


def make_target(d: str) -> Path:
    target = Path(d) / "current.exe"
    target.write_bytes(b"OLD-VERSION")
    return target


def test_parse_r2_manifest_strict():
    m = mod.parse_r2_manifest(r2_manifest())
    assert m == {"version": "9.9.9", "asset": EXE, "sha256": GOOD_SHA,
                 "size": len(PAYLOAD), "notes": "R2 更新说明"}, m
    bad = [
        b"not json", b"[]",
        json.dumps({"version": "9.9.9"}).encode(),          # 旧 version-only
        r2_manifest(version="latest"),
        r2_manifest(asset="../evil.exe"),                    # 路径穿越
        r2_manifest(asset="sub/dir.exe"),
        r2_manifest(asset="asset.zip"),                      # Python 仓只要 exe
        r2_manifest(sha256="not-hex"),
        r2_manifest(sha256=WRONG_SHA[:63]),
        r2_manifest(size=0), r2_manifest(size=-1),
        r2_manifest(size="123"), r2_manifest(size=True),
        r2_manifest(notes=123),
    ]
    for raw in bad:
        try:
            mod.parse_r2_manifest(raw)
        except mod._BadPayload as e:
            assert e.kind == "bad_r2_manifest", (raw, e.kind)
        else:
            raise AssertionError(f"expected bad_r2_manifest for {raw!r}")


def test_source_urls_r2_first():
    urls = mod._source_urls(REAL_DL)
    assert [s for s, _u in urls] == ["r2", "gh-proxy.com",
                                     "gh-proxy.org", "direct"], urls
    assert urls[0][1] == R2_DL and urls[-1][1] == REAL_DL
    urls = mod._source_urls(R2_DL, REAL_DL)
    assert [s for s, _u in urls] == ["r2", "gh-proxy.com",
                                     "gh-proxy.org", "direct"], urls
    assert urls[0][1] == R2_DL and urls[-1][1] == REAL_DL
    # 非本仓 GitHub 下载 URL 不派生 R2
    other = "https://github.com/K-Aviqo/other/releases/download/v1/a.exe"
    assert [s for s, _u in mod._source_urls(other)] == [
        "gh-proxy.com", "gh-proxy.org", "direct"]


def test_check_r2_first_update_and_latest():
    with fake_net({R2_MANIFEST: r2_manifest()}) as net:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "r2", check
        upd = check["update"]
        assert upd["version"] == "9.9.9" and upd["notes"] == "R2 更新说明"
        assert upd["download_url"] == R2_DL, upd
        assert upd["sha256_url"] == R2_SHA, upd
        assert upd["fallback_download_url"] == REAL_DL, upd
        assert upd["fallback_sha256_url"] == REAL_SHA, upd
        assert upd["expected_sha256"] == GOOD_SHA, upd
        assert upd["asset"] == EXE and upd["size"] == len(PAYLOAD), upd
        # 只碰了 R2 manifest 一处（5 秒），镜像/直连都没碰
        assert net.calls == [(R2_MANIFEST, 5.0)], net.calls
    # R2 版本不比当前新 → latest，不再问镜像
    with fake_net({R2_MANIFEST: r2_manifest(version=CURRENT)}) as net:
        check = mod.check_latest(CURRENT)
        assert check == {"status": "latest", "version": CURRENT,
                         "source": "r2"}, check
        assert net.urls == [R2_MANIFEST], net.urls


def test_check_r2_invalid_falls_back_to_mirror():
    routes = {R2_MANIFEST: json.dumps({"version": "9.9.9"}).encode(),
              M1 + ATOM_URL: atom_xml()}
    with fake_net(routes) as net:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "gh-proxy.com", check
        assert check["update"]["download_url"] == REAL_DL, check
        assert net.calls == [(R2_MANIFEST, 5.0), (M1 + ATOM_URL, 8.0)], \
            net.calls


def test_download_r2_first_success():
    routes = {R2_MANIFEST: r2_manifest(),
              R2_SHA: f"{GOOD_SHA}  {EXE}\n".encode(),
              R2_DL: PAYLOAD}
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        check = mod.check_latest(CURRENT)
        events = []
        result = mod.apply_update(mod.UpdateInfo(**check["update"]),
                                  target, CURRENT, confirmed=True,
                                  mode="direct", progress=events.append)
        assert result["status"] == "updated", result
        assert result["source"] == "r2", result
        assert target.read_bytes() == PAYLOAD
        assert Path(result["backup"]).read_bytes() == b"OLD-VERSION"
        # 全程只走 R2：manifest → sha → 资产，无镜像无直连
        assert net.urls == [R2_MANIFEST, R2_SHA, R2_DL], net.urls
        assert net.unexpected == [], net.unexpected
        dl = [e for e in events if e["stage"] == "downloading"]
        assert dl and dl[-1]["percent"] == 100.0, dl


def test_download_r2_fails_falls_back_to_mirror():
    routes = {R2_MANIFEST: r2_manifest(),
              R2_SHA: urllib.error.URLError("blocked"),
              R2_DL: urllib.error.URLError("blocked"),
              M1 + REAL_SHA: f"{GOOD_SHA}  {EXE}\n".encode(),
              M1 + REAL_DL: PAYLOAD}
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        check = mod.check_latest(CURRENT)
        result = mod.apply_update(mod.UpdateInfo(**check["update"]),
                                  target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "updated", result
        assert result["source"] == "gh-proxy.com", result
        assert target.read_bytes() == PAYLOAD
        # sha 与资产都先试 R2 再落镜像，直连没碰
        assert net.urls == [R2_MANIFEST, R2_SHA, M1 + REAL_SHA,
                            R2_DL, M1 + REAL_DL], net.urls


def test_r2_sha_mismatch_refused_three_way():
    # manifest sha 与 .sha256 文件不一致 → 拒绝且不下载资产
    routes = {R2_MANIFEST: r2_manifest(),
              R2_SHA: f"{WRONG_SHA}  {EXE}\n".encode(),
              R2_DL: PAYLOAD}
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        check = mod.check_latest(CURRENT)
        result = mod.apply_update(mod.UpdateInfo(**check["update"]),
                                  target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "refused", result
        assert result["reason"] == "checksum_failed", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert R2_DL not in net.urls, net.urls
    # 未确认 → 确认门拒绝，不联网
    with fake_net({}) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        info = mod.UpdateInfo("9.9.9", R2_DL, R2_SHA, "", GOOD_SHA,
                              asset=EXE, size=len(PAYLOAD),
                              fallback_download_url=REAL_DL,
                              fallback_sha256_url=REAL_SHA)
        result = mod.apply_update(info, target, CURRENT, confirmed=False,
                                  mode="direct")
        assert result["status"] == "refused", result
        assert result["reason"] == "not_confirmed", result
        assert net.calls == [], net.calls


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        fn()
        print("PASS", name)
    print(f"ALL PASS ({len(tests)} tests)")
