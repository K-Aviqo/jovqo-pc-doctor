"""JOVQO OTA 国内镜像 fallback dummy 测试（假传输层，不联网、不打包）。

覆盖：来源链顺序与仅 GitHub URL 加前缀、直连失败→镜像检查+下载+校验
通过（含下载中断换源、进度归零重发）、镜像给错 sha256 拒绝、digest 与
.sha256 文件不一致拒绝（且不下载 exe）、全部来源失败 error / 全部 404
no_release、取消不换源、坏 digest 拒绝、版本号。
运行：python3 tests/test_ota_mirror.py（或 pytest）。
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import sys
import tempfile
import threading
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_OTA_PATH = ROOT / "core/ota_update.py"
if not _OTA_PATH.exists():
    _OTA_PATH = ROOT / "ota.py"
_spec = importlib.util.spec_from_file_location("ota_under_test", _OTA_PATH)
mod = importlib.util.module_from_spec(_spec)
sys.modules["ota_under_test"] = mod
_spec.loader.exec_module(mod)

IS_VPN = mod.REPO.endswith("jovqo-vpn")
EXE = "jovqo-vpn-windows-v9.9.9.exe" if IS_VPN else "JOVQO-PCDoctor-windows.exe"
CURRENT = "4.2.3" if IS_VPN else "1.0.2"
PAYLOAD = (b"JOVQO-OTA-MIRROR-" * 40_000)[:600_001]
GOOD_SHA = hashlib.sha256(PAYLOAD).hexdigest()
WRONG_SHA = hashlib.sha256(b"tampered").hexdigest()
API_URL = mod.RELEASES_API
DL_URL = f"https://github.com/K-Aviqo/dummy/releases/download/v9.9.9/{EXE}"
SHA_URL = DL_URL + ".sha256"
M1, M2, M3 = mod.MIRROR_PREFIXES


def release_json(digest: bool = True) -> bytes:
    exe = {"name": EXE, "browser_download_url": DL_URL}
    if digest:
        exe["digest"] = f"sha256:{GOOD_SHA}"
    data = {"tag_name": "v9.9.9", "body": "dummy notes", "assets": [
        exe, {"name": EXE + ".sha256", "browser_download_url": SHA_URL}]}
    return json.dumps(data).encode()


class FakeResp:
    def __init__(self, body: bytes, fail_after: int | None = None):
        self.body, self.fail_after, self.pos = body, fail_after, 0
        self.headers = {"Content-Length": str(len(body))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n: int = -1) -> bytes:
        if self.fail_after is not None and self.pos >= self.fail_after:
            raise ConnectionResetError("interrupted")
        end = len(self.body) if n is None or n < 0 else min(len(self.body),
                                                             self.pos + n)
        if self.fail_after is not None:
            end = min(end, self.fail_after)
        chunk = self.body[self.pos:end]
        self.pos = end
        return chunk


class FakeTransport:
    """routes: url -> bytes | (bytes, fail_after) | Exception。"""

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
        if isinstance(action, tuple):
            return FakeResp(action[0], fail_after=action[1])
        return FakeResp(action)

    @property
    def urls(self) -> list[str]:
        return [u for u, _t in self.calls]


@contextlib.contextmanager
def fake_net(routes: dict):
    transport = FakeTransport(routes)
    old_open, old_interval = mod._open_url, mod._EMIT_INTERVAL
    mod._open_url, mod._EMIT_INTERVAL = transport, 0.0
    try:
        yield transport
    finally:
        mod._open_url, mod._EMIT_INTERVAL = old_open, old_interval


def http_error(code: int, url: str):
    return urllib.error.HTTPError(url, code, "dummy", None, None)


def make_target(d: str) -> Path:
    target = Path(d) / "current.exe"
    target.write_bytes(b"OLD-VERSION")
    return target


def test_source_urls_only_github():
    urls = mod._source_urls(API_URL)
    assert [s for s, _u in urls] == [
        "direct", "gh-proxy.com", "gh-proxy.org", "ghfast.top"], urls
    assert urls[0][1] == API_URL
    assert urls[1][1] == "https://gh-proxy.com/" + API_URL
    assert urls[2][1] == "https://gh-proxy.org/" + API_URL
    assert urls[3][1] == "https://ghfast.top/" + API_URL
    assert mod._source_urls(DL_URL)[1][1] == M1 + DL_URL
    # 非 GitHub URL 只直连，绝不送镜像
    assert mod._source_urls("https://example.com/a.exe") == [
        ("direct", "https://example.com/a.exe")]
    assert mod._source_urls("http://127.0.0.1:9/releases/latest") == [
        ("direct", "http://127.0.0.1:9/releases/latest")]
    assert mod._source_urls(M1 + DL_URL) == [("direct", M1 + DL_URL)]


def test_direct_fail_mirror_check_download_verify():
    routes = {
        API_URL: http_error(403, API_URL),          # 直连 API 被限流
        M1 + API_URL: release_json(digest=True),    # 镜像检查成功
        SHA_URL: urllib.error.URLError("blocked"),  # 直连校验文件失败
        M1 + SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        DL_URL: (PAYLOAD, 300_000),                 # 直连下载中途中断
        M1 + DL_URL: PAYLOAD,                       # 镜像重下成功
    }
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "gh-proxy.com", check
        assert check["update"]["expected_sha256"] == GOOD_SHA, check
        assert net.calls[0] == (API_URL, 8.0), net.calls  # 直连短超时
        info = mod.UpdateInfo(**check["update"])
        events = []
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct", progress=events.append)
        assert result["status"] == "updated", result
        assert result["source"] == "gh-proxy.com", result
        assert target.read_bytes() == PAYLOAD
        assert Path(result["backup"]).read_bytes() == b"OLD-VERSION"
        assert net.unexpected == [], net.unexpected
        # exe 只试了直连→第一个镜像，没有继续乱试
        exe_calls = [u for u in net.urls if u.endswith(EXE)]
        assert exe_calls == [DL_URL, M1 + DL_URL], exe_calls
        # 换源时 downloaded 归零重发，最终 100%
        dl = [e["downloaded"] for e in events if e["stage"] == "downloading"]
        assert any(v > 0 for v in dl), dl
        first_positive = next(i for i, v in enumerate(dl) if v > 0)
        assert 0 in dl[first_positive:], dl
        assert dl[-1] == len(PAYLOAD), dl


def test_mirror_wrong_sha256_refused():
    # 无 digest：镜像给错 .sha256 → 校验失败拒绝，不换源继续试、不安装
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL)
    routes = {
        SHA_URL: urllib.error.URLError("blocked"),
        M1 + SHA_URL: f"{WRONG_SHA}  {EXE}\n".encode(),
        DL_URL: urllib.error.URLError("blocked"),
        M1 + DL_URL: PAYLOAD,
    }
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "refused", result
        assert result["reason"] == "checksum_failed", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert not list(Path(d).glob("*-update.exe")), "残留未删"
        assert not any(u.startswith(M2) for u in net.urls), net.urls
    # 有 digest 且 .sha256 与 digest 一致、但镜像 exe 被篡改 → 同样拒绝
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL, "", GOOD_SHA)
    routes = {
        SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        DL_URL: urllib.error.URLError("blocked"),
        M1 + DL_URL: b"tampered-payload",
    }
    with fake_net(routes), tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "refused", result
        assert result["reason"] == "checksum_failed", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert not list(Path(d).glob("*-update.exe")), "残留未删"


def test_digest_sha_file_mismatch_refused():
    # .sha256 文件内容与 Release digest 不一致 → 拒绝，且根本不下载 exe
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL, "", GOOD_SHA)
    routes = {
        SHA_URL: urllib.error.URLError("blocked"),
        M1 + SHA_URL: f"{WRONG_SHA}  {EXE}\n".encode(),
    }
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "refused", result
        assert result["reason"] == "checksum_failed", result
        assert result["detail"] == "digest_mismatch", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert not any(u.endswith(EXE) for u in net.urls), net.urls
        assert net.unexpected == [], net.unexpected


def test_all_sources_fail_check_error_and_no_release():
    routes = {
        API_URL: http_error(403, API_URL),
        M1 + API_URL: urllib.error.URLError("blocked"),
        M2 + API_URL: http_error(500, M2 + API_URL),
        M3 + API_URL: TimeoutError("timed out"),
    }
    with fake_net(routes) as net:
        result = mod.check_latest(CURRENT)
        assert result["status"] == "error", result
        for fragment in ("direct:http_403", "gh-proxy.com:URLError",
                         "gh-proxy.org:http_500", "ghfast.top:TimeoutError"):
            assert fragment in result["detail"], result
        assert net.urls == [API_URL, M1 + API_URL, M2 + API_URL,
                            M3 + API_URL], net.urls
    routes = {u: http_error(404, u)
              for u in (API_URL, M1 + API_URL, M2 + API_URL, M3 + API_URL)}
    with fake_net(routes):
        result = mod.check_latest(CURRENT)
        assert result["status"] == "no_release", result


def test_cancel_does_not_switch_source():
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL)
    routes = {
        SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        DL_URL: PAYLOAD,
    }
    cancel = threading.Event()

    def progress(ev):
        if ev["stage"] == "downloading" and ev["downloaded"] > 0:
            cancel.set()

    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct", progress=progress,
                                  cancel_event=cancel)
        assert result["status"] == "cancelled", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert not list(Path(d).glob("*-update.exe")), "残留未删"
        assert not any(u.startswith(M1) for u in net.urls), net.urls


def test_bad_digest_refused_and_missing_digest_ok():
    data = json.loads(release_json(digest=True))
    data["assets"][0]["digest"] = "sha256:not-hex"
    info, reason = mod.parse_release_detailed(data, CURRENT)
    assert info is None and reason == "bad_digest", (info, reason)
    data = json.loads(release_json(digest=False))
    info, reason = mod.parse_release_detailed(data, CURRENT)
    assert reason == "ok" and info.expected_sha256 == "", (info, reason)


def test_version():
    if IS_VPN:
        models = (ROOT / "core/models.py").read_text(encoding="utf-8")
        assert 'APP_VERSION = "4.2.3"' in models
        vinfo = (ROOT / "build/version_info.txt").read_text(encoding="utf-8")
        assert "4.2.3" in vinfo and "(4, 2, 3, 0)" in vinfo
        assert "4.2.2" not in vinfo
    else:
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        assert 'VERSION = "1.0.2"' in app
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        assert 'id="ver">1.0.2<' in html


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        fn()
        print("PASS", name)
    print(f"ALL PASS ({len(tests)} tests)")
