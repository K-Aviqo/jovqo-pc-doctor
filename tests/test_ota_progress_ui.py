"""OTA 进度弹窗回归测试（1.0.4）：确认后同步显示、弹窗不被页面重渲染删除、
轮询节流不重建 DOM、取消/失败明确。后端状态机 + 前端静态断言。"""
import sys, threading
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import app

HTML = (ROOT / "static/index.html").read_text(encoding="utf-8")


def _fn_body(src, name):
    i = src.index(f"function {name}(") if f"function {name}(" in src \
        else src.index(f"async function {name}(")
    j = src.index("\nasync function ", i + 1) if "\nasync function " in src[i + 1:] \
        else len(src)
    k = src.index("\nfunction ", i + 1) if "\nfunction " in src[i + 1:] else len(src)
    return src[i:min(j, k)]


def test_version_current_everywhere():
    assert app.VERSION == "1.0.6"
    assert 'id="ver">1.0.6<' in HTML
    yml = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "v1.0.6" in yml and "1.0.5" not in yml
    assert "1.0.5" not in (ROOT / "app.py").read_text(encoding="utf-8")


def test_modal_outside_pages_survives_rerender():
    # 弹窗在 </main> 之后（页面区外）：load() 重写 .page innerHTML 删不掉它
    assert HTML.index('id="otaModal"') > HTML.index("</main>")
    for el in ("otaSteps", "otaPct", "otaBarFill", "otaMsg",
               "otaCancelBtn", "otaBgBtn", "otaCloseBtn"):
        assert f'id="{el}"' in HTML, el
    assert "otaEls" in HTML and "isConnected" in HTML  # 强引用 + 断连重抓


def test_confirm_then_show_before_fetch():
    body = _fn_body(HTML, "otaStart")
    # 顺序：确认 → 同步 showOtaModal + 乐观 renderOta(checking) → 才发 apply 请求
    # （函数开头已在运行分支也会 showOtaModal，故以 otaStarting=true 为锚）
    assert body.index("confirmBox") < body.index("otaStarting=true") \
        < body.index('api("/api/ota/apply"')
    assert body.index("otaStarting=true") < body.rindex("showOtaModal()") \
        < body.index('api("/api/ota/apply"')
    assert body.index('stage:"checking"') < body.index('api("/api/ota/apply"')
    # apply 失败/断连：弹窗内明确失败态，不是只有 toast
    assert 'stage:"failed"' in body and "更新未开始" in body
    assert "已取消，未开始更新" in body  # 确认框取消也明确


def test_polling_throttled_no_dom_rebuild():
    assert "setInterval(otaPoll" not in HTML          # 不再固定间隔堆请求
    poll = _fn_body(HTML, "otaPoll")
    assert "otaPollInFlight" in poll                   # 在途不重发
    assert "setTimeout(otaPoll" in HTML                # 完成后再排下一次
    assert "Math.min(500*Math.pow(2,otaPollFails),5000)" in poll  # 失败退避
    assert "连接中断" in poll                          # 断线明确显示
    render = _fn_body(HTML, "renderOta")
    assert ".innerHTML" not in render                  # 轮询不重建弹窗 DOM
    assert "textContent" in render
    assert "p.seq<otaLastSeq" in render                # 过期响应丢弃
    assert "p.boot!==otaLastBoot" in render            # 重启后识别新进程


def test_cancel_immediate_and_explicit():
    body = _fn_body(HTML, "otaCancel")
    # 先进入「正在取消」渲染，再发 cancel 请求；不假报已取消
    assert body.index("otaCancelling=true") < body.index('api("/api/ota/cancel"')
    assert "取消请求发送失败" in body
    render = _fn_body(HTML, "renderOta")
    assert "正在取消" in render and "otaCancelBtn.disabled" in render
    assert "已取消更新，未替换" in HTML                # 终态明确


def test_settings_progress_not_blocked_by_slow_check():
    i = HTML.index('id==="settings"')
    seg = HTML[i:i + 2600]
    # 已知进度同步恢复 + 进度接口先行，慢的外网 check 在其后
    assert seg.index("renderOta(otaLastState)") < seg.index('api("/api/ota/check")')
    assert seg.index('api("/api/ota/progress")') < seg.index('api("/api/ota/check")')
    assert 'id="otaStartBtn"' in seg


def _reset_ota():
    with app._ota_lock:
        app._ota_state.update({"running": False, "stage": "idle",
                               "downloaded": 0, "total": 0, "percent": None,
                               "speed_bps": 0.0, "eta_sec": None, "version": "",
                               "reason": "", "result": None,
                               "cancelling": False})
        app._ota_cancel = None


def test_backend_seq_boot_cancelling():
    _reset_ota()
    snap = app.ota_progress_snapshot()
    assert snap["current"] == "1.0.6" and snap["boot"] and snap["seq"] >= 0
    assert snap["cancelling"] is False
    assert app.start_ota_apply({})["ok"] is False     # 未确认不启动
    assert app.cancel_ota()["error"] == "not_running"
    # 模拟运行中：取消只置 cancelling + 事件，终态由 worker 确认
    ev = threading.Event()
    with app._ota_lock:
        app._ota_state.update({"running": True, "stage": "downloading",
                               "version": "1.0.6"})
        app._ota_cancel = ev
    seq0 = app.ota_progress_snapshot()["seq"]
    r = app.cancel_ota()
    assert r["ok"] and ev.is_set()
    assert r["progress"]["cancelling"] is True
    assert r["progress"]["running"] is True            # 未假报已取消
    assert r["progress"]["seq"] > seq0
    # 空 version 事件不覆盖已知目标版本；seq 单调递增
    app._ota_on_progress({"stage": "checking", "version": "", "reason": ""})
    snap = app.ota_progress_snapshot()
    assert snap["version"] == "1.0.6" and snap["seq"] > r["progress"]["seq"]
    _reset_ota()


def test_backend_finish_stage_mapping():
    _reset_ota()
    app._ota_finish({"status": "latest", "version": "1.0.6"})
    snap = app.ota_progress_snapshot()
    assert snap["stage"] == "done" and snap["running"] is False  # 不是 failed
    app._ota_finish({"status": "cancelled"})
    assert app.ota_progress_snapshot()["stage"] == "cancelled"
    _reset_ota()  # 新一轮 start 会重置 stage，不沿用上一轮终态
    app._ota_finish({"status": "refused", "reason": "checksum_failed"})
    snap = app.ota_progress_snapshot()
    assert snap["stage"] == "failed" and snap["cancelling"] is False
    _reset_ota()


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("ALL PASS")
