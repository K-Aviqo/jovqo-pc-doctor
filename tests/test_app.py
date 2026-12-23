import sys, hashlib, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app, ota

def test_scan_score_transparent():
    s = app.scan()
    assert 0 <= s["score"] <= 100
    assert s["score"] == max(0, 100 - sum(d["points"] for d in s["deductions"]))
    assert s["checks"] and all("name" in c and "ok" in c for c in s["checks"])

def test_hardware_no_fake():
    h = app.hardware()
    assert h["cpu"] and h["memory"]["total"] > 0 and h["disks"]
    assert h["temperature"]  # value or 无法读取, never empty/invented

def test_action_requires_confirm():
    assert app.do_action("clean_junk", {})["ok"] is False
    assert app.do_action("bogus", {"confirm": True})["ok"] is False

def test_ota_version_and_parse():
    assert ota.is_newer("1.1.0", "1.0.0") and not ota.is_newer("1.0.0", "1.0.0")
    rel = {"tag_name": "v1.1.0", "body": "notes", "assets": [
        {"name": "JOVQO-PCDoctor-windows.exe", "browser_download_url": "https://x/a.exe"},
        {"name": "JOVQO-PCDoctor-windows.exe.sha256",
         "browser_download_url": "https://x/a.sha256"}]}
    info = ota.parse_release(rel, "1.0.0"); assert info and info.version == "1.1.0"
    rel2 = {"tag_name": "v1.1.0", "assets": [{"name": "a.exe", "browser_download_url": "u"}]}
    assert ota.parse_release(rel2, "1.0.0") is None  # no sha256 -> refuse
    rel3 = {"tag_name": "v1.1.0", "assets": [
        {"name": "a.exe", "browser_download_url": "u"},
        {"name": "other.sha256", "browser_download_url": "u2"}]}
    # .sha256 必须与 exe 同名，任意校验文件不算数
    assert ota.parse_release(rel3, "1.0.0") is None
    assert ota.parse_release_detailed(rel3, "1.0.0")[1] == "missing_sha256"

def test_ota_sha256_and_rollback_script():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "f.bin"; p.write_bytes(b"jovqo")
        good = hashlib.sha256(b"jovqo").hexdigest()
        assert ota.verify_sha256(p, good) and not ota.verify_sha256(p, "0" * 64)
    s = ota.build_updater_script(Path("C:/JOVQO/app.exe"), Path("C:/JOVQO/new.exe"), Path("C:/JOVQO/app.bak"))
    assert "copy /Y" in s and "app.bak" in s  # backup + rollback path

if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"): fn(); print("PASS", name)
    print("ALL PASS")
