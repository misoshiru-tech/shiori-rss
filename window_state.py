"""ウィンドウの大きさ・位置と、列の幅を覚えておく（window_state.json）。

- ウィンドウ：閉じる時に Windows の GetWindowPlacement で「最大化していない時の位置」と
  最大化していたかを保存し、次の起動で SetWindowPlacement で戻す。
  ウィンドウは隠して作り、位置を戻してから見せる（一瞬ずれて見えるのを防ぐ）。
- 画面の外になっていたら（モニターを外した等）保存値は使わず、いつもの大きさで開く。
- 列の幅：画面から /api/layout へ送って保存（exe版は localStorage が残らないため）。
- 失敗しても栞の起動は止めない。何かあれば必ずウィンドウを見せる。
"""
import json
import os
import threading
import time

import applog

_path = None
_lock = threading.Lock()
_hwnd = None
COLS = {'sidebar': (120, 380), 'pane': (180, 650)}   # 画面側の setupResize と同じ範囲


def init(base_dir):
    global _path
    _path = os.path.join(base_dir, 'window_state.json')


def _load():
    try:
        with open(_path, encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save(update):
    with _lock:
        d = _load()
        d.update(update)
        tmp = _path + '.tmp'
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(d, f, ensure_ascii=False, indent=1)
            os.replace(tmp, _path)
        except Exception as e:
            applog.line(f'[window] save failed: {e}')


# ── 列の幅（Flask） ──
def register(app):
    from flask import jsonify, request

    @app.route('/api/layout', methods=['GET'])
    def get_layout():
        return jsonify(_load().get('cols', {}))

    @app.route('/api/layout', methods=['POST'])
    def set_layout():
        body = request.get_json(silent=True) or {}
        cols = dict(_load().get('cols', {}))
        for key, (lo, hi) in COLS.items():
            v = body.get(key)
            if isinstance(v, (int, float)):
                cols[key] = int(max(lo, min(hi, v)))
        _save({'cols': cols})
        return jsonify(ok=True)


# ── ウィンドウ（Windows のみ） ──
def _win32():
    import ctypes
    from ctypes import wintypes

    class PLACEMENT(ctypes.Structure):
        _fields_ = [('length', wintypes.UINT), ('flags', wintypes.UINT),
                    ('showCmd', wintypes.UINT), ('ptMin', wintypes.POINT),
                    ('ptMax', wintypes.POINT), ('rc', wintypes.RECT)]
    return ctypes, wintypes, PLACEMENT


def _find_hwnd(title, timeout=8.0):
    """この栞のウィンドウ（隠れていても）を探す。"""
    ctypes, wintypes, _ = _win32()
    user32 = ctypes.windll.user32
    pid = os.getpid()
    found = []
    proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(hwnd, _):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid:
            buf = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, buf, 256)
            if buf.value == title:
                found.append(hwnd)
                return False
        return True
    end = time.time() + timeout
    while time.time() < end:
        user32.EnumWindows(proc(cb), 0)
        if found:
            return found[0]
        time.sleep(0.05)
    return None


def _on_screen(left, top, right, bottom):
    """タイトルバーのあたりがどこかのモニターに入っているか。"""
    ctypes, wintypes, _ = _win32()
    if right - left < 200 or bottom - top < 150:
        return False
    strip = wintypes.RECT(left + 40, top, right - 40, top + 30)
    return bool(ctypes.windll.user32.MonitorFromRect(ctypes.byref(strip), 0))  # 0 = 外ならNULL


def restore_and_show(window, title):
    """webview.start(func) から呼ぶ。保存した位置に戻してから見せる。"""
    global _hwnd
    try:
        _hwnd = _find_hwnd(title)
        w = _load().get('window')
        if _hwnd and isinstance(w, dict):
            ctypes, wintypes, PLACEMENT = _win32()
            l, t, r, b = (int(w.get(k, 0)) for k in ('left', 'top', 'right', 'bottom'))
            if _on_screen(l, t, r, b):
                pl = PLACEMENT()
                pl.length = ctypes.sizeof(PLACEMENT)
                pl.showCmd = 3 if w.get('maximized') else 1   # SW_SHOWMAXIMIZED / SW_SHOWNORMAL
                pl.rc = wintypes.RECT(l, t, r, b)
                ctypes.windll.user32.SetWindowPlacement(_hwnd, ctypes.byref(pl))
                applog.line(f'[window] restored {r - l}x{b - t} at {l},{t} max={bool(w.get("maximized"))}')
            else:
                applog.line('[window] saved position is off-screen -> default')
    except Exception as e:
        applog.line(f'[window] restore failed: {e}')
    finally:
        try:
            window.show()
        except Exception as e:
            applog.line(f'[window] show failed: {e}')


def save_window():
    """閉じる直前に呼ぶ。最小化していても「元の大きさ」が取れる。"""
    if not _hwnd:
        return
    try:
        ctypes, wintypes, PLACEMENT = _win32()
        pl = PLACEMENT()
        pl.length = ctypes.sizeof(PLACEMENT)
        if not ctypes.windll.user32.GetWindowPlacement(_hwnd, ctypes.byref(pl)):
            return
        rc = pl.rc
        if not _on_screen(rc.left, rc.top, rc.right, rc.bottom):
            return
        maximized = pl.showCmd == 3 or (pl.showCmd == 2 and pl.flags & 2)  # 最大化のまま最小化も
        _save({'window': {'left': rc.left, 'top': rc.top, 'right': rc.right,
                          'bottom': rc.bottom, 'maximized': bool(maximized)}})
    except Exception as e:
        applog.line(f'[window] save failed: {e}')
