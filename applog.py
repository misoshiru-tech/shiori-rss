"""applog — アプリ自身がファイルへ書くログ（Python / Flask + pywebview 用）

なぜ必要か:
    PyInstaller の --noconsole で固めた exe は標準出力の行き先が無く、
    `print()` も例外トレースバックも**どこにも残らない**。
    「exe で動かすと様子が分からない」を解消するにはアプリ自身が書く必要がある。

出力先:
    exe（開発時はスクリプト）と同じ階層の `logs/app.log`。
    前回分は `logs/app.prev.log` へ1世代退避。
    栞のように開発版と exe 版でデータを分けている場合、ログも自然に分かれる
    （BASE_DIR の分岐にそのまま乗るため）。どちらを見ているかは
    起動レポートの base_dir 行で判別できる。

使い方:
    1. このファイルを `applog.py` としてプロジェクト直下に置く
    2. `app.py` の**いちばん最初**（他の import が失敗しうる前）で:
           import applog
           applog.init()
    3. 以降 `applog.line("...")` で書く

秘密情報は書かないこと（APIキー / パスワード / DPAPI 復号後の値）。
`applog.secret_state()` で「設定されているか」だけ記録する。
"""

import os
import sys
import datetime
import threading

_LOCK = threading.Lock()
_FILE = None
_APP_NAME = "Shiori"


def _base_dir():
    """exe なら exe の場所、開発なら このファイルの場所。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def init(rotate=True):
    """起動時に1回だけ呼ぶ。前回分を .prev.log へ退避して開き直す。
    rotate=False：別の栞がもう動いている時（2026-12-08）。動いている方のログを消さないよう、退避せず末尾に足す。"""
    global _FILE
    log_dir = os.path.join(_base_dir(), "logs")
    os.makedirs(log_dir, exist_ok=True)
    current = os.path.join(log_dir, "app.log")
    prev = os.path.join(log_dir, "app.prev.log")
    if not rotate:
        _FILE = open(current, "a", encoding="utf-8", buffering=1)
        line(f"=== {_APP_NAME} second launch (another one is running) ===")
        return
    if os.path.exists(current):
        try:
            if os.path.exists(prev):
                os.remove(prev)
            os.replace(current, prev)
        except OSError:
            pass
    # BOM なし UTF-8。行バッファリングで落ちても書けたところまで残る。
    _FILE = open(current, "w", encoding="utf-8", buffering=1)

    mode = "frozen-exe" if getattr(sys, "frozen", False) else "script"
    line(f"=== {_APP_NAME} start | mode={mode} | log={current} ===")

    # 未捕捉例外も残す（--noconsole だと標準の表示先が無い）。
    def _hook(exc_type, exc, tb):
        import traceback
        line("UNCAUGHT: " + "".join(traceback.format_exception(exc_type, exc, tb)).rstrip())
        sys.__excepthook__(exc_type, exc, tb)

    sys.excepthook = _hook
    threading.excepthook = _thread_failure


def failure(task, error):
    # 例外文・スレッド名・絶対パスには個人情報やURLが混ざる場合がある。
    tb = error.__traceback__
    while tb and tb.tb_next:
        tb = tb.tb_next
    where = f' {tb.tb_frame.f_code.co_name}:{tb.tb_lineno}' if tb else ''
    line(f'[background] {task} {type(error).__name__}{where}')


def _thread_failure(args):
    if not isinstance(args.exc_value, SystemExit):
        failure('thread', args.exc_value)


def line(msg):
    """標準出力（開発時に見える）とファイルの両方へ出す。"""
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        print(msg)
    except Exception:
        pass
    if _FILE is None:
        return
    with _LOCK:
        try:
            _FILE.write(f"[{stamp}] {msg}\n")
            _FILE.flush()
        except Exception:
            pass


def preview(value, max_len=80):
    """長い値は全文を残さず「先頭＋長さ」にする。"""
    s = str(value)
    if len(s) <= max_len:
        return s
    return f"{s[:max_len]}...(len={len(s)})"


def start_memory_logging(counters):
    """Windowsの栞プロセスを5分ごとに計測する。"""
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes

    class MemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            *((name, ctypes.c_size_t) for name in (
                "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
                "PrivateUsage",
            )),
        ]

    def sample():
        try:
            get_process = ctypes.windll.kernel32.GetCurrentProcess
            get_process.restype = wintypes.HANDLE
            query = ctypes.windll.psapi.GetProcessMemoryInfo
            query.argtypes = (wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD)
            query.restype = wintypes.BOOL
            data = MemoryCounters()
            data.cb = ctypes.sizeof(data)
            interval = threading.Event()
            baseline = None
            while True:
                if not query(get_process(), ctypes.byref(data), data.cb):
                    line("[memory] Windows memory query failed")
                    return
                mib = 1024 * 1024
                private = data.PrivateUsage / mib
                if baseline is None:
                    baseline = private
                line(f"[memory] pid={os.getpid()} private_mib={private:.1f} "
                     f"since_start_mib={private - baseline:+.1f} "
                     f"working_set_mib={data.WorkingSetSize / mib:.1f} "
                     f"peak_working_set_mib={data.PeakWorkingSetSize / mib:.1f} {counters()}")
                interval.wait(300)
        except Exception as error:
            line(f"[memory] monitoring stopped: {type(error).__name__}")

    threading.Thread(target=sample, name="memory-log", daemon=True).start()


def secret_state(name, value):
    """秘密情報は値を出さず、設定されているかだけ記録する。"""
    return f"{name}=<set>" if (value or "").strip() else f"{name}=<unset>"
