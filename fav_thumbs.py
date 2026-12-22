r"""fav_thumbs — お気に入りのサムネを消えないように別に取っておく（2026-12-08）

なぜ必要か:
    一覧のサムネは img_cache\ に保存しているが、300MB を超えると古い順に消える。
    元記事や元画像が消えていたら、お気に入りのサムネが二度と出なくなる。
    そこでお気に入りにしたサムネだけ fav_thumbs\ へ1枚ずつ保存し、
    img_cache の片付け（_img_cache_trim）の対象から外す。

使い方（app.py から）:
    fav_thumbs.init(BASE_DIR, download=..., shrink=..., log=applog.line)
    fav_thumbs.on_add(bookmark)      # お気に入りにした時（裏で保存）
    fav_thumbs.on_remove(bookmark, remaining_bookmarks)
    fav_thumbs.read(url)             # 保存済みなら JPEG のバイト列、無ければ None
    fav_thumbs.start_backfill(load_bookmarks, lookup_thumb)  # 起動時に今ある分を保存

画像の取得・縮小は app.py の関数を借りる（礼儀作法・安全確認も向こうで済む）。

元のサムネURLが取れない時（2026-12-08 追加）:
    サイトが縮小版の画像だけ消すことがある（CNET Japan の .../t/184/138/d/... が 404、
    元の大きい画像は記事ページの og:image に残っていた）。そこで失敗した時だけ、
    記事ページを1回読んで og:image を取り直し、元のサムネURLと同じファイル名で保存する。
    ファイル名が同じなので、一覧（imgproxy）は何も変えずにそれを出せる。
"""

import hashlib
import json
import os
import threading
import time
from urllib.parse import urlparse, urlunparse

WIDTH = 400                 # 一覧で使う幅に合わせる
BACKFILL_DELAY = 5          # 起動から何秒後に、今ある分の保存を始めるか
BACKFILL_INTERVAL = 1.0     # 1枚ごとに空ける秒数（相手サイトに優しく）
FAIL_REST_DAYS = 7          # 取れなかったサムネは、起動時の取り直しを7日休む

_dir = None
_download = None
_shrink = None
_log = None
_page_image = None          # page_image(記事URL) -> 画像URL（無ければ空）。失敗した時の取り直し用
_lock = threading.Lock()
_busy = set()               # いま保存中のURL（二重取得しない）


def init(base_dir, *, download, shrink, page_image=None, log=None):
    """download(url) -> 画像バイト列（失敗は例外）、shrink(bytes, w) -> JPEG バイト列。
    page_image(記事URL) -> 記事ページの og:image（無ければ空。礼儀作法は向こうで守る）。"""
    global _dir, _download, _shrink, _page_image, _log
    _dir = os.path.join(base_dir, 'fav_thumbs')
    _download, _shrink, _page_image, _log = download, shrink, page_image, log


def _note(msg):
    if _log:
        try:
            _log(f'[fav-thumbs] {msg}')
        except Exception:
            pass


def _log_url(url):
    """ログにはURLのユーザー情報・query・fragmentを残さない。"""
    try:
        parsed = urlparse(str(url or ''))
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            return '<invalid-url>'
        host = parsed.hostname
        if ':' in host:
            host = f'[{host}]'
        port = f':{parsed.port}' if parsed.port else ''
        return urlunparse((parsed.scheme, host + port, parsed.path or '/', parsed.params, '', ''))
    except (TypeError, ValueError):
        return '<invalid-url>'


def path_for(url):
    return os.path.join(_dir, hashlib.sha1(url.encode('utf-8')).hexdigest() + '.jpg')


def has(url):
    return bool(url) and _dir is not None and os.path.exists(path_for(url))


def read(url):
    if not has(url):
        return None
    try:
        with open(path_for(url), 'rb') as f:
            return f.read()
    except OSError:
        return None


def _fetch(url, page_url):
    """サムネを取って縮める。元のURLがだめなら、記事ページの og:image で1回だけ取り直す。"""
    try:
        return _shrink(_download(url), WIDTH)
    except Exception as first:
        if not (page_url and _page_image):
            raise
        try:
            alt = _page_image(page_url)
        except Exception as e:
            raise RuntimeError(f'{first} / page: {str(e)[:80]}')
        if not alt or alt == url or alt.startswith('data:'):
            raise RuntimeError(f'{first} / page: no other image')
        raw = _shrink(_download(alt), WIDTH)
        _note(f'saved from page image: {_log_url(alt)[:160]} (was {type(first).__name__})')
        return raw


def save(url, page_url=None):
    """取りに行って保存する。保存できた（または既にある）なら True。
    page_url（記事のURL）を渡すと、元のサムネが取れない時に記事ページの画像で取り直す。"""
    if not url or _dir is None or url.startswith('data:'):
        return False
    if has(url):
        return True
    with _lock:
        if url in _busy:
            return False
        _busy.add(url)
    try:
        raw = _fetch(url, page_url)
        os.makedirs(_dir, exist_ok=True)
        path = path_for(url)
        tmp = path + '.tmp'
        with open(tmp, 'wb') as f:
            f.write(raw)
        os.replace(tmp, path)
        return True
    except Exception as e:
        _note(f'save failed: {type(e).__name__} url={_log_url(url)[:160]}')
        return False
    finally:
        with _lock:
            _busy.discard(url)


def _failed_path():
    return os.path.join(_dir, '_failed.json')


def _load_failed():
    try:
        with open(_failed_path(), 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_failed(data):
    try:
        os.makedirs(_dir, exist_ok=True)
        tmp = _failed_path() + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, _failed_path())
    except Exception as e:
        _note(f'failed-list save failed: {e}')


def on_add(bookmark):
    url = (bookmark or {}).get('thumbnail', '')
    if url and not has(url):
        threading.Thread(target=save, args=(url, (bookmark or {}).get('link', '')), daemon=True).start()


def on_remove(bookmark, remaining):
    """外したお気に入りのサムネを消す。同じ画像を使う別のお気に入りが残っていれば消さない。"""
    url = (bookmark or {}).get('thumbnail', '')
    if not url or not has(url):
        return
    if any(isinstance(b, dict) and b.get('thumbnail') == url for b in remaining or []):
        return
    try:
        os.remove(path_for(url))
    except OSError:
        pass


def backfill(load_bookmarks, lookup_thumb=None, *, delay=BACKFILL_DELAY, interval=BACKFILL_INTERVAL):
    """今あるお気に入りのうち、まだ保存していないサムネを1枚ずつ取る。
    取れなかったものは _failed.json に覚えて、FAIL_REST_DAYS 日は起動時に取り直さない
    （★を付け直した時は on_add でいつでも試す）。戻り値は (saved, failed, skipped)。"""
    if delay:
        time.sleep(delay)
    saved = failed = 0
    try:
        bookmarks = load_bookmarks() or []
    except Exception as e:
        _note(f'backfill: load failed: {e}')
        return 0, 0, 0
    todo = {}               # サムネURL -> 記事URL（取り直し用）
    for b in bookmarks:
        if not isinstance(b, dict):
            continue
        link = b.get('link', '')
        url = b.get('thumbnail') or (lookup_thumb(link) if lookup_thumb else '')
        if url and not url.startswith('data:') and not has(url) and url not in todo:
            todo[url] = link
    failed_at = _load_failed()
    now = time.time()
    rest = FAIL_REST_DAYS * 24 * 60 * 60
    skipped = 0
    for url in list(todo):
        if now - failed_at.get(url, 0) < rest:
            del todo[url]
            skipped += 1
    if not todo:
        if skipped:
            _note(f'backfill: {skipped} resting (failed recently)')
        return 0, 0, skipped
    _note(f'backfill: {len(todo)} to fetch, {skipped} resting')
    for i, (url, link) in enumerate(todo.items()):
        if i and interval:
            time.sleep(interval)
        if save(url, link):
            saved += 1
            failed_at.pop(url, None)
        else:
            failed += 1
            failed_at[url] = time.time()
    # もうお気に入りに無いURLは失敗リストから消す（リストが育ちすぎないように）
    alive = {b.get('thumbnail') for b in bookmarks if isinstance(b, dict)}
    failed_at = {u: t for u, t in failed_at.items() if u in alive or u in todo}
    _save_failed(failed_at)
    _note(f'saved {saved} / failed {failed} / resting {skipped}')
    return saved, failed, skipped


def start_backfill(load_bookmarks, lookup_thumb=None):
    threading.Thread(target=backfill, args=(load_bookmarks, lookup_thumb), daemon=True).start()
