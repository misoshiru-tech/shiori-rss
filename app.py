import sys
import os
import applog
import fav_thumbs   # お気に入りのサムネを消えないように別に取っておく
import polite   # サイトへの礼儀作法（名乗り・待つ・ETag・robots.txt）はこのファイルにまとめてある
import librarians   # 司書パック（librarians\<id>\pack.json を置くだけで司書が増える）
import window_state   # ウィンドウの大きさ・位置と列の幅を覚える（window_state.json）
import safe_net   # 外へ取りに行く時、家の中・PC 自身へはつながない（つなぐ瞬間にも確かめる）

# 多重起動の目印（Windows の名前付きミューテックス）は、ログを開くより前に取る（2026-12-08）。
# 先にログを開くと、2つ目の起動が動いている方の app.log を退避・上書きして消してしまうため。
_instance_mutex = None        # 起動中はずっと握っておく（手放すと次の起動を止められない）
_another_instance = False     # True＝別の栞がもう動いている
if __name__ == '__main__':
    try:
        import ctypes
        _k32 = ctypes.windll.kernel32
        _k32.CreateMutexW.restype = ctypes.c_void_p
        _h = _k32.CreateMutexW(None, False, 'Local\\ShioriRSSReader_single_instance')
        if _h:
            if _k32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
                _another_instance = True
            else:
                _instance_mutex = _h
    except Exception:
        pass
applog.init(rotate=not _another_instance)
import json
from html import unescape
import base64
import hashlib
import tempfile
import threading
import webbrowser
from urllib.parse import urljoin, urlparse, urlunparse
import time
import socket
import ipaddress
import subprocess
import segno
import io
import feedparser
import requests
import ai_backends as ai
from bs4 import BeautifulSoup, Comment
# Pillow は無くても起動できるようにする（exeに同梱されていない場合、画像リサイズだけスキップ）
try:
    from PIL import Image, ImageOps
except ImportError:
    Image = None
    ImageOps = None
from flask import (Flask, render_template, jsonify, request, Response, g,
                   make_response, send_from_directory)
from datetime import datetime, timedelta
import re

# PyInstallerでexe化した場合のパス解決
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
    TEMPLATE_DIR = os.path.join(sys._MEIPASS, 'templates')
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    TEMPLATE_DIR = os.path.join(BASE_DIR, 'templates')

applog.line(f'[startup] BASE_DIR: {BASE_DIR}')
applog.line(f'[startup] frozen (exe): {getattr(sys, "frozen", False)}')

# データ（フィード・既読・設定など）は data フォルダにまとめる（2026-12-17〜・data_dir.py）。
# 本体の部品（templates / static / librarians / logs）は今までどおり BASE_DIR。
import data_dir
DATA_DIR = data_dir.setup(BASE_DIR, migrate=(__name__ == '__main__' and not _another_instance),
                          log=applog.line)
applog.line(f'[startup] DATA_DIR: {DATA_DIR}')

FEEDS_FILE     = os.path.join(DATA_DIR, 'feeds.json')
HISTORY_FILE   = os.path.join(DATA_DIR, 'articles_history.json')
SETTINGS_FILE  = os.path.join(DATA_DIR, 'settings.json')
BOOKMARKS_FILE = os.path.join(DATA_DIR, 'bookmarks.json')
BOOKMARKS_BACKUP_FILE = os.path.join(DATA_DIR, 'bookmarks.json.bak')
ARCHIVES_FILE = os.path.join(DATA_DIR, 'archives.json')
ARCHIVES_BACKUP_FILE = os.path.join(DATA_DIR, 'archives.json.bak')
ARCHIVE_DATA_DIR = os.path.join(DATA_DIR, 'archive_data')
READ_FILE      = os.path.join(DATA_DIR, 'read_articles.json')
HISTORY_MAX    = 100   # フィードごとの最大保持件数
LIBRARIAN_FILE  = os.path.join(DATA_DIR, 'librarian_cache.json')
LIBRARIAN_CANDIDATE_LIMIT = 60
LIBRARIAN_TOP_N = 5    # 司書が選ぶ推薦記事の件数

_history_lock = threading.Lock()
_history_cache = None   # メモリキャッシュ（起動後は常にここを参照）
_history_dirty = False  # 未フラッシュの変更があるか
_blocked_files = set()  # 読めなかったファイルは再起動まで保護
_write_errors = set()
_settings_lock = threading.RLock()
_feeds_lock = threading.RLock()
_bookmarks_lock = threading.Lock()
_archives_lock = threading.Lock()


def _atomic_json_dump(path, data, *, indent=None):
    """同じフォルダに一時保存してから置き換え、途中終了によるJSON破損を防ぐ。"""
    directory = os.path.dirname(os.path.abspath(path))
    fd, temp_path = tempfile.mkstemp(prefix='.shiori-', suffix='.tmp', dir=directory)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=indent)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_path, path)
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


def _atomic_write_bytes(path, data):
    """本文HTML・画像などのバイナリも、一時ファイル経由で安全に保存する。"""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix='.shiori-', suffix='.tmp', dir=directory)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_path, path)
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


def _dpapi_crypt(value, *, protect):
    """Windowsのユーザー資格情報で文字列を暗号化・復号する。"""
    if os.name != 'nt':
        return None
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [('cbData', wintypes.DWORD),
                    ('pbData', ctypes.POINTER(ctypes.c_ubyte))]

    raw = value.encode('utf-8') if protect else base64.b64decode(value, validate=True)
    source = ctypes.create_string_buffer(raw)
    in_blob = DATA_BLOB(len(raw), ctypes.cast(source, ctypes.POINTER(ctypes.c_ubyte)))
    out_blob = DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    if protect:
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
        )
    else:
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
        )
    if not ok:
        raise ctypes.WinError()
    try:
        result = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)
    return base64.b64encode(result).decode('ascii') if protect else result.decode('utf-8')


def _protect_secret(value):
    if not value or not isinstance(value, str) or value.startswith('dpapi:'):
        return value
    encrypted = _dpapi_crypt(value, protect=True)
    return f'dpapi:{encrypted}' if encrypted else value


def _unprotect_secret(value):
    if not isinstance(value, str) or not value.startswith('dpapi:'):
        return value
    try:
        return _dpapi_crypt(value[6:], protect=False) or ''
    except Exception as e:
        # 別のWindowsユーザー/コンテキストで暗号化された値はここに来る（DPAPIはユーザー/
        # コンテキスト固有）。値そのものは出さず、失敗した事実だけ残す。放置すると
        # APIキーが黙って空文字扱いになり、機能全体が原因不明のまま死ぬ
        # （2026-07-22の事故、詳細はメモリ dpapi-cross-context-incident）。
        applog.line(f'[settings] DPAPI decrypt FAILED (falling back to empty): {e}')
        return ''

def _load_protected(path, kind, valid):
    """新規と読込失敗を区別する。失敗したファイルには終了時も書き込まない。"""
    try:
        try:
            f = open(path, 'r', encoding='utf-8')
        except FileNotFoundError:
            return kind()
        with f:
            data = json.load(f)
        if not isinstance(data, kind) or not valid(data):
            raise ValueError('invalid data')
        return data
    except (ValueError, OSError, RecursionError) as exc:
        if path not in _blocked_files:
            applog.line(f'[data] read blocked: {os.path.basename(path)} {type(exc).__name__}')
            _blocked_files.add(path)
        return kind()


def _valid_articles(rows):
    return isinstance(rows, list) and all(
        isinstance(a, dict) and isinstance(a.get('link'), str) for a in rows)


def load_history():
    global _history_cache
    if _history_cache is None:
        _history_cache = _load_protected(
            HISTORY_FILE, dict, lambda feeds: all(map(_valid_articles, feeds.values())))
        # 旧版で文字参照が残った記事も、再取得や履歴の削除なしで読めるようにする。
        for articles in _history_cache.values():
            for article in articles:
                for key in ('summary', 'full_summary', 'title', 'author'):
                    value = article.get(key)
                    if isinstance(value, str) and '&' in value and _ENTITY.search(value):
                        article[key] = clean_html(value)
    return _history_cache

def save_history(data):
    """キャッシュを更新し、ダーティフラグを立てる（実際の書き込みは非同期）"""
    global _history_cache, _history_dirty
    _history_cache = data
    _history_dirty = True

def _flush_cached(path, data, indent=None):
    if path in _blocked_files:
        return False
    try:
        _atomic_json_dump(path, data, indent=indent)
    except Exception as exc:
        if path not in _write_errors:
            applog.line(f'[data] save failed: {os.path.basename(path)} {type(exc).__name__}')
            _write_errors.add(path)
        return False
    _write_errors.discard(path)
    return True


def flush_history():
    global _history_dirty
    with _history_lock:
        if _history_dirty and _history_cache is not None:
            _history_dirty = not _flush_cached(HISTORY_FILE, _history_cache, indent=2)

def _history_flush_loop():
    """30秒ごとにキャッシュをファイルに書き出すバックグラウンドスレッド"""
    while True:
        time.sleep(30)
        _flush_background()


def _flush_background():
    # 一つの保存失敗で、ほかの保存や次回の定期処理まで止めない。
    for name, flush in [('history', flush_history), ('thumbnails', flush_thumb_cache), ('requests', polite.flush)]:
        try:
            flush()
        except Exception as error:
            applog.failure(name, error)

# ─── サムネイル永続キャッシュ ───────────────────────────────────────────
# RSSに画像が無いフィード（zenn/qiita/ascii等）は記事ページから og:image を後追い
# スクレイプ（/api/thumbnail）するが、結果を保存しないと毎回開くたびに何百件も取り直す
# ことになり「サムネがなかなか出ない/更新しても直らない」原因になる。
# 記事URLをキーに結果を永続化する: 値=画像URL（取れた） / 空文字''（取得成功だが画像なし）。
# スクレイプ失敗（タイムアウト等）は記録しない＝次回再試行する。
THUMB_CACHE_FILE = os.path.join(DATA_DIR, 'thumb_cache.json')
_thumb_cache = None
_thumb_lock  = threading.Lock()
_thumb_dirty = False

def load_thumb_cache():
    """メモリキャッシュから返す（初回のみファイル読み込み）"""
    global _thumb_cache
    if _thumb_cache is not None:
        return _thumb_cache
    if os.path.exists(THUMB_CACHE_FILE):
        try:
            with open(THUMB_CACHE_FILE, 'r', encoding='utf-8') as f:
                _thumb_cache = json.load(f)
                return _thumb_cache
        except Exception:
            pass
    _thumb_cache = {}
    return _thumb_cache

def set_thumb_cache(link, thumbnail):
    """サムネ結果を記録（thumbnail='' は『画像なし』を意味する確定値）"""
    global _thumb_dirty
    if not link:
        return
    cache = load_thumb_cache()
    if cache.get(link) == thumbnail:
        return
    cache[link] = thumbnail
    _thumb_dirty = True

def flush_thumb_cache():
    """キャッシュをファイルに書き出す（変更があるときだけ）"""
    global _thumb_dirty
    with _thumb_lock:
        if not _thumb_dirty or _thumb_cache is None:
            return
        try:
            _atomic_json_dump(THUMB_CACHE_FILE, _thumb_cache)
            _thumb_dirty = False
        except Exception:
            pass

def ai_provider(s):
    default = ai.extra.ID if ai.extra and (s.get(ai.extra.KEY) or ai.extra.models(s)) else 'ollama'
    return s.get('ai_provider', default)


def ai_enabled(s):
    return (ai_provider(s) in ai.PROVIDERS and
            s.get(ai.ENABLED, bool(ai.extra and s.get(ai.extra.KEY))) is True)


AI_ROUTES = {'translation_model': ai.PLAMO, 'librarian_model': ai.QWEN}
# 以前の一括設定は、同じモデルがインストール済みの時だけ再現する。
LEGACY_PRESET = dict(title=ai.PLAMO, translation=ai.PLAMO, summary='qwen3.5-4b',
                     librarian=ai.QWEN, dialogue='gemma-3-4b-it-rp-v0.1')
# タブの順番・表示名と保存キーはここから作る。旧版の共通指定も引き継ぐ。
AI_FEATURES = [
    dict(id='title', tab='見出し翻訳', label='一覧の見出し翻訳', translate=True, inherit='translation'),
    dict(id='translation', tab='本文翻訳', label='本文翻訳', translate=True),
    dict(id='summary', tab='記事要約', label='記事の要約'),
    dict(id='librarian', tab='おすすめ', label='司書のおすすめ'),
    dict(id='dialogue', tab='セリフ', label='司書のセリフ', inherit='librarian'),
]
FEATURES = tuple(f['id'] + '_model' for f in AI_FEATURES)
LOCAL_DEFAULT = 'qwen3.5-9b'
LOCAL_PRESET = {f['id']: 'plamo-3-translate-0.8b' if f.get('translate') else LOCAL_DEFAULT
                for f in AI_FEATURES}
LOCAL_SUMMARY_9B = '本文で最も重要な出来事を最初に置き、条件や例外、日付、数字、未確定の点を原文に沿って日本語で簡潔にまとめてください。本文が短ければ一文でも十分です。'


def local_hint(role, model, hint):
    if role == 'summary_model' and model == LOCAL_DEFAULT and not hint.strip():
        return LOCAL_SUMMARY_9B
    return hint


INHERIT = {f['id'] + '_model': f['inherit'] + '_model' for f in AI_FEATURES if 'inherit' in f}
TRANSLATION_FEATURES = {f['id'] + '_model' for f in AI_FEATURES if f.get('translate')}


def saved_feature_model(settings, role):
    # 以前の設定では見出しと本文、推薦とセリフがそれぞれ共通だった。
    return settings.get(role, settings.get(INHERIT.get(role), ''))


def ai_layout(settings):
    # 旧版の機能別指定があるときだけ使い分けを継続する。
    return settings.get('ai_layout') or ('mixed' if any(saved_feature_model(settings, role) for role in FEATURES) else 'single')


def feature_model(settings, role):
    if settings.get('ai_layout') == 'single':
        return ''
    return saved_feature_model(settings, role)


def local_translation(config, parts):
    key = config.models[0]
    if key == ai.PLAMO and config.temperature == 0.2:
        return ai.translate_plamo(parts)
    return ai.translate_local(parts, key, config.temperature)


def route_provider(s, selected):
    if selected.startswith('@'):
        return selected[1:].partition('/')[0]
    return 'lmstudio' if selected else ai_provider(s)


def valid_route_model(provider, model):
    if ai.extra and provider == ai.extra.ID:
        return ai.extra.valid_model(model)
    return provider != 'lmstudio' and ai.valid_model(provider, model)


def ai_config(s, role=None, *, test_provider=None):
    if not ai_enabled(s):
        return None
    provider = ai_provider(s)
    # 別端末の設定変更後、古い画面が意図しない宛先へ送信しない。
    if request and request.headers.get('X-Shiori-AI', provider) != provider:
        return None
    hint = saved_hint(s, role) if role else ''
    # @接続先/モデルID。ID 自体にも / が使われるので最初の区切りだけを外す。
    override = ''
    if test_provider:
        if test_provider not in ai.CUSTOM:
            return None
        provider = test_provider
    if role:
        selected = feature_model(s, role)
        header = 'X-Shiori-Dialogue' if role == 'dialogue_model' else 'X-Shiori-Model'
        if request and request.headers.get(header, request.headers.get('X-Shiori-Model', selected)) != selected:
            return None
        if selected.startswith('@'):
            provider = route_provider(s, selected)
            override = selected.partition('/')[2]
            if provider not in ai.PROVIDERS or (override and not valid_route_model(provider, override)):
                return None
        elif selected:
            if not ai.valid_model('lmstudio', selected):
                return None
            temp = (s.get('local_temperatures') or {}).get(selected, 0.2)
            return ai.Config('lmstudio', [selected], autoload=True, temperature=temp,
                             hint=local_hint(role, selected, hint))
    models = ai.extra.models(s) if ai.extra and provider == ai.extra.ID else [s.get(provider + '_model', '')]
    if override:
        models = [override]
    key = '' if provider in ai.LOCAL_PROVIDERS else s.get(provider + '_api_key', '')
    if provider in ai.CUSTOM:
        endpoint = s.get(provider+'_url', '')
        if request and (role or request.path == '/api/ai/test') and request.headers.get('X-Shiori-Connections', '') != s.get('ai_revision', ''):
            return None
        if not ai.chat_endpoint(endpoint) or not ai.valid_model(provider, models[0]):
            return None
        return ai.Config(provider, models, key, hint=hint, endpoint=endpoint)
    if not models or not models[0] or (provider not in ai.LOCAL_PROVIDERS and not key):
        return None
    if provider == 'lmstudio':
        return ai.Config(provider, models, key, hint=local_hint(role, models[0], hint),
                         autoload=models[0] == LOCAL_DEFAULT)
    return ai.Config(provider, models, key, hint=hint)


AI_SETUP = '設定 › AIで接続先とモデルを保存してください。'
_SECRET_FIELDS = ('openrouter_api_key', 'wifi_password', *(p+'_api_key' for p in ai.CUSTOM))
if ai.extra:
    _SECRET_FIELDS += (ai.extra.KEY,)


def load_settings():
    # Windowsではファイルの置換と読込が重なると、正常な設定も読込失敗扱いになる。
    # 更新処理からもこの関数を呼ぶので再入可能なロックを共用する。
    with _settings_lock:
        data = _load_protected(SETTINGS_FILE, dict, lambda d: all(
            isinstance(d.get(k, ''), str) for k in _SECRET_FIELDS))
    for key in _SECRET_FIELDS:
        if key in data:
            data[key] = _unprotect_secret(data[key])
    return data

def save_settings(data):
    stored = dict(data)
    for key in _SECRET_FIELDS:
        if key in stored:
            stored[key] = _protect_secret(stored[key])
    with _settings_lock:
        _atomic_json_dump(SETTINGS_FILE, stored, indent=2)


def _load_raw_settings_secrets():
    """復号できない実行コンテキストでも、既存のDPAPI値だけは失わないために読む。"""
    try:
        with open(SETTINGS_FILE, 'r', encoding='utf-8') as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return {}
        return {
            key: value for key in _SECRET_FIELDS
            if isinstance((value := raw.get(key)), str) and value.startswith('dpapi:')
        }
    except Exception:
        return {}

# ─── 司書システム ───
def load_librarian_cache():
    if os.path.exists(LIBRARIAN_FILE):
        try:
            with open(LIBRARIAN_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass
    return None

def save_librarian_cache(data):
    _atomic_json_dump(LIBRARIAN_FILE, data, indent=2)

def get_todays_articles():
    """履歴から過去24時間の記事を収集してフラットリストで返す"""
    with _history_lock:
        history = load_history().copy()
    registered = _registered_feed_urls()
    settings = load_settings()
    hidden_feeds = set(settings.get('hidden_feeds', []))
    now = datetime.now()
    cutoff = now - timedelta(hours=24)
    articles = []
    seen_links = set()
    for feed_url, feed_articles in history.items():
        # 非表示フィードはスキップ
        if feed_url not in registered or feed_url in hidden_feeds:
            continue
        for art in feed_articles:
            link = art.get('link', '')
            if not link or link in seen_links:
                continue
            date_str = art.get('date', '')
            # 日付不明・パース不能・24時間より古い記事は司書候補にしない
            # （以前は「日付不明は含める」だったため、日付の取れない古い記事が永遠に候補入りしていた）
            if not date_str:
                continue
            try:
                dt = datetime.strptime(date_str, '%Y-%m-%d %H:%M')
            except ValueError:
                continue
            if not cutoff <= dt <= now:
                continue
            seen_links.add(link)
            articles.append(art)
    # 日付降順で返す
    articles.sort(key=lambda a: a.get('date', ''), reverse=True)
    return articles

def score_articles_with_ai(articles, config):
    candidates = articles[:LIBRARIAN_CANDIDATE_LIMIT]
    ai.report_progress('score', 0, len(candidates))
    title_list = [
        {'id': i, 'title': a.get('title', ''), 'source': a.get('source', '')}
        for i, a in enumerate(candidates)
    ]

    structured = config.provider == 'lmstudio'
    prompt = score_prompt(title_list, config.hint or DEFAULT_AI_HINTS['librarian_model'], structured)
    if structured:
        # IDを必須キーにして、前置き・番号の重複・採点漏れを防ぐ。
        fields = {str(i): {'type':'integer', 'enum':list(range(11))} for i in range(len(candidates))}
        schema = {'type':'object', 'properties':fields, 'required':list(fields), 'additionalProperties':False}
        raw, model, err = ai.generate(config, prompt, schema=schema)
    else:
        raw, model, err = ai.generate(config, prompt)
    if err:
        return {}, model, err
    try:
        if structured:
            scores = json.loads(raw)
            if (not isinstance(scores, dict) or scores.keys() != fields.keys()
                    or any(type(v) is not int or not 0 <= v <= 10 for v in scores.values())):
                raise ValueError()
            return {int(k): float(v) for k, v in scores.items()}, model, None
        raw = re.sub(r'^```[a-z]*\n?', '', raw, flags=re.MULTILINE).strip('`').strip()
        scores = json.loads(raw)
        score_map = {int(s['id']): float(s.get('score', 0)) for s in scores
                     if 0 <= int(s['id']) < len(candidates)}

        if not score_map:
            raise ValueError('有効な点数がありません')
        return score_map, model, None
    except (TypeError, ValueError, KeyError, OverflowError, RecursionError):
        return {}, model, 'AIの回答から記事の点数を読み取れませんでした。もう一度試すか、設定で「司書のおすすめ」のモデルを確認してください。'


def pick_articles(articles, scores, seen):
    # 未紹介、次いで紹介が古い回から。各回の中では配信元を分散する。
    picked, sources = [], set()
    for age in sorted({seen.get(i, 0) for i in scores}):
        ranked = sorted((i for i in scores if seen.get(i, 0) == age),
                        key=scores.get, reverse=True)
        for allow_repeat in (False, True):
            for i in ranked:
                source = articles[i].get('source', '')
                if i in picked or (not allow_repeat and source in sources):
                    continue
                picked.append(i)
                sources.add(source)
                if len(picked) == LIBRARIAN_TOP_N:
                    return picked
    return picked


def build_recommendations(articles, top_indices, score_map):
    """スコアリング結果から推薦カードリストを作る"""
    # フィードURL → カテゴリ名のマップを作成
    feeds_cfg = load_feeds()
    feed_to_genre = {}
    for cat in feeds_cfg.get('categories', []):
        genre = cat.get('name', '')
        for f in cat.get('feeds', []):
            feed_to_genre[f.get('url', '')] = genre
            feed_to_genre[f.get('name', '')] = genre  # source名でも引けるように

    recs = []
    for rank, idx in enumerate(top_indices, 1):
        a = articles[idx]
        source = a.get('source', '')
        feed_url = a.get('feedUrl', '') or a.get('feed_url', '')
        genre = feed_to_genre.get(feed_url) or feed_to_genre.get(source) or ''
        recs.append({
            'rank': rank,
            'score': round(score_map.get(idx, 0), 1),
            'title': a.get('title', ''),
            'link':  a.get('link', '#'),
            'source': source,
            'feedName': source,
            'date':   a.get('date', ''),
            'summary': a.get('full_summary', '') or a.get('summary', ''),
            'thumbnail': a.get('thumbnail', ''),
            'genre': genre,
        })
    return recs

def extract_link_structure(soup, base_url, max_links=80):
    """aタグと祖先5階層の構造を抽出してLLMに渡す入力データを作る"""
    from urllib.parse import urlparse
    base_domain = urlparse(base_url).netloc
    links = []
    for a in soup.find_all('a', href=True):
        href  = a.get('href', '').strip()
        text  = a.get_text(strip=True)[:80]
        if not text or len(text) < 5:
            continue
        abs_href = urljoin(base_url, href)
        if urlparse(abs_href).netloc != base_domain:
            continue
        # 祖先5階層のパスを収集
        ancestors = []
        node = a.parent
        for _ in range(5):
            if node is None or not getattr(node, 'name', None):
                break
            cls = '.'.join(node.get('class', []))[:50]
            tag_str = node.name + ('.' + cls if cls else '')
            ancestors.append(tag_str)
            node = node.parent
        links.append({
            'text': text,
            'path': ' > '.join(reversed(ancestors)) + ' > a',
        })
        if len(links) >= max_links:
            break
    return links

def infer_selector_with_ai(page_url, soup, config):
    """AI にCSSセレクタを推論させる（複数モデルフォールバック対応）"""
    link_data = extract_link_structure(soup, page_url)
    if not link_data:
        return None, 'リンク構造を抽出できませんでした'

    prompt = (
        'You are a CSS selector expert analyzing a webpage.\n'
        'Below are anchor tags found on the page with their ancestor element paths:\n'
        + json.dumps(link_data, ensure_ascii=False)
        + '\n\nIdentify the CSS selector that selects article/post/news title links '
        'from this list or index page. '
        'Return ONLY one line of JSON with no explanation: '
        '{"selector": "your CSS selector here"}'
    )

    raw, model, err = ai.generate(config, prompt)
    if err:
        return None, f'AI のエラー: {err}'
    try:
        raw = re.sub(r'^```[a-z]*\n?', '', raw, flags=re.MULTILINE).strip('`').strip()
        result = json.loads(raw)
        selector = result.get('selector', '').strip()
        if not selector:
            return None, 'セレクタが空でした'
        return selector, None
    except Exception as e:
        return None, f'JSONパースエラー: {e}'

def merge_and_trim(feed_url, new_articles, *, max_count=HISTORY_MAX, refresh_dates=False):
    """新着を履歴にマージし、上限超え分を削除（お気に入りは除外）
    refresh_dates=True（RSS）では日時と訂正された記事の内容も更新する。
    （2026-12-08 の時差修正より前に保存された、9時間ずれた日時を直すため。
      スクレイプは取得のたびに「今」の時刻になるので上書きしない）"""
    with _history_lock:
        history = load_history()
        # dict で重複排除（link をキーに）
        existing = {a['link']: a for a in history.get(feed_url, [])}
        for a in new_articles:
            if a['link'] not in existing:
                existing[a['link']] = a
            elif refresh_dates:
                old = existing[a['link']]
                updates = {k:v for k,v in a.items() if v and v != old.get(k)}
                if updates.get('title') == '(タイトルなし)' and old.get('title'):
                    updates.pop('title')
                if updates:
                    merged = {**old, **updates}
                    if 'title' in updates:
                        merged.pop('translated_title', None)
                    if updates.keys() & {'title','summary','full_summary'}:
                        merged.pop('translated_content', None)
                        merged.pop('translation_truncated', None)
                        merged.pop('translation_media', None)
                        merged.pop('ai_summary', None)
                    existing[a['link']] = merged
        all_articles = list(existing.values())
        # 日付降順ソート
        all_articles.sort(key=lambda a: a.get('date', ''), reverse=True)
        # 画面側の一覧は別端末の登録より古い場合がある。間引く時だけ保存先を確認。
        trimmed = all_articles
        if len(all_articles) > max_count:
            with _bookmarks_lock:
                saved = {b['link'] for b in load_bookmarks()}
                if BOOKMARKS_FILE not in _blocked_files:
                    kept = 0
                    trimmed = []
                    for item in all_articles:
                        if item['link'] not in saved:
                            if kept >= max_count:
                                continue
                            kept += 1
                        trimmed.append(item)
        history[feed_url] = trimmed
        save_history(history)
    return trimmed

# static（同梱フォント）は templates と同じ所＝exe の時は exe の中から読む
STATIC_DIR = os.path.join(os.path.dirname(TEMPLATE_DIR), 'static')
app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=STATIC_DIR, static_url_path='/static')
# JSON中心のアプリなので通常は数MB未満。将来のOPML等も困らない余裕を持たせつつ、
# 巨大なリクエストを丸ごとメモリへ読ませない。
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

# デフォルトのフィード設定
# 初回は空（公開版でサイトを勝手に登録しない。2026-12-11〜）
DEFAULT_FEEDS = {"categories": []}

FEEDS_BACKUP_FILE = FEEDS_FILE + '.bak'   # 最後に正しく読めた購読リストの控え

def _read_feeds_file(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if validate_feeds_config(data)[0]:
            return data
        raise ValueError('invalid feed list')
    except (ValueError, OSError, RecursionError, TypeError) as exc:
        applog.line(f'[feeds] read failed: {os.path.basename(path)} {type(exc).__name__}')
        return None


def load_feeds():
    with _feeds_lock:
        try:
            os.stat(FEEDS_FILE)
        except FileNotFoundError:
            if not os.path.lexists(FEEDS_BACKUP_FILE):
                return DEFAULT_FEEDS
        except OSError:
            pass
        data = _read_feeds_file(FEEDS_FILE)
        if data is not None:
            return data
        # 正常な控えがあっても、壊れた本体を利用者の確認なしで置換しない。
        _blocked_files.add(FEEDS_FILE)
        return _read_feeds_file(FEEDS_BACKUP_FILE) or DEFAULT_FEEDS


def _feed_tag(data):
    raw = json.dumps(data, sort_keys=True, separators=(',', ':')).encode()
    return '"' + hashlib.sha256(raw).hexdigest() + '"'


def save_feeds(data, current):
    # 呼出側は読み取り・版の照合から書き込みまで _feeds_lock を保持する。
    if FEEDS_FILE in _blocked_files:
        raise OSError('feed list is protected')
    if os.path.exists(FEEDS_FILE):
        _atomic_json_dump(FEEDS_BACKUP_FILE, current, indent=2)
    _atomic_json_dump(FEEDS_FILE, data, indent=2)


def is_safe_url(url):
    """http/httpsのみ許可し、解決後IPも含めてローカル/プライベート宛を防ぐ。"""
    if not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme not in ('http', 'https'):
            return False
        hostname = parsed.hostname or ''
        if not hostname:
            return False
        # localhost / .local ドメインを除外
        if hostname.lower() in ('localhost',) or hostname.lower().endswith('.local'):
            return False
        # IP直書きだけでなく、DNS解決後の全IPも検査する
        try:
            ips = [ipaddress.ip_address(hostname)]
        except ValueError:
            infos = socket.getaddrinfo(hostname, None)
            ips = []
            seen_addrs = set()
            for info in infos:
                addr = info[4][0]
                if addr not in seen_addrs:
                    seen_addrs.add(addr)
                    ips.append(ipaddress.ip_address(addr))
        for ip in ips:
            if not safe_net.is_public_ip(ip):
                return False
    except Exception:
        return False
    return True


def _log_url(url):
    """ログ用URL。認証情報・query・fragmentは記録しない。"""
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


def _redact_log_text(value):
    """例外文に混ざったURLも、ログへ渡す前に秘密部分を落とす。"""
    return re.sub(r'https?://[^\s]+', lambda match: _log_url(match.group(0)), str(value or ''))

# ─── 悪用対策（2026-12-10）────────────────────────────────
# 1日に外へ取りに行く回数のゆるい上限。ふつうの使い方では届かない数（約1万5千フィード分）。
# 万一おかしな使われ方をしても、栞が相手サイトへ大量に通信し続けないための安全弁。設定では変えられない。
DAILY_FETCH_LIMIT = 30000
MAX_FEEDS = 500            # 登録できるフィードの上限（ゆるめ）
_daily_fetch = {'date': '', 'count': 0}
_daily_fetch_lock = threading.Lock()

def _count_daily_fetch():
    today = datetime.now().strftime('%Y-%m-%d')
    with _daily_fetch_lock:
        if _daily_fetch['date'] != today:
            if _daily_fetch['count']:
                applog.line(f"[safety] fetches on {_daily_fetch['date']}: {_daily_fetch['count']}")
            _daily_fetch.update(date=today, count=0)
        _daily_fetch['count'] += 1
        n = _daily_fetch['count']
    if n == DAILY_FETCH_LIMIT + 1:
        applog.line(f'[safety] daily fetch limit {DAILY_FETCH_LIMIT} reached')
    return n <= DAILY_FETCH_LIMIT

def safe_requests_get(url, *, max_redirects=5, **kwargs):
    """リダイレクト先も毎回検査してからGETする。"""
    if not _count_daily_fetch():
        raise requests.exceptions.ConnectionError('今日の取得上限に達しました')
    current = url
    kwargs = dict(kwargs)
    kwargs['allow_redirects'] = False
    # Brotli(br)を要求しない。brotli(cffi)デコーダに can_accept_more_data バグがあり、
    # 一部サイト（gadget2ch等）のBrotli応答の解凍に失敗して取得全体がエラーになるため、
    # 全GETで Accept-Encoding を gzip,deflate に固定する（呼び出し側指定があればそちら優先）。
    headers = dict(kwargs.get('headers') or {})
    headers.setdefault('Accept-Encoding', 'gzip, deflate')
    kwargs['headers'] = headers
    permanent = True   # たどった転送が全部 301/308（＝引っ越し）だったか
    hops = 0
    for _ in range(max_redirects + 1):
        if not is_safe_url(current):
            raise requests.exceptions.InvalidURL('URLが無効です')
        resp = polite.session().get(current, **kwargs)   # 接続を使い回す（毎回つなぎ直さない）
        if not resp.is_redirect:
            # 引っ越し先（全部 301/308 でたどり着いた先）。polite が覚えて次回は直接行く
            resp.shiori_moved_to = current if (hops and permanent) else None
            return resp
        location = resp.headers.get('Location', '')
        if not location:
            return resp
        if resp.status_code not in (301, 308):
            permanent = False
        hops += 1
        next_url = urljoin(resp.url, location)
        resp.close()
        current = next_url
    raise requests.exceptions.TooManyRedirects('リダイレクトが多すぎます')

polite.init(DATA_DIR, safe_requests_get, applog.line)

_ARTICLE_ALLOWED_TAGS = {
    'p', 'br', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'ul', 'ol', 'li', 'blockquote', 'pre', 'code',
    'strong', 'em', 'b', 'i', 'u', 's', 'a', 'img',
    'figure', 'figcaption', 'table', 'thead', 'tbody', 'tfoot',
    'tr', 'th', 'td', 'hr', 'sup', 'sub', 'picture', 'source',
}
_ARTICLE_FORBIDDEN_TAGS = {
    'script', 'style', 'iframe', 'object', 'embed', 'svg', 'math',
    'form', 'input', 'button', 'select', 'textarea', 'template',
    'meta', 'link', 'base', 'audio', 'video', 'canvas', 'noscript',
}


def _safe_article_url(value, base_url, *, allow_fragment=False, allow_mailto=False):
    if not isinstance(value, str):
        return ''
    value = value.strip()
    if not value:
        return ''
    if allow_fragment and value.startswith('#'):
        return value
    absolute = urljoin(base_url, value)
    try:
        parsed = urlparse(absolute)
    except Exception:
        return ''
    if parsed.scheme in ('http', 'https'):
        return absolute
    if allow_mailto and parsed.scheme == 'mailto':
        return absolute
    return ''


_IMG_SRC_ATTRS = (
    'src', 'data-src', 'data-original',
    # 遅延読み込みプラグインは src にダミー画像(data:)を置き、本物のURLを別属性へ隠す。
    # 3dnchu(WordPress)はこれで画像が1枚も残らなかった。
    'data-lazy-src', 'data-lazy-original', 'data-echo', 'data-image-src',
)
_IMG_SRCSET_ATTRS = ('data-lazy-srcset', 'srcset', 'data-srcset')


def _pick_image_src(attrs, base_url):
    """imgの実URLを拾う。srcがダミーの遅延読み込みにも対応する。"""
    for key in _IMG_SRC_ATTRS:
        url = _safe_article_url(attrs.get(key), base_url)
        if url:
            return url
    for key in _IMG_SRCSET_ATTRS:
        value = attrs.get(key)
        if isinstance(value, str) and value.strip():
            first = value.split(',')[0].strip().split(' ')[0]
            url = _safe_article_url(first, base_url)
            if url:
                return url
    return ''


def sanitize_article_html(content, base_url):
    """外部記事HTMLを、表示に必要な安全な要素と属性だけに絞る。"""
    for comment in content.find_all(string=lambda text: isinstance(text, Comment)):
        comment.extract()

    for tag in list(content.find_all(True)):
        if tag.parent is None:
            continue
        name = (tag.name or '').lower()
        if name in _ARTICLE_FORBIDDEN_TAGS:
            tag.decompose()
        elif name not in _ARTICLE_ALLOWED_TAGS:
            tag.unwrap()

    for tag in list(content.find_all(True)):
        if tag.parent is None:
            continue
        name = (tag.name or '').lower()
        original = dict(tag.attrs)
        tag.attrs = {}

        if name == 'a':
            href = _safe_article_url(
                original.get('href'), base_url, allow_fragment=True, allow_mailto=True
            )
            if href:
                tag['href'] = href
                tag['target'] = '_blank'
                tag['rel'] = 'noopener noreferrer'
            if isinstance(original.get('title'), str):
                tag['title'] = original['title'][:500]
        elif name == 'img':
            src = _pick_image_src(original, base_url)
            if not src:
                tag.decompose()
                continue
            tag['src'] = src
            tag['loading'] = 'lazy'
            tag['referrerpolicy'] = 'no-referrer'
            for key in ('alt', 'title'):
                if isinstance(original.get(key), str):
                    tag[key] = original[key][:500]
            for key in ('width', 'height'):
                value = str(original.get(key, ''))
                if value.isdigit():
                    tag[key] = str(min(int(value), 10000))
        elif name == 'source':
            if not tag.parent or (tag.parent.name or '').lower() != 'picture':
                tag.decompose()
                continue
            src = _pick_image_src(original, base_url)
            if not src:
                tag.decompose()
                continue
            # 表示直前にフロント側で /api/imgproxy へ変えるための候補を1つだけ残す。
            tag['srcset'] = src
        elif name in ('td', 'th'):
            for key in ('colspan', 'rowspan'):
                value = str(original.get(key, ''))
                if value.isdigit():
                    tag[key] = str(max(1, min(int(value), 100)))

    return content.decode_contents()


def prepare_article_html(content, base_url):
    """本文以外の広告・関連記事等を落とし、表示・魚拓共通の安全なHTMLを返す。"""
    noise_pattern = re.compile(
        r'related|recommend|share|sns|social|(?:^|\s)ad(?:\s|$)|ad[-_]|banner|promo|comment'
        r'|sidebar|widget|popup|modal|cookie|newsletter|follow|subscribe|toc'
        # 「前の記事／次の記事」ナビ。navyのような語への誤爆を避けるため区切り文字で挟む
        r'|(?:^|[-_\s])nav(?:[-_\s]|$)'
        # 寄付・支援のお願い（gigazineの#donation_wrapper / #donate_footer 等）
        r'|donate|donation',
        re.I
    )
    to_remove = []
    for tag in content.find_all(True):
        if tag.parent is None:
            continue
        cls = ' '.join(tag.get('class') or [])
        tag_id = tag.get('id') or ''
        if noise_pattern.search(cls) or noise_pattern.search(tag_id):
            to_remove.append(tag)
    for tag in to_remove:
        try:
            tag.decompose()
        except Exception:
            pass
    return sanitize_article_html(content, base_url)


def is_valid_feed_config_url(url):
    """feeds.json保存時の軽いURL検証。取得時はis_safe_urlでDNSまで検査する。"""
    if not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url.strip())
        hostname = parsed.hostname or ''
        return (
            parsed.scheme in ('http', 'https') and
            bool(hostname) and
            hostname.lower() != 'localhost' and
            not hostname.lower().endswith('.local')
        )
    except Exception:
        return False

def validate_feeds_config(data):
    """feeds.jsonの最低限の形を確認する。壊れた設定でUIが起動不能になるのを防ぐ。"""
    if not isinstance(data, dict) or not isinstance(data.get('categories'), list):
        return False, 'categories は配列である必要があります'
    total = sum(len(c['feeds']) for c in data['categories'] if isinstance(c, dict) and isinstance(c.get('feeds'), list))
    if total > MAX_FEEDS:
        return False, f'フィードは{MAX_FEEDS}件までです'
    for ci, cat in enumerate(data['categories']):
        if not isinstance(cat, dict):
            return False, f'categories[{ci}] はオブジェクトである必要があります'
        if not isinstance(cat.get('name'), str) or not cat.get('name').strip():
            return False, f'categories[{ci}].name が必要です'
        if not isinstance(cat.get('feeds'), list):
            return False, f'categories[{ci}].feeds は配列である必要があります'
        for fi, feed in enumerate(cat['feeds']):
            if not isinstance(feed, dict):
                return False, f'categories[{ci}].feeds[{fi}] はオブジェクトである必要があります'
            if not isinstance(feed.get('name'), str) or not feed.get('name').strip():
                return False, f'categories[{ci}].feeds[{fi}].name が必要です'
            if not is_valid_feed_config_url(feed.get('url')):
                return False, f'categories[{ci}].feeds[{fi}].url が無効です'
            if feed.get('type') not in (None, '', 'rss', 'scrape'):
                return False, f'categories[{ci}].feeds[{fi}].type が無効です'
            if 'siteUrl' in feed and not is_valid_feed_config_url(feed['siteUrl']):
                return False, '配信元サイトのURLが無効です'
            if 'selector' in feed and not isinstance(feed.get('selector'), str):
                return False, f'categories[{ci}].feeds[{fi}].selector は文字列である必要があります'
    return True, ''

_ENTITY = re.compile(r'&(?:amp;)?(#[0-9]{1,8}|#[xX][0-9a-fA-F]{1,8}|[a-zA-Z][a-zA-Z0-9]{1,31});')


def _decode_entities(text):
    return _ENTITY.sub(lambda m: unescape('&' + m[1] + ';'), text).replace('\xa0', ' ')


def clean_html(text):
    if not text:
        return ""
    # 完結した文字参照だけを展開（URL中の &copy= などは変更しない）。
    clean = _decode_entities(text)
    # ② タグを除去（エンコード済みタグも含めて確実に除去）
    clean = re.sub(r'<[^>]+>', '', clean)
    # ③ 念のため残った < > も除去（SVGパス等の断片）
    clean = re.sub(r'<[^>]*$', '', clean)  # 閉じられていないタグの断片
    # ④ SVGパスデータの残骸を除去（例: m108,0h0C48.35,0,0,48.35,0,108 のような座標列）
    #    タグ除去後にAIが属性値をテキストとして出力する場合の対策
    clean = re.sub(r'[mMlLhHvVcCsSqQtTaAzZ][\d.,\s\-]{20,}', '', clean)
    return clean.strip()

def parse_date(entry):
    # ① feedparserがパース済みのstruct_timeを優先
    # feedparser の struct_time は世界標準時（UTC）。そのまま出すと日本時間より9時間早く見えるので、
    # PCの時刻（日本ならJST）に直してから文字にする（2026-12-08）
    for attr in ['published_parsed', 'updated_parsed', 'created_parsed']:
        val = getattr(entry, attr, None)
        if val:
            try:
                import calendar
                dt = datetime.fromtimestamp(calendar.timegm(val))
                return dt.strftime('%Y-%m-%d %H:%M')
            except Exception:
                pass
    # ② struct_timeが無い場合、文字列の日付フィールドをRFC822等としてパース
    for attr in ['published', 'updated', 'created', 'date']:
        s = entry.get(attr) if hasattr(entry, 'get') else getattr(entry, attr, None)
        if s:
            try:
                from email.utils import parsedate_to_datetime
                dt = parsedate_to_datetime(s)
                if dt:
                    if dt.tzinfo is not None:
                        dt = dt.astimezone().replace(tzinfo=None)   # 時差つきならPCの時刻に直す
                    return dt.strftime('%Y-%m-%d %H:%M')
            except Exception:
                pass
    return ''

@app.route('/')
def index():
    response = make_response(render_template('index.html', features=AI_FEATURES, legacy_preset=LEGACY_PRESET,
                                           local_preset=LOCAL_PRESET, summary_9b=LOCAL_SUMMARY_9B,
                                           enabled_key=ai.ENABLED, extra_ui=ai.extra.UI if ai.extra else None))
    # inline script/style は現行UIが使うため制限せず、画像の外部直読みだけを確実に止める。
    response.headers['Content-Security-Policy'] = "img-src 'self' data: blob:"
    return response

@app.route('/api/feeds')
def get_feeds_config():
    feeds = load_feeds()
    response = jsonify(feeds)
    response.headers['ETag'] = _feed_tag(feeds)
    response.headers['Cache-Control'] = 'no-store'
    if FEEDS_FILE in _blocked_files:
        response.headers['X-Shiori-Read-Only'] = '1'
    return response

def _norm_thumb_url(url, base):
    """サムネイルURLを絶対URLに正規化する。
    WordPress系フィード（unity3d.jp 等）は RSS 内の画像を /wp-content/... の
    相対パスで書くことがあり、そのままだとアプリ自身のオリジンを指して 404 →
    サムネイルが表示されない。記事リンク(base)基準で絶対URLに変換する。"""
    if not url:
        return ''
    url = url.strip()
    if not url or url.startswith('data:'):
        return ''
    if url.startswith('//'):              # プロトコル相対 //example.com/x.jpg
        return 'https:' + url
    if url.startswith(('http://', 'https://')):
        return url
    if base:                              # 相対パス /wp-content/... や ../img/x.jpg
        try:
            return urljoin(base, url)
        except Exception:
            return url
    return url

def extract_thumbnail(entry):
    """記事からサムネイル画像URLを取得する（複数フォーマット対応）。
    抽出後、相対URLは記事リンク基準で絶対URLに正規化する。"""
    raw = _extract_thumbnail_raw(entry)
    return _norm_thumb_url(raw, getattr(entry, 'link', '') or '')

def _extract_thumbnail_raw(entry):
    """記事からサムネイル画像URLを取得する（生の値。正規化は呼び出し側）"""
    # 1. media:thumbnail（最も明示的）
    media_thumbnail = getattr(entry, 'media_thumbnail', None)
    if media_thumbnail and len(media_thumbnail) > 0:
        url = media_thumbnail[0].get('url', '')
        if url:
            return url

    # 2. media:content（画像タイプのもの）
    media_content = getattr(entry, 'media_content', None)
    if media_content and len(media_content) > 0:
        for mc in media_content:
            if mc.get('medium') == 'image' or mc.get('type', '').startswith('image'):
                url = mc.get('url', '')
                if url:
                    return url
        # typeが不明でもurlがあれば使う（4Gamer等）
        for mc in media_content:
            url = mc.get('url', '')
            if url and not url.endswith(('.mp4', '.webm', '.ogg', '.mp3')):
                return url

    # 3. enclosures
    enclosures = getattr(entry, 'enclosures', []) or []
    for enc in enclosures:
        if enc.get('type', '').startswith('image'):
            url = enc.get('href', '')
            if url:
                return url
    # 3b. 形式の書き方が崩れた画像の添付（Zennは type="false"）。音声・動画ではなく、URLが画像らしい物だけ拾う
    for enc in enclosures:
        url = enc.get('href', '')
        typ = (enc.get('type', '') or '').lower()
        if url and not typ.startswith(('audio', 'video', 'application')) and _looks_like_image_url(url):
            return url

    # 3c. iTunes（ポッドキャスト）形式の記事画像 <itunes:image href="...">
    image = getattr(entry, 'image', None)
    if isinstance(image, dict) and image.get('href'):
        return image['href']

    # 4. feedparserのcontentリスト（content:encodedなど）
    link = getattr(entry, 'link', '') or ''
    content_list = getattr(entry, 'content', []) or []
    for c in content_list:
        url = _first_img_in_html(c.get('value', ''), link)
        if url:
            return url

    # 5. summaryのimgタグから抽出
    raw_summary = getattr(entry, 'summary', '') or getattr(entry, 'description', '') or ''
    url = _first_img_in_html(raw_summary, link)
    if url:
        return url

    return ''


_IMG_TAG_RE = re.compile(r'<img\b[^>]*>', re.I)
_ATTR_RE = re.compile(r'''([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')''')
_IMG_EXT_RE = re.compile(r'\.(?:jpe?g|png|webp|gif|avif)$', re.I)

def _looks_like_image_url(url):
    path = urlparse(url).path.lower()
    return bool(_IMG_EXT_RE.search(path)) or '/image/' in path or '/images/' in path

def _first_img_in_html(raw, base_url):
    """本文HTMLの中の最初の「本物の」画像URL。遅延読み込み（src がダミーで data-src に本物）にも対応し、
    計測用の1px画像は飛ばす（2026-12-08 までは src= だけを見ていて、ダミーの data: で諦めていた）。"""
    if not raw or '<img' not in raw.lower():
        return ''
    for m in _IMG_TAG_RE.finditer(raw):
        attrs = {k.lower(): (a or b) for k, a, b in _ATTR_RE.findall(m.group(0))}
        if attrs.get('width') in ('0', '1') or attrs.get('height') in ('0', '1'):
            continue
        url = _pick_image_src(attrs, base_url)
        if url:
            return url
    return ''

USER_AGENT = polite.USER_AGENT   # Chromeのふりをせず「栞」と名乗る（中身は polite.py）

def fetch_feed_content(url, conditional=False):
    """requestsでフィードを取得してfeedparserに渡す（海外サイト・SSL対応）

    conditional=True のときは前回の ETag / Last-Modified を添えて聞く。
    変わっていなければ (None, polite.NOT_MODIFIED) を返す（呼び出し側で履歴を使う）。
    429/503（混雑・待って）を受けたら、そのサイトはしばらく取りに行かない。"""
    wait = polite.backoff_left(url)
    if wait:
        return feedparser.parse(b''), f'サイトが混雑中のため休止中（あと{wait}秒）'
    headers = {
        'User-Agent': USER_AGENT,
        'Accept': 'application/rss+xml, application/atom+xml, application/xml, text/xml, */*',
        'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
        'Accept-Encoding': 'gzip, deflate',
        'Connection': 'keep-alive',
    }
    if conditional:
        headers.update(polite.conditional_headers(url))
    # 引っ越し済み（301/308）と分かっているフィードは、転送をたどらず引っ越し先へ直接行く
    target = polite.moved_to(url)

    def _handle(resp):
        moved = getattr(resp, 'shiori_moved_to', None)
        if moved and resp.status_code < 400:
            polite.remember_moved(url, moved)
        elif target != url and resp.status_code >= 400 and resp.status_code not in polite.BACKOFF_DEFAULT:
            polite.drop_moved(url)   # 引っ越し先で失敗 → 忘れて次回は元のURLから
        if resp.status_code == 304 and conditional:
            return None, polite.NOT_MODIFIED
        if polite.note_response(url, resp):
            return feedparser.parse(b''), f'HTTP {resp.status_code}（サイトが混雑中。しばらく待ってから取り直します）'
        resp.raise_for_status()
        feed = feedparser.parse(resp.content)
        if feed.bozo and not any(e.get('title') or e.get('link') for e in feed.entries):
            return None, '配信データが壊れているため読み込めませんでした。'
        if feed.entries or feed.feed.get('title'):
            if conditional:
                polite.remember_validators(url, resp)
            return feed, None
        return feed, 'フィードの内容が空です'

    # 証明書（サイトの身分証）に問題がある時は読まない。確認を外して読みに行くと、
    # 偽のサイトと見分けられなくなるため（2026-12-18 公開前の点検でやめた）
    t0 = time.time()
    try:
        resp = safe_requests_get(target, headers=headers, timeout=15)
        polite.note_slow('feed', url, time.time() - t0)
        return _handle(resp)
    except requests.exceptions.SSLError:
        return feedparser.parse(b''), 'サイトの証明書に問題があり、安全を確かめられないため読めませんでした'
    except requests.exceptions.HTTPError as e:
        return feedparser.parse(b''), f'HTTP {e.response.status_code}'
    except requests.exceptions.ConnectionError:
        if target != url:
            polite.drop_moved(url)
        return feedparser.parse(b''), '接続できませんでした'
    except requests.exceptions.Timeout:
        return feedparser.parse(b''), 'タイムアウト'
    except Exception as e:
        return feedparser.parse(b''), str(e)

def _inject_cached_thumbs(articles):
    """サムネ空の記事に、過去のOGPスクレイプ結果(thumb_cache)を注入する。
    取得処理を待たず即表示でき、再スクレイプも不要になる。"""
    tcache = load_thumb_cache()
    if not tcache or not articles:
        return articles
    for a in articles:
        if not a.get('thumbnail'):
            cached = tcache.get(a.get('link', ''))
            if cached:
                a['thumbnail'] = cached
    return articles

# 外へ取りに行くのは「登録したフィード」と「そこから来た記事」だけ（2026-12-10）。
# 栞を任意のURLを取りに行く踏み台にさせないため。フィード追加の確認（/api/probe）は人の操作なので別。
def _registered_feed_urls():
    try:
        cfg = load_feeds()
        return {f.get('url') for c in cfg.get('categories', []) for f in c.get('feeds', []) if f.get('url')}
    except Exception:
        return set()

def _is_registered_feed(url):
    return url in _registered_feed_urls()

def _is_known_article(url):
    if not url:
        return False
    with _history_lock:
        history = load_history()
        for arts in history.values():
            for a in arts:
                if a.get('link') == url:
                    return True
    try:
        if any(b.get('link') == url for b in _locked_load_bookmarks()):
            return True
    except Exception:
        pass
    try:
        if any(a.get('link') == url for a in load_archives().get('archives', [])):
            return True
    except Exception:
        pass
    return False

@app.route('/api/fetch', methods=['POST'])
def fetch_feed():
    data = request.get_json(silent=True) or {}
    url        = data.get('url', '')
    if not is_safe_url(url):
        return jsonify({'success': False, 'error': 'URLが無効です', 'articles': []})
    if not _is_registered_feed(url):
        return jsonify({'success': False, 'error': '登録されていないフィードです', 'articles': []}), 403
    try:
        # 同じフィードを短時間に2回取りに行かない（起動直後の表示用とバッジ用が重なっても1回で済む）
        feed, err = polite.once(url, lambda: fetch_feed_content(url, conditional=True))
        if err == polite.NOT_MODIFIED:
            with _history_lock:
                cached = load_history().get(url, [])
            if cached:
                # 前回から変わっていない → 手元の履歴をそのまま返す（相手は中身を送らずに済む）
                return jsonify({'success': True, 'articles': _inject_cached_thumbs(list(cached)),
                                'not_modified': True})
            # 手元に履歴が無いのに 304 → 目印を捨てて普通に取り直す
            polite.drop_validators(url)
            polite.forget(url)
            feed, err = polite.once(url, lambda: fetch_feed_content(url))
        if not feed or (not feed.entries and err):
            # 取得失敗でも履歴があれば返す
            with _history_lock:
                cached = load_history().get(url, [])
            if cached:
                return jsonify({'success': True, 'articles': _inject_cached_thumbs(cached),
                                'from_cache': True, 'warning': err})
            return jsonify({'success': False, 'error': err or '取得失敗', 'articles': []})
        articles = []
        for entry in feed.entries:          # 件数上限はサーバー側履歴に任せる
            raw_summary = clean_html(getattr(entry, 'summary', '') or getattr(entry, 'description', ''))
            short_summary = raw_summary[:120] + '…' if len(raw_summary) > 120 else raw_summary
            title = clean_html(entry.get('title', ''))
            link = entry.get('link', '').strip()
            if link and link != '#':
                link = urljoin(url, link)
            if not is_valid_feed_config_url(link):
                if not (title or raw_summary):
                    continue
                # 記事URLを持たない配信は購読先と固有IDで区別する。外部には開かない。
                identity = entry.get('id') or [title, parse_date(entry), raw_summary]
                link = 'urn:shiori:' + hashlib.sha256(json.dumps([url, identity]).encode()).hexdigest()
            articles.append({
                'title':        title or '(タイトルなし)',
                'link':         link,
                'author':       clean_html(getattr(entry, 'author', '') or ''),
                'summary':      short_summary,
                'full_summary': raw_summary,
                'date':         parse_date(entry),
                'source':       feed.feed.get('title', url),
                'thumbnail':    extract_thumbnail(entry),
            })
        if feed.entries and not articles:
            return jsonify(success=False, error='読める記事がありません。', articles=[])
        all_articles = merge_and_trim(url, articles, refresh_dates=True)
        # RSSに画像が無い記事は、過去にOGPスクレイプして取れたサムネを注入（即表示・再取得不要）
        _inject_cached_thumbs(all_articles)
        return jsonify({'success': True, 'articles': all_articles})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e), 'articles': []})

@app.route('/api/probe-direct', methods=['POST'])
def probe_feed():
    """URLからフィード情報（タイトル）を取得する"""
    data = request.get_json(silent=True) or {}
    url = data.get('url', '')
    if not is_safe_url(url):
        return jsonify({'success': False, 'error': 'URLが無効です'})
    try:
        feed, err = fetch_feed_content(url)
        if not feed or (not feed.entries and not feed.feed.get('title') and err):
            return jsonify({'success': False, 'error': err or 'フィードを読み込めませんでした'})
        title = feed.feed.get('title', '') or feed.feed.get('subtitle', '')
        return jsonify({'success': True, 'title': clean_html(title)})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

# 探索結果は短時間だけメモリに保持。購読一覧や個人データには書き込まない。
_probe_cache = {}
_probe_lock = threading.Lock()
_probe_slots = threading.BoundedSemaphore(2)
_PROBE_HINT = re.compile(r'(?<![a-z0-9])(?:rss\d*|atom|feeds?|syndication|abonnieren|flux|suscribirse)(?![a-z0-9])|フィード|配信一覧|订阅|訂閱|피드|\.(?:xml|rdf)(?:$|[?#\s])',re.I)


def _probe_links(soup, base, header):
    # HTML と同様に HTTP の Link ヘッダーで配信先を案内するサイトもある。
    for item in requests.utils.parse_header_links(header):
        if 'alternate' in item.get('rel','').lower().split() and re.search('rss|atom|rdf|xml',item.get('type',''),re.I):
            try:
                yield urljoin(base,item['url']).split('#')[0], item.get('title',''), True
            except (KeyError, ValueError):
                continue
    base_tag = soup.find('base', href=True)
    if base_tag:
        try:
            base = urljoin(base, base_tag['href'])
        except ValueError:
            pass
    for el in soup.find_all(['link', 'a'], href=True):
        href = el['href'].strip()
        if not href or href.startswith('#'):
            continue
        label = el.get('title', '')[:160]
        if el.name == 'link':
            if 'alternate' not in [v.lower() for v in el.get('rel', [])]:
                continue
            if not re.search('rss|atom|rdf|xml', el.get('type', ''), re.I) and not _PROBE_HINT.search(href):
                continue
        else:
            label += ' ' + el.get_text(' ', strip=True)[:120] + ' ' + el.get('aria-label', '')
            if not _PROBE_HINT.search(href + ' ' + label + ' ' + el.get('type','')):
                continue
        try:
            candidate = urljoin(base, href).split('#')[0]
        except ValueError:
            continue
        yield candidate, label, el.name == 'link'


def _discover_feeds(url):
    deadline = time.monotonic() + 14
    remaining = 8 * 1024 * 1024
    visited, found = set(), {}
    pending = [(url, '', 0)]
    guesses = []
    error = ''
    while (pending or (guesses and not found)) and len(visited) < 12 and len(found) < 8:
        if time.monotonic() >= deadline or remaining <= 0:
            break
        target, label, depth = (pending or guesses).pop(0)
        if target in visited:
            continue
        visited.add(target)
        try:
            if polite.backoff_left(target):
                error = 'サイトが混雑しています。時間をおいてもう一度お試しください。'
                break
            with safe_requests_get(target, headers={'User-Agent':USER_AGENT,
                    'Accept':'application/rss+xml, application/atom+xml, application/xml, text/html, */*',
                    'Accept-Language':'ja,en;q=0.8'}, stream=True, max_redirects=4,
                    timeout=max(0.2,min(5,deadline-time.monotonic()))) as response:
                if polite.note_response(response.url, response):
                    error = 'サイトが混雑しています。時間をおいてもう一度お試しください。'
                    break
                response.raise_for_status()
                final = response.url.split('#')[0]
                if final != target and final in visited:
                    continue
                visited.add(final)
                body = bytearray()
                for chunk in response.iter_content(32768):
                    remaining -= len(chunk)
                    if time.monotonic() >= deadline:
                        raise requests.Timeout()
                    if remaining < 0 or len(body)+len(chunk) > 3*1024*1024:
                        raise OverflowError()
                    body.extend(chunk)
            raw = bytes(body)
            if re.search(rb'<(?:[\w.-]+:)?(?:rss|feed|rdf)\b',raw[:8192],re.I) or raw.startswith((b'\xff\xfe',b'\xfe\xff')):
                parsed = feedparser.parse(raw)
                entries = [e for e in parsed.entries if e.get('title') or e.get('link')]
                if parsed.version and entries:
                    name = clean_html(parsed.feed.get('title') or label or final).strip() or final
                    hint = (name+' '+label+' '+final).lower()
                    score = 0
                    if re.search(r'comment|コメント|category|カテゴリ|tag/|author/',hint):
                        score -= 20
                    if re.search(r'新着|最新|主要|ニュース|news|latest', hint):
                        score += 5
                    if urlparse(final).path.rstrip('/') in ('/feed','/rss','/atom','/index.xml','/feed.xml','/rss.xml'):
                        score += 5
                    found[final] = dict(url=target, title=name[:200],
                                        sample=clean_html(entries[0].get('title',''))[:110], score=score)
                    if not depth:
                        break
                    continue
                if parsed.version:
                    if not depth:
                        error = '配信先は見つかりましたが、読める記事がありません。'
                        break
                    continue
            if depth >= 2 or not re.search(rb'<(?:html|head|link|a)\b',raw[:32768],re.I):
                continue
            soup = BeautifulSoup(raw, 'html.parser')
            links = {}
            for candidate, title, advertised in _probe_links(soup, final, response.headers.get('Link','')):
                if (candidate not in visited and len(candidate)<=2048 and
                        is_valid_feed_config_url(candidate) and urlparse(candidate).username is None):
                    links.setdefault(candidate, (title,advertised))
                if len(links) >= 24:
                    break
            choices = [(k,v[0],depth+1) for k,v in sorted(links.items(),key=lambda item:not item[1][1])]
            if depth == 0:
                pending.extend(choices)
                guesses = [(urljoin(final,path),'',1 if path=='/rss' else 2) for path in ('/feed','/rss','/rss.xml','/atom.xml','/feed.xml')]
            else:
                pending[:0] = choices
        except requests.exceptions.HTTPError as exc:
            if not depth:
                error = f'サイトを開けませんでした（HTTP {exc.response.status_code}）。URLをご確認ください。'
        except requests.exceptions.Timeout:
            error = '確認に時間がかかっています。少し待ってから再度お試しください。'
        except OverflowError:
            error = 'ページが大きいため確認を中断しました。RSSのURLを直接入力できます。'
        except (requests.RequestException, ValueError):
            if not depth:
                error = 'サイトに接続できませんでした。URLと通信状況をご確認ください。'
    if not found:
        return dict(success=False, error=error or 'RSSが見つかりませんでした。サイトのRSS一覧ページや配信URLでも探せます。')
    feeds = sorted(found.values(),key=lambda f:-f['score'])
    for feed in feeds:
        del feed['score']
    feeds[0]['recommended'] = True
    return dict(success=True, title=feeds[0]['title'], feeds=feeds, detected=feeds[0]['url'] != url)


@app.route('/api/probe', methods=['POST'])
def detect_feed():
    data = request.get_json(silent=True) or {}
    url = data.get('url') if isinstance(data,dict) else None
    if not isinstance(url,str) or len(url)>2048 or not is_valid_feed_config_url(url):
        return jsonify(success=False,error='URLが不正です')
    url = url.strip().split('#')[0]
    if urlparse(url).username is not None:
        return jsonify(success=False,error='認証情報を含まないURLを入力してください。')
    with _probe_lock:
        expires, result = _probe_cache.get(url,(0,None))
        if expires > time.monotonic():
            return jsonify(result)
    if not _probe_slots.acquire(blocking=False):
        return jsonify(success=False,error='別の配信先を確認中です。少し待ってお試しください。')
    try:
        result = _discover_feeds(url)
        if result['success']:
            with _probe_lock:
                if len(_probe_cache)>=32:
                    _probe_cache.pop(next(iter(_probe_cache)))
                _probe_cache[url]=(time.monotonic()+300,result)
        return jsonify(result)
    except Exception as exc:
        applog.line(f'[probe] {type(exc).__name__}')
        return jsonify(success=False,error='配信情報を読み取れませんでした。RSSのURLもお試しください。')
    finally:
        _probe_slots.release()


def _fetch_article_content(url):
    """記事ページを取得し、本文っぽい要素(content soup)とレスポンスを返す。
    (content_or_None, resp) を返す。fetch_article(HTML用) と scrape_article_body(テキスト用) で共用。"""
    headers = {
        'User-Agent': USER_AGENT,
        'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
    }
    resp = safe_requests_get(url, headers=headers, timeout=12)
    resp.encoding = resp.apparent_encoding
    soup = BeautifulSoup(resp.text, 'html.parser')

    # 不要なタグを除去
    for tag in soup(['script', 'style', 'nav', 'header', 'footer',
                     'iframe', 'aside', 'form', 'button', 'noscript']):
        tag.decompose()

    # 本文っぽい要素を優先順で探す
    content = None
    for sel in [
        'article', '[role="main"]', 'main',
        '.article-body', '.article__body', '.post-content',
        '.entry-content', '.content-body', '.articleBody',
        '#article-body', '#main-content', '#content',
    ]:
        content = soup.select_one(sel)
        if content and len(content.get_text(strip=True)) > 100:
            break

    if not content:
        content = soup.find('body')
    if content:
        _strip_link_dense_lists(content)
    return content, resp


def _strip_link_dense_lists(content):
    """本文内に残ったカテゴリ一覧・パンくずリストなど、リンクだらけの<ul>/<ol>を除去する。
    <nav>/<header>/<footer>は既に除去済みだが、素のdiv/ulで組まれたメガメニューはタグ名だけでは判別できないため、
    リンクテキストの占める割合(リンク密度)で判定する（本文中の通常の箇条書きは大半が地の文なので誤爆しにくい）。"""
    for tag in content.find_all(['ul', 'ol']):
        if tag.parent is None:
            continue
        text = tag.get_text(strip=True)
        if len(text) < 40:
            continue
        link_text = ''.join(a.get_text(strip=True) for a in tag.find_all('a'))
        if link_text and len(link_text) / len(text) > 0.7:
            tag.decompose()

def scrape_article_body(url):
    """記事本文をプレーンテキストで返す（最大6000文字）。要約用。"""
    content, _ = _fetch_article_content(url)
    if not content:
        return ''
    if urlparse(url).hostname in ('togetter.com','www.togetter.com'):
        posts = []
        for node in content.select('.type_tweet .tweet'):
            text = re.sub(r'(?:https?://|(?:pic\.)?x\.com/)\S+|@[a-zA-Z0-9_]+', '', node.get_text(' ', strip=True))
            text = ' '.join(text.split())
            if len(text) >= 12 and text not in posts:
                posts.append(text)
        if posts:
            return '\n'.join('・' + post for post in posts)[:6000]
    return content.get_text(separator='\n', strip=True)[:6000]

@app.route('/api/article', methods=['POST'])
def fetch_article():
    """記事ページの本文をスクレイピングして返す"""
    data = request.get_json(silent=True) or {}
    url = data.get('url', '')
    if not is_safe_url(url):
        return jsonify({'success': False, 'error': 'URLが無効です'})
    if not _is_known_article(url):
        return jsonify({'success': False, 'error': '登録フィードの記事ではありません'}), 403
    try:
        content, resp = _fetch_article_content(url)

        if content:
            base_url = resp.url
            html = prepare_article_html(content, base_url)
            limit = 30000
            truncated = len(html) > limit
            if truncated:
                html = html[:limit]
                # タグや画像URLの途中で切れた場合、未完成のタグを表示側に渡さない。
                if html.rfind('<') > html.rfind('>'):
                    html = html[:html.rfind('<')]
            return jsonify(success=True, content=html, format='html', truncated=truncated)

        return jsonify({'success': False, 'error': 'コンテンツを抽出できませんでした'})
    except requests.exceptions.Timeout:
        return jsonify({'success': False, 'error': 'タイムアウト（12秒）'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

SUMMARY_FACTS = '本文で分かることを根拠に、対象・日付・数量・条件を保ち、決定事項と見通し、意見を区別してください。'
LOCAL_BRIEF = '要点を箇条書きで3行程度、1行40字程度にまとめます。短い記事は1〜2行でも構いません。'
DEFAULT_AI_HINTS = {
    'summary_model': ('冒頭に「【主旨】」と記事の主旨を15〜25文字で書き、続けて「•」で始まる箇条書きを3〜5項目、'
                      '各1〜2文でまとめてください。結論に加え、背景・理由・具体例・影響からこの記事を理解するために重要な点を選びます。'
                      '専門用語はそのまま使えます。情報が少ない場合は本文から分かる範囲でまとめます。'),
    'librarian_model': '見出しと配信元を手がかりに、重要度と話題の幅を重視して選んでください。',
    'dialogue_model': '性格やその場の感情に合う自然な話し言葉で、相手に語りかけてください。深刻な話題には落ち着いた調子を選びます。',
    'title_model': '固有名詞と否定表現を保ち、自然で簡潔な見出しにしてください。',
    'translation_model': '原文の段落、数字、条件、事実関係を保ち、自然な日本語に訳してください。',
}
VOICE_RULE = ('一人の発言は40字程度を目安に、字数より自然な話し言葉の間合いを優先します。短い反応も歓迎です。'
              '記事の話題は渡された見出しを根拠に、驚き、疑問、感想を話者自身の反応として表現します。'
              '見出しの「か」「可能性」「検討」「へ」は結論が出ていない印です。何が確認されたかを知りたがる言い方にします。'
              '読者の意見は意見として受け止め、原因や誰かの落ち度は記事で確かめたい点として扱います。'
              '各発言はそのIDの人物設定に合わせ、前の話者からは話題だけを受け取ります。語尾は文全体が自然につながる形を選びます。'
              '一人称と、自分や他の司書の名前による名乗り・呼びかけは省略してください。')


def prompt_scope(settings, role):
    provider = route_provider(settings, feature_model(settings, role))
    return 'local' if provider in ai.LOCAL_PROVIDERS else 'standard'


def prompt_sets(settings):
    groups = settings.get('ai_prompt_sets')
    if isinstance(groups, dict):
        return {g:dict(groups.get(g,{})) for g in ('local','standard')}
    # 旧版の手書き指示は、移行時点の接続方式にだけ引き継ぐ。
    groups = {'local':{},'standard':{}}
    for role,hint in (settings.get('ai_hints') or {}).items():
        if role in FEATURES and hint:
            groups[prompt_scope(settings,role)][role] = hint
    return groups


def saved_hint(settings, role):
    return prompt_sets(settings)[prompt_scope(settings,role)].get(role,'')


_summary_locks = [threading.Lock() for _ in range(64)]


def title_prompt(title_list, hint):
    return (
            hint + '\n' +
            '以下のRSS記事タイトルを自然な日本語に翻訳してください。\n'
            '・意味を保ちながら簡潔に\n'
            '・固有名詞・製品名はそのままでよい\n\n'
            '出力形式はJSON配列:\n'
            '[{"id": 0, "translated_title": "翻訳済みタイトル"}, ...]\n\n'
            '翻訳するタイトル:\n'
            + json.dumps(title_list, ensure_ascii=False)
        )


def body_prompt(title, text_to_translate, hint):
    return (
            hint + '\n' +
            '以下の文章を自然な日本語に翻訳してください。\n\n'
            f'タイトル: {title}\n\n'
            '--- 本文 ---\n'
            f'{text_to_translate}\n'
            '--- ここまで ---\n\n'
            '出力形式はJSON:\n'
            '{"translated_title": "翻訳したタイトル", "translated_content": "翻訳した本文（段落は\\n\\nで区切る）"}'
        )


def score_prompt(title_list, hint, structured=False):
    prompt = (
        hint + '\n' +
        '以下はRSSフィードから収集した記事タイトルの一覧です。\n'
        '「読む価値・重要度・面白さ・ニュース性」の観点で各記事に0〜10のスコアを付けてください。\n\n'
        '【重要】スコアリングの指針:\n'
        '- 同じ出来事・同じ話題を伝える記事が複数ある場合は、最も代表的な1件だけを高スコアにして、残りは3点以下にすること\n'
        '- 同じソース(source)の記事が複数ある場合も、最も価値が高い1件だけを高スコアにすること\n'
        '- 最終的に高スコアの上位5件が「テック・ビジネス・エンタメ・社会・その他」など異なるジャンルになるよう意識する\n'
        '- 速報的な同一ニュースの焼き直し記事は低スコアにすること\n\n'
        '記事リスト:\n'
        + json.dumps(title_list, ensure_ascii=False)
        + '\n\n'
    )
    if structured:
        return prompt + 'JSONオブジェクトで、記事IDをキーに各記事の点数を0から10の整数で出力してください。'
    return prompt + (
        '出力形式はJSON配列:\n'
        '[{"id": 0, "score": 8.5}, {"id": 1, "score": 6.2}, ...]\n'
        f'全{len(title_list)}件すべてのスコアを含めてください。'
    )


def summary_prompt(title, body, hint):
    return (f'記事を日本語で要約してください。{SUMMARY_FACTS}\n{hint}\n'
            f'タイトル：{title}\n本文：\n{body}')


def local_summary_prompt(title, body, discussion=False):
    if discussion:
        fields = ['experiences', 'discussion']
        replies = body.splitlines()[1:]
        if len(replies) >= 3:
            body = '\n'.join(replies)
        prompt = ('この見出しを読んだ人に、返信欄でどんな話が出たかを中立的に伝えてください。'
                  '複数の投稿を関連づけて、具体例が伝わる短い日本語にまとめる。'
                  'experiences は共通する経験、discussion は別の視点。各1文35字程度。'
                  '投稿者の見解はその人の意見として紹介する。')
    else:
        fields = ['main', 'detail']
        prompt = ('記事全体を読んで、読者が見出しだけでは分からない要点を日本語でまとめてください。'
                  'mainには最も重要な結論や変化を、detailには理由や影響、具体例を各1文40字程度で。'
                  '本文の具体的な情報を使い、意見、予定、否定の意味を保つ。'
                  '補足がないときはdetailを空欄にしてください。')
    prompt += '\n見出し：' + title + '\n' + ('読者の投稿：' if discussion else '本文：') + '\n' + body
    return fields, prompt


def _local_summary(config, title, body, overview, discussion=False):
    """短い要点を取得。原文と同じ文章の再掲や見出しだけの結果は保存しない。"""
    from difflib import SequenceMatcher

    def compact(text):
        return re.sub(r'[\s、。・「」【】！？!?.,#*\-]', '', text).lower()

    fields, prompt = local_summary_prompt(title, body, discussion)
    schema = {'type':'object','properties':{k:{'type':'string'} for k in fields},
              'required':fields,'additionalProperties':False}
    raw, model, err = ai.generate(config, prompt, schema=schema)
    if err:
        return None, model, err
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError()
    except (TypeError,ValueError):
        return None, model, '要約を読み取れませんでした。'
    lines = []
    known = [compact(x) for x in (title, overview) if x]
    changes = ('増え','増す','増大','増や','減っ','減り','減る','減少','増加','加速','倍増','中止','延期','撤回','決定','確定','廃止','逮捕','死亡')
    digits = set(re.findall(r'\d+', title+'\n'+body))
    for field in fields:
        if not isinstance(data.get(field),str):
            continue
        line = data[field].strip().lstrip('・- ').strip()
        key = compact(line)
        if (not 5 <= len(key) <= 95 or '\n' in line or not re.search('[ぁ-んァ-ヶ一-龥]', line)
                or set(re.findall(r'\d+', line)) - digits
                or any(word in line and word not in body and word not in title for word in changes)
                or (discussion and any(term not in body and term not in title
                                       for term in re.findall(r'[一-龥]{5,}',line)))
                or any(key in base or SequenceMatcher(None, key, base).ratio() > .82 for base in known)):
            continue
        lines.append('・'+line)
        known.append(key)
    if not lines:
        return None, model, '本文から新しい要点を確認できませんでした。元の記事をご覧ください。'
    return ('投稿者の声\n' if discussion else '') + '\n'.join(lines), model, None


@app.route('/api/summarize', methods=['POST'])
def summarize_article():
    data = request.get_json(silent=True) or {}
    url = data.get('url', '')
    if not isinstance(url, str) or not url:
        return jsonify(success=False, error='URLが必要です')
    settings = load_settings()
    config = ai_config(settings, 'summary_model')
    if not config:
        return jsonify(success=False, error=AI_SETUP)
    if not _is_known_article(url):
        return jsonify(success=False, error='登録フィードの記事ではありません'), 403
    lock = _summary_locks[hash(url) % len(_summary_locks)]
    if not lock.acquire(blocking=False):
        return jsonify(success=False, error='要約を作成中です。少し待ってから開き直してください。'), 409
    try:
        use_cache = settings.get('save_ai_summary', True) is True
        title = data.get('title', '')
        with _history_lock:
            article = next((a for items in load_history().values() for a in items if a.get('link') == url), None)
            if article:
                title = article.get('title') or title
                saved = article.get('ai_summary')
                if (use_cache and data.get('refresh') is not True and isinstance(saved, dict)
                        and saved.get('summary')):
                    return jsonify(success=True, cached=True, stored=True, summary=saved['summary'],
                                   legacy=saved.get('summary_version') != 3,
                                   model=saved.get('model',''), generated_at=saved.get('generated_at',''))
        if not is_safe_url(url):
            return jsonify(success=False, error='URLが無効です')
        body_text = scrape_article_body(url)
        if not body_text:
            return jsonify(success=False, error='記事本文を取得できませんでした')
        hint = config.hint or (LOCAL_BRIEF if config.provider in ai.LOCAL_PROVIDERS else DEFAULT_AI_HINTS['summary_model'])
        ai.report_progress('summary')
        discussion = urlparse(url).hostname in ('togetter.com','www.togetter.com') and body_text.startswith('・')
        if config.provider == 'lmstudio' and config.models[0].startswith('qwen') and not config.hint:
            overview = (article or {}).get('full_summary') or (article or {}).get('summary') or ''
            summary, model, err = _local_summary(config, title, body_text, overview, discussion)
        else:
            summary, model, err = ai.generate(config, summary_prompt(title, body_text, hint))
        if isinstance(summary, str):
            summary = re.sub(r'(?m)^[ \t　]*[（(]\s*\d+\s*文?字\s*[）)][ \t　]*$', '', summary)
        if err or not isinstance(summary, str) or not summary.strip():
            return jsonify(success=False, error=err or 'AIから応答がありませんでした')
        record = dict(summary=summary.strip(), summary_version=3, model=model, generated_at=datetime.now().strftime('%Y-%m-%d %H:%M'))
        stored = False
        if use_cache and load_settings().get('save_ai_summary', True) is True:
            with _history_lock:
                history = load_history()
                for items in history.values():
                    for item in items:
                        if item.get('link') == url:
                            item['ai_summary'] = record
                            stored = True
                if stored:
                    save_history(history)
        return jsonify(success=True, cached=False, stored=stored, **record)
    except requests.exceptions.Timeout:
        return jsonify(success=False, error='記事取得タイムアウト')
    except Exception:
        return jsonify(success=False, error='要約を取得できませんでした。')
    finally:
        lock.release()


@app.route('/api/translate_titles', methods=['POST'])
def translate_titles_batch():
    """複数記事タイトルを一括翻訳する（1リクエストで最大50件）"""
    data     = request.get_json(silent=True) or {}
    articles = data.get('articles', [])  # [{url, title}, ...]
    if not articles:
        return jsonify({'success': False, 'error': '翻訳対象がありません'})

    settings = load_settings()
    config = ai_config(settings, 'title_model')
    if not config:
        return jsonify(success=False, error=AI_SETUP)

    # 最大50件
    articles = articles[:50]
    if config.provider == 'lmstudio' and ai.translation_kind(config.models[0]):
        used_model = config.models[0]
        texts, err = local_translation(config, [a.get('title', '')[:1000] for a in articles])
        if err:
            return jsonify(success=False, error=err)
        id_to_title = {i: clean_html(t) if isinstance(t, str) else None for i,t in enumerate(texts)}
    else:
        title_list = [{'id': i, 'title': a.get('title', '')} for i, a in enumerate(articles)]

        prompt = title_prompt(title_list, config.hint or DEFAULT_AI_HINTS['title_model'])

        raw, used_model, err = ai.generate(config, prompt)
        if err:
            return jsonify({'success': False, 'error': err})

        try:
            raw = re.sub(r'^```[a-z]*\n?', '', raw, flags=re.MULTILINE).strip('`').strip()
            parsed = json.loads(raw)
            if not isinstance(parsed, list) or len(parsed) != len(articles):
                raise ValueError
            id_to_title = {}
            for item in parsed:
                key = item['id']
                if type(key) is not int and not (isinstance(key, str) and key.isdecimal()):
                    raise ValueError
                id_to_title[int(key)] = item['translated_title']
        except (TypeError, KeyError, ValueError):
            return jsonify(success=False, error='見出し翻訳の形式が正しくありません。もう一度お試しください。')

    if set(id_to_title) != set(range(len(articles))) or not all(
            isinstance(v, str) and v.strip() for v in id_to_title.values()):
        return jsonify(success=False, error='見出しの訳が不足しています。もう一度お試しください。')

    # 結果をarticles_historyにキャッシュ
    results = []
    url_to_translation = {}
    for i, art in enumerate(articles):
        t_title = id_to_title.get(i, '')
        url = art.get('url', '')
        if t_title and url:
            url_to_translation[url] = t_title
            results.append({'url': url, 'translated_title': t_title})

    if url_to_translation:
        with _history_lock:
            history = load_history()
            for feed_articles in history.values():
                for art in feed_articles:
                    url = art.get('link', '')
                    if url in url_to_translation:
                        art['translated_title'] = url_to_translation[url]
            save_history(history)

    return jsonify({
        'success': True,
        'results': results,
        'count': len(results),
        'model': used_model or '',
    })


@app.route('/api/translate', methods=['POST'])
def translate_article():
    """記事タイトルと全文を日本語に翻訳する（履歴にキャッシュ）"""
    data      = request.get_json(silent=True) or {}
    url       = data.get('url', '')
    title     = data.get('title', '')
    full_text = data.get('full_text', '')  # プレーンテキスト
    # HTMLタグ・SVGコンテンツをサーバー側でも除去（クライアント側で除去しきれない場合の保険）
    full_text = clean_html(full_text) if full_text else ''

    if not url:
        return jsonify({'success': False, 'error': 'URLが必要です'})

    settings = load_settings()
    config = ai_config(settings, 'translation_model')
    if not config:
        return jsonify(success=False, error=AI_SETUP)

    # 一覧の見出しを別モデルで訳した時は、本文の翻訳でその訳を上書きしない。
    separate_title = feature_model(settings, 'title_model') != feature_model(settings, 'translation_model')
    if separate_title:
        title = ''
    text_to_translate = full_text[:8000] if full_text else ''

    if config.provider == 'lmstudio' and ai.translation_kind(config.models[0]):
        used_model = config.models[0]
        parts = [title[:1000]]
        while len(text_to_translate) > 1600:
            cut = max(text_to_translate.rfind(sep, 800, 1600) for sep in ('\n', '. ', '? ', '! '))
            if cut < 0:
                cut = text_to_translate.rfind(' ', 800, 1600)
            end = cut + 1 if cut >= 0 else 1600
            parts.append(text_to_translate[:end])
            text_to_translate = text_to_translate[end:].lstrip()
        parts.append(text_to_translate)
        translated, err = local_translation(config, parts)
        if err:
            return jsonify(success=False, error=err)
        t_title, t_content = translated[0], '\n\n'.join(translated[1:])
    else:
        prompt = body_prompt(title, text_to_translate, config.hint or DEFAULT_AI_HINTS['translation_model'])

        raw, used_model, err = ai.generate(config, prompt)
        if err:
            return jsonify({'success': False, 'error': err})

        try:
            raw = re.sub(r'^```[a-z]*\n?', '', raw, flags=re.MULTILINE).strip('`').strip()
            result = json.loads(raw)
            t_title   = result.get('translated_title', '')
            t_content = result.get('translated_content', '')
        except Exception as e:
            return jsonify({'success': False, 'error': f'翻訳結果のパースに失敗しました: {e}'})

    if not isinstance(t_content, str) or not clean_html(t_content):
        return jsonify(success=False, error='本文の訳を取得できませんでした。')
    # AIがHTMLタグやSVGデータを含めて返した場合に除去
    t_title = clean_html(t_title) if isinstance(t_title, str) and not separate_title else ''
    t_content = clean_html(t_content) if t_content else ''

    # 写真・表は翻訳用のプロンプトに含めず、表示用の情報として訳と一緒に保存。
    partial = data.get('truncated') is True or len(full_text) > 8000
    media = data.get('media')
    if not isinstance(media, list) or len(json.dumps(media, ensure_ascii=False)) > 100000:
        media = []
    # articles_history に翻訳をキャッシュ（同一URLの記事を更新）
    if t_title or t_content:
        with _history_lock:
            history = load_history()
            for feed_articles in history.values():
                for art in feed_articles:
                    if art.get('link') == url:
                        if t_title:
                            art['translated_title'] = t_title
                        if t_content:
                            art['translated_content'] = t_content
                            art['translation_truncated'] = partial
                            if media:
                                art['translation_media'] = media
                            else:
                                art.pop('translation_media', None)
                        break
            save_history(history)

    return jsonify({
        'success': True,
        'translated_title':   t_title,
        'translated_content': t_content,
        'translation_truncated': partial,
        'model': used_model or '',
    })


# ─── 画像の手元保存（2026-11-26）───
# 一度縮小した画像を img_cache\ に保存し、2回目からは相手サーバーへ取りに行かない
# （表示が速くなり、相手の負担も減る）。合計が上限を超えたら古い順に消す。
IMG_CACHE_DIR = os.path.join(DATA_DIR, 'img_cache')
IMG_CACHE_MAX_BYTES = 300 * 1024 * 1024
ARTICLE_IMG_CACHE_DIR = os.path.join(DATA_DIR, 'article_img_cache')
ARTICLE_IMG_CACHE_MAX_BYTES = 200 * 1024 * 1024
_img_cache_lock = threading.Lock()
_img_cache_writes = {'thumb': 0, 'article': 0}

def _img_cache_path(url, w, kind='thumb'):
    key = hashlib.sha1(f'{w}|{url}'.encode('utf-8')).hexdigest()
    root = ARTICLE_IMG_CACHE_DIR if kind == 'article' else IMG_CACHE_DIR
    return os.path.join(root, key[:2], key + '.jpg')

def _img_cache_trim(kind='thumb'):
    """上限を超えていたら、最後に使った日時が古い順に消す。"""
    root_dir = ARTICLE_IMG_CACHE_DIR if kind == 'article' else IMG_CACHE_DIR
    max_bytes = ARTICLE_IMG_CACHE_MAX_BYTES if kind == 'article' else IMG_CACHE_MAX_BYTES
    try:
        files = []
        total = 0
        for root, _dirs, names in os.walk(root_dir):
            for n in names:
                fp = os.path.join(root, n)
                try:
                    st = os.stat(fp)
                except OSError:
                    continue
                files.append((st.st_mtime, st.st_size, fp))
                total += st.st_size
        if total <= max_bytes:
            return
        files.sort()
        target = int(max_bytes * 0.8)
        removed = 0
        for _mt, size, fp in files:
            if total <= target:
                break
            try:
                os.remove(fp)
                total -= size
                removed += 1
            except OSError:
                pass
        applog.line(f'[img-cache] trimmed {kind} {removed} files, now {total // (1024*1024)} MiB')
    except Exception as e:
        applog.line(f'[img-cache] trim failed: {e}')

def _img_cache_save(path, raw, kind='thumb'):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + '.tmp'
        with open(tmp, 'wb') as f:
            f.write(raw)
        os.replace(tmp, path)
    except OSError:
        return
    with _img_cache_lock:
        _img_cache_writes[kind] += 1
        need_trim = _img_cache_writes[kind] % 200 == 0
    if need_trim:
        threading.Thread(target=_img_cache_trim, args=(kind,), daemon=True).start()

threading.Thread(target=_img_cache_trim, daemon=True).start()
threading.Thread(target=_img_cache_trim, args=('article',), daemon=True).start()


def _img_response(raw, ct):
    res = make_response(raw)
    res.headers['Content-Type']  = ct
    res.headers['Cache-Control'] = 'public, max-age=86400'
    res.headers['X-Content-Type-Options'] = 'nosniff'
    return res


class _ImgFetchError(Exception):
    """画像を取れなかった理由（status は画面へ返すHTTPの番号）。"""
    def __init__(self, status, msg=''):
        super().__init__(msg or str(status))
        self.status = status


_IMG_MAX_BYTES = 12 * 1024 * 1024
_IMG_ALLOWED_TYPES = {
    'image/jpeg', 'image/png', 'image/gif', 'image/webp', 'image/bmp',
    'image/x-icon', 'image/vnd.microsoft.icon',
}


def _raster_content_type(raw):
    """Content-Typeだけを信用せず、実データが既知のラスター画像か確かめる。"""
    if raw.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg'
    if raw.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'image/png'
    if raw.startswith((b'GIF87a', b'GIF89a')):
        return 'image/gif'
    if len(raw) >= 12 and raw[:4] == b'RIFF' and raw[8:12] == b'WEBP':
        return 'image/webp'
    if raw.startswith(b'BM'):
        return 'image/bmp'
    if raw.startswith(b'\x00\x00\x01\x00'):
        return 'image/x-icon'
    return ''


def _ico_max_pixels(raw):
    """ICO の中の絵の、本当の大きさ（縦×横）の最大。ICO でなければ 0。
    Pillow は ICO を開くだけで中身まで読み込むので、必ず Image.open の前に調べる。
    名札の大きさ（最大256）と中身は食い違えるので、img.size だけでは巨大な絵を見落とす。"""
    biggest = 0
    if raw[:4] != b'\0\0\1\0':
        return 0
    for i in range(int.from_bytes(raw[4:6], 'little')):
        offset = int.from_bytes(raw[6 + 16 * i + 12:6 + 16 * i + 16], 'little')
        head = raw[offset:offset + 24]
        if len(head) < 24:
            raise _ImgFetchError(404, 'broken icon')
        if head[:8] == b'\x89PNG\r\n\x1a\n':
            width, height = int.from_bytes(head[16:20], 'big'), int.from_bytes(head[20:24], 'big')
        elif int.from_bytes(head[:4], 'little') == 12:   # 古い形のBMP（幅・高さが2バイト）
            width, height = int.from_bytes(head[4:6], 'little'), int.from_bytes(head[6:8], 'little')
        else:
            width = abs(int.from_bytes(head[4:8], 'little', signed=True))
            height = abs(int.from_bytes(head[8:12], 'little', signed=True))
        biggest = max(biggest, width * height)
    return biggest


def _verify_raster_image(raw):
    """画像ヘッダーに加えてPillowで復号し、偽装HTMLや壊れた画像を通さない。"""
    content_type = _raster_content_type(raw)
    if not content_type or Image is None:
        raise _ImgFetchError(404, 'not a verifiable raster image')
    if _ico_max_pixels(raw) > 4_000_000:
        raise _ImgFetchError(413, 'too many pixels')
    try:
        with Image.open(io.BytesIO(raw)) as image:
            width, height = image.size
            if width < 1 or height < 1 or width * height > 40_000_000:
                raise _ImgFetchError(413, 'too many pixels')
            image.verify()
    except _ImgFetchError:
        raise
    except Exception as error:
        raise _ImgFetchError(404, 'broken raster image') from error
    return content_type


def _download_image(url, timeout=8, max_bytes=_IMG_MAX_BYTES):
    """画像を取ってきて (バイト列, Content-Type) を返す。失敗は _ImgFetchError。
    一覧の画像・お気に入りのサムネ保存（fav_thumbs.py）が共用する。"""
    if not url or not is_safe_url(url):
        raise _ImgFetchError(400, 'unsafe url')
    if polite.backoff_left(url):
        raise _ImgFetchError(503, 'host resting')
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    resp = safe_requests_get(url, headers={
        'User-Agent': USER_AGENT,
        'Referer':    origin,            # 同サイト発のリクエストに見せる
        'Accept':     'image/webp,image/*,*/*;q=0.8',
    }, timeout=timeout, stream=True)
    try:
        if polite.note_response(url, resp):
            raise _ImgFetchError(503, f'http {resp.status_code}')
        if resp.status_code >= 400:
            raise _ImgFetchError(502, f'http {resp.status_code}')
        ct = resp.headers.get('Content-Type', '').split(';', 1)[0].strip().lower()
        if ct not in _IMG_ALLOWED_TYPES:
            raise _ImgFetchError(404, f'type {ct}')
        try:
            declared_size = int(resp.headers.get('Content-Length', '0'))
        except ValueError:
            declared_size = 0
        if declared_size > max_bytes:
            raise _ImgFetchError(413, 'too large')
        image_data = io.BytesIO()
        for chunk in resp.iter_content(chunk_size=64 * 1024):
            if image_data.tell() + len(chunk) > max_bytes:
                raise _ImgFetchError(413, 'too large')
            image_data.write(chunk)
    finally:
        resp.close()
    raw = image_data.getvalue()
    actual_type = _verify_raster_image(raw)
    return raw, actual_type


def _shrink_image(raw, w):
    """画像を幅 w 以下の JPEG に縮める（高品質）。できなければ例外。"""
    if Image is None:
        raise RuntimeError('Pillow未導入')
    img = Image.open(io.BytesIO(raw))
    ow, oh = img.size
    if ow < 1 or oh < 1 or ow * oh > 40_000_000:
        raise _ImgFetchError(413, 'too many pixels')
    if img.format == 'JPEG' and ow > w * 2:
        img.draft('RGB', (w * 2, w * 2))   # JPEGは読む時点で粗く読む（縮小が軽くなる。仕上がりは下で整える）
    img.load()
    if img.getexif().get(274, 1) in range(2, 9):
        img = ImageOps.exif_transpose(img)
    if img.mode != 'RGB':
        img = img.convert('RGB')
    ow, oh = img.size
    if ow > w:                                   # 縮小が必要な場合のみ
        nh = max(1, int(oh * w / ow))
        img = img.resize((w, nh), Image.LANCZOS, reducing_gap=3.0) # 最高品質フィルター（大きい画像は先にざっくり縮める）
    buf = io.BytesIO()
    img.save(buf, 'JPEG', quality=85, optimize=True, progressive=True)
    return buf.getvalue()


def _fav_thumb_response(url, w):
    """お気に入り用に取っておいたサムネがあれば返す（ネットに行かない）。"""
    fav = fav_thumbs.read(url)
    if fav is None:
        return None
    if w < fav_thumbs.WIDTH:
        try:
            fav = _shrink_image(fav, w)
        except Exception:
            pass
    return _img_response(fav, 'image/jpeg')


@app.route('/api/imgproxy')
def img_proxy():
    """画像をサーバー経由で取得・高品質リサイズして返す（ホットリンク対策＋Pillowリサイズ）"""
    url = request.args.get('url', '').strip()
    try:
        w = max(1, min(int(request.args.get('w', 400)), 1600))
    except (TypeError, ValueError):
        return '', 400

    if not url or not is_safe_url(url):
        return '', 400

    kind = 'article' if request.args.get('kind') == 'article' else 'thumb'
    # お気に入りのサムネは別に取っておいてある（img_cache の片付けで消えない）
    # 本文画像では400pxの控えを使わない（読める大きさを保つため）。
    if kind == 'thumb':
        fav = _fav_thumb_response(url, w)
        if fav is not None:
            return fav

    cache_path = _img_cache_path(url, w, kind)
    try:
        with open(cache_path, 'rb') as f:
            cached = f.read()
        try:
            os.utime(cache_path, None)   # 「最近使った」印（古い順に消す時の目安）
        except OSError:
            pass
        return _img_response(cached, 'image/jpeg')
    except OSError:
        pass

    try:
        raw, ct = _download_image(url)
    except _ImgFetchError as e:
        return '', e.status
    except Exception:
        return '', 502
    try:
        raw = _shrink_image(raw, w)
        ct = 'image/jpeg'
        _img_cache_save(cache_path, raw, kind)   # 縮小できた時だけ保存（JPEGに揃うので）
    except _ImgFetchError as e:
        return '', e.status
    except Exception:
        pass                               # 縮小できなければ元画像をそのまま返す
    return _img_response(raw, ct)


FAVICON_CACHE_DIR = os.path.join(DATA_DIR, 'favicon_cache')
FAVICON_FAILURES_FILE = os.path.join(DATA_DIR, 'favicon_failures.json')
FAVICON_FAILURE_TTL = 7 * 24 * 60 * 60
_favicon_lock = threading.Lock()
_favicon_failures = None
_favicon_gates = {}
_FAVICON_EXTENSIONS = {
    'image/jpeg': '.jpg', 'image/png': '.png', 'image/gif': '.gif',
    'image/webp': '.webp', 'image/bmp': '.bmp', 'image/x-icon': '.ico',
}
_FAVICON_CONTENT_TYPES = {ext: ct for ct, ext in _FAVICON_EXTENSIONS.items()}


def _feed_origin(feed_url):
    """userinfo・query・fragmentを含めず、フィードと同じサイトのoriginだけを返す。"""
    if not is_safe_url(feed_url):
        return ''
    try:
        parsed = urlparse(feed_url)
        host = parsed.hostname or ''
        if ':' in host:
            host = f'[{host}]'
        port = f':{parsed.port}' if parsed.port else ''
        return f'{parsed.scheme}://{host}{port}'
    except (TypeError, ValueError):
        return ''


def _favicon_key(origin):
    return hashlib.sha1(origin.encode('utf-8')).hexdigest()


def _is_blank_icon(raw):
    """全部透明な絵か（NASA など、空のアイコンを配るサイトがある）。調べられない時は False。"""
    try:
        # アイコンなので、大きい絵は読み込まずに「透明ではない」とする
        if _ico_max_pixels(raw) > 1_100_000:
            return False
        with Image.open(io.BytesIO(raw)) as img:
            if img.width * img.height > 1_100_000:
                return False
            return img.convert('RGBA').getchannel('A').getextrema()[1] == 0
    except Exception:
        return False


def _cached_favicon(origin):
    key = _favicon_key(origin)
    for ext, content_type in _FAVICON_CONTENT_TYPES.items():
        path = os.path.join(FAVICON_CACHE_DIR, key + ext)
        try:
            with open(path, 'rb') as f:
                raw = f.read()
            if _raster_content_type(raw) and not _is_blank_icon(raw):
                return raw, content_type
        except OSError:
            continue
    return None


def _load_favicon_failures():
    global _favicon_failures
    if _favicon_failures is not None:
        return _favicon_failures
    try:
        with open(FAVICON_FAILURES_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        _favicon_failures = data if isinstance(data, dict) else {}
    except Exception:
        _favicon_failures = {}
    return _favicon_failures


def _favicon_failure_is_fresh(origin):
    with _favicon_lock:
        failed_at = _load_favicon_failures().get(origin, 0)
    return isinstance(failed_at, (int, float)) and time.time() - failed_at < FAVICON_FAILURE_TTL


def _remember_favicon_result(origin, *, failed):
    with _favicon_lock:
        failures = _load_favicon_failures()
        if failed:
            failures[origin] = time.time()
        else:
            failures.pop(origin, None)
        if len(failures) > 1000:
            oldest = sorted(failures, key=failures.get)[:len(failures) - 1000]
            for key in oldest:
                failures.pop(key, None)
        _atomic_json_dump(FAVICON_FAILURES_FILE, failures)


def _favicon_error(status=404):
    response = make_response('', status)
    response.headers['Cache-Control'] = 'public, max-age=86400'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


def _fetch_favicon_response(origin):
    cached = _cached_favicon(origin)
    if cached:
        return _img_response(*cached)
    if _favicon_failure_is_fresh(origin):
        return _favicon_error()
    icon_url = origin + '/favicon.ico'
    if not polite.robots_allows(icon_url, wait=False):
        _remember_favicon_result(origin, failed=True)
        return _favicon_error()
    try:
        raw, content_type = _download_image(icon_url, timeout=6, max_bytes=1024 * 1024)
        extension = _FAVICON_EXTENSIONS.get(content_type)
        if not extension or _is_blank_icon(raw):
            raise _ImgFetchError(404, 'unsupported icon')
        os.makedirs(FAVICON_CACHE_DIR, exist_ok=True)
        _atomic_write_bytes(os.path.join(FAVICON_CACHE_DIR, _favicon_key(origin) + extension), raw)
        _remember_favicon_result(origin, failed=False)
        return _img_response(raw, content_type)
    except Exception:
        _remember_favicon_result(origin, failed=True)
        return _favicon_error()


@app.route('/api/favicon')
def favicon_proxy():
    """登録済みフィードのサイト自身の favicon.ico だけを、安全確認・成否キャッシュ付きで返す。"""
    feed_url = request.args.get('url', '').strip()
    if not feed_url or not _is_registered_feed(feed_url):
        return _favicon_error(403)
    origin = _feed_origin(feed_url)
    if not origin:
        return _favicon_error(400)
    with _favicon_lock:
        gate = _favicon_gates.setdefault(origin, threading.Lock())
        if len(_favicon_gates) > 1000:
            for key in list(_favicon_gates):
                if key != origin and not _favicon_gates[key].locked():
                    _favicon_gates.pop(key, None)
                    if len(_favicon_gates) <= 1000:
                        break
    with gate:
        return _fetch_favicon_response(origin)


def _find_og_image(soup, page_url):
    """記事ページの og:image / twitter:image（og:image を優先）。無ければ空。"""
    for attrs in [
        {'property': 'og:image'},
        {'name': 'og:image'},
        {'property': 'twitter:image'},
        {'name': 'twitter:image'},
    ]:
        tag = soup.find('meta', attrs=attrs)
        if tag:
            img_url = urljoin(page_url, tag.get('content', '').strip())
            if img_url and not img_url.startswith('data:'):
                return img_url
    return ''


def _page_image_for_fav(page_url):
    """お気に入りのサムネが取れなかった時の取り直し用（fav_thumbs.py から裏で呼ぶ）。
    記事ページを1回だけ読む。休み中のサイト・robots.txt で断られている所へは行かない。"""
    if not page_url or not is_safe_url(page_url):
        return ''
    if polite.backoff_left(page_url) or not polite.robots_allows(page_url):
        return ''
    resp = safe_requests_get(page_url, headers={
        'User-Agent': USER_AGENT,
        'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
    }, timeout=8, stream=True)
    if polite.note_response(page_url, resp) or resp.status_code >= 400:
        resp.close()
        return ''
    # ページの頭（</head>まで）だけ読む。文字コードは BeautifulSoup がページの指定から判断する
    return _find_og_image(BeautifulSoup(polite.read_head(resp), 'html.parser'), page_url)


window_state.init(DATA_DIR)
window_state.register(app)
fav_thumbs.init(DATA_DIR, download=lambda u: _download_image(u, timeout=10)[0],
                shrink=_shrink_image, page_image=_page_image_for_fav, log=applog.line)


@app.route('/api/thumbnail', methods=['POST'])
def fetch_thumbnail():
    """記事ページから og:image / twitter:image を取得する"""
    data = request.get_json(silent=True) or {}
    url = data.get('url', '')
    if not url or not is_safe_url(url):
        return jsonify({'success': False})
    if not _is_known_article(url):
        return jsonify({'success': False}), 403
    # 永続キャッシュ確認（取得済みなら再スクレイプしない）
    cache = load_thumb_cache()
    if url in cache:
        cached = cache[url]
        if cached:
            return jsonify({'success': True, 'thumbnail': cached, 'cached': True})
        # '' = 取得成功したが画像が無いと確定済み → 再試行しない
        return jsonify({'success': False, 'no_image': True, 'cached': True})
    # 最近失敗した記事・混雑中のサイト・robots.txtで断られている所へは取りに行かない
    if polite.thumb_resting(url) or polite.backoff_left(url):
        return jsonify({'success': False, 'resting': True})
    if not polite.robots_allows(url, wait=False):
        polite.note_thumb_failure(url)
        return jsonify({'success': False, 'robots': True})
    try:
        headers = {
            'User-Agent': USER_AGENT,
            'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
        }
        resp = safe_requests_get(url, headers=headers, timeout=6, stream=True)
        if polite.note_response(url, resp) or resp.status_code >= 400:
            resp.close()
            polite.note_thumb_failure(url)   # 失敗はしばらく休ませる（スクロールのたびに取り直さない）
            return jsonify({'success': False})
        # ページの頭（</head>まで）だけ読む。本文まで受け取らないので相手の負担も待ち時間も減る
        img_url = _find_og_image(BeautifulSoup(polite.read_head(resp), 'html.parser'), url)
        if img_url:
            set_thumb_cache(url, img_url)          # 取れたURLを永続化
            return jsonify({'success': True, 'thumbnail': img_url})
        # ページは取れたが og:image が無い＝この記事は「画像なし」と確定 → 記録して再試行を防ぐ
        set_thumb_cache(url, '')
        return jsonify({'success': False, 'no_image': True})
    except Exception:
        # 取得失敗（タイムアウト等）はファイルには記録しないが、しばらく休ませる
        polite.note_thumb_failure(url)
        return jsonify({'success': False})

# ─── スクレイピング（RSSなしサイト対応）───
SCRAPE_SELECTORS = [
    'article h2 a', 'article h3 a', 'article h1 a',
    '.post-title a', '.entry-title a', '.article-title a',
    '.news-title a', '.item-title a', 'h2.title a', 'h3.title a',
    '.post h2 a', '.post h3 a', '.entry h2 a',
    'h2 a', 'h3 a',
]

def scrape_site(url, selector=''):
    """RSSなしサイトから記事一覧をスクレイピングする（soup も返す）"""
    from urllib.parse import urlparse
    headers = {
        'User-Agent': USER_AGENT,
        'Accept': 'text/html,application/xhtml+xml,*/*;q=0.9',
        'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
    }
    wait = polite.backoff_left(url)
    if wait:
        raise RuntimeError(f'サイトが混雑中のため休止中（あと{wait}秒）')
    if not polite.robots_allows(url):
        raise RuntimeError('このサイトは robots.txt で自動取得を断っています')
    resp = safe_requests_get(url, headers=headers, timeout=15)
    if polite.note_response(url, resp):
        raise RuntimeError(f'HTTP {resp.status_code}（サイトが混雑中）')
    resp.encoding = resp.apparent_encoding
    soup = BeautifulSoup(resp.text, 'html.parser')

    site_title = soup.find('title')
    site_title = site_title.get_text(strip=True) if site_title else url

    base_domain = urlparse(url).netloc
    seen = set()

    def links_to_articles(a_tags):
        result = []
        for a in a_tags:
            href = a.get('href', '').strip()
            title = a.get_text(strip=True)
            if not href or not title or len(title) < 6:
                continue
            abs_url = urljoin(url, href)
            parsed = urlparse(abs_url)
            if parsed.netloc != base_domain:
                continue
            if parsed.path in ('', '/', '/index.html', '/index.htm'):
                continue
            if abs_url in seen:
                continue
            seen.add(abs_url)
            result.append({
                'title': title, 'link': abs_url,
                'summary': '', 'full_summary': '',
                'date': datetime.now().strftime('%Y-%m-%d %H:%M'), 'source': site_title, 'thumbnail': '',
            })
        return result

    # カスタムセレクタ優先
    if selector:
        elems = soup.select(selector)
        a_tags = []
        for el in elems:
            a_tags.append(el) if el.name == 'a' else a_tags.extend(el.find_all('a'))
        articles = links_to_articles(a_tags)[:20]
        if articles:
            return articles, site_title, soup

    # 自動検出（3件以上マッチするセレクタを採用）
    for sel in SCRAPE_SELECTORS:
        a_tags = soup.select(sel)
        if len(a_tags) < 3:
            continue
        candidates = links_to_articles(a_tags)
        if len(candidates) >= 3:
            return candidates[:20], site_title, soup

    return [], site_title, soup

@app.route('/api/scrape', methods=['POST'])
def scrape_feed():
    """RSSなしサイトのスクレイピング（AIフォールバック付き）"""
    data       = request.get_json(silent=True) or {}
    url        = data.get('url', '')
    selector   = data.get('selector', '')
    if not url:
        return jsonify({'success': False, 'error': 'URLが必要です', 'articles': []})
    if not is_safe_url(url):
        return jsonify({'success': False, 'error': 'URLが無効です', 'articles': []})
    if not _is_registered_feed(url):
        return jsonify({'success': False, 'error': '登録されていないフィードです', 'articles': []}), 403
    try:
        # 起動直後の二重取得を1回にまとめる（中身はリストを複製して渡す）
        articles, site_title, soup = polite.once(f'scrape:{url}#{selector}', lambda: scrape_site(url, selector))
        articles = list(articles)

        # 通常スクレイピング失敗 → AI推論にフォールバック
        if not articles:
            settings   = load_settings()
            # 定期・起動時の更新にも関わるため、既存利用者も明示的に有効にした場合のみ送る。
            config = ai_config(settings) if settings.get('ai_scrape_enabled') is True else None
            inferred = None
            if config:
                inferred, llm_err = infer_selector_with_ai(url, soup, config)
                if inferred:
                    # 推論したセレクタで再試行
                    elems  = soup.select(inferred)
                    a_tags = []
                    for el in elems:
                        a_tags.append(el) if el.name == 'a' else a_tags.extend(el.find_all('a'))
                    from urllib.parse import urlparse
                    base_domain = urlparse(url).netloc
                    seen2 = set()
                    for a in a_tags:
                        href  = a.get('href', '').strip()
                        title = a.get_text(strip=True)
                        if not href or not title or len(title) < 6:
                            continue
                        abs_url = urljoin(url, href)
                        if urlparse(abs_url).netloc != base_domain:
                            continue
                        if abs_url not in seen2:
                            seen2.add(abs_url)
                            articles.append({
                                'title': title, 'link': abs_url,
                                'summary': '', 'full_summary': '',
                                'date': datetime.now().strftime('%Y-%m-%d %H:%M'), 'source': site_title, 'thumbnail': '',
                            })
                    articles = articles[:20]

            if not articles:
                with _history_lock:
                    cached = load_history().get(url, [])
                if cached:
                    return jsonify({'success': True, 'articles': _inject_cached_thumbs(cached),
                                    'from_cache': True, 'site_title': site_title})
                err_msg = ('記事を自動検出できませんでした。'
                           + ('カスタムセレクタを指定してみてください（例: article h2 a）'
                              if not config else 'AIの推論でもセレクタが見つかりませんでした'))
                return jsonify({'success': False, 'error': err_msg, 'articles': []})

            all_articles = merge_and_trim(url, articles)
            _inject_cached_thumbs(all_articles)
            resp = {'success': True, 'articles': all_articles, 'site_title': site_title}
            if inferred:
                resp['inferred_selector'] = inferred  # クライアントがfeeds.jsonに保存する
            return jsonify(resp)

        all_articles = merge_and_trim(url, articles)
        _inject_cached_thumbs(all_articles)
        return jsonify({'success': True, 'articles': all_articles, 'site_title': site_title})
    except requests.exceptions.Timeout:
        with _history_lock:
            cached = load_history().get(url, [])
        if cached:
            return jsonify({'success': True, 'articles': _inject_cached_thumbs(cached), 'from_cache': True,
                            'warning': 'タイムアウト（キャッシュを表示）'})
        return jsonify({'success': False, 'error': 'タイムアウト', 'articles': []})
    except Exception as e:
        # 混雑中・robots.txtでお断り等でも、手元の履歴があればそれを見せる
        with _history_lock:
            cached = load_history().get(url, [])
        if cached:
            return jsonify({'success': True, 'articles': _inject_cached_thumbs(cached), 'from_cache': True,
                            'warning': f'{e}（キャッシュを表示）'})
        return jsonify({'success': False, 'error': str(e), 'articles': []})

# 画面が発行した一時IDと進捗数だけを処理中に保持する。
_active_progress = {}
_progress_lock = threading.Lock()


@app.before_request
def _start_progress():
    key = request.headers.get('X-Shiori-Progress', '')
    if request.method != 'POST' or not re.fullmatch('[a-f0-9]{32}', key):
        return
    with _progress_lock:
        if key in _active_progress or len(_active_progress) >= 128:
            return
        _active_progress[key] = {}
    current = {}

    def update(stage, done, total):
        nonlocal current
        if stage not in ('load', 'resume'):
            current = dict(stage=stage, done=done, total=total)
        with _progress_lock:
            _active_progress[key] = dict(stage='load') if stage == 'load' else current

    request.environ['shiori.progress'] = (key, ai.progress_sink.set(update))


@app.teardown_request
def _stop_progress(_exc):
    task = request.environ.pop('shiori.progress', None)
    if task:
        key, token = task
        ai.progress_sink.reset(token)
        with _progress_lock:
            _active_progress.pop(key, None)


@app.get('/api/ai/progress')
def operation_progress():
    with _progress_lock:
        state = _active_progress.get(request.headers.get('X-Shiori-Progress', ''), {})
    return jsonify(state), 200, {'Cache-Control': 'no-store'}


@app.post('/api/ai/test')
def test_ai_connection():
    if request.remote_addr not in ('127.0.0.1', '::1'):
        return jsonify(success=False, error='PCでお試しください。'), 403
    payload = request.get_json(silent=True) or {}
    config = ai_config(load_settings(), test_provider=payload.get('test_provider') if isinstance(payload, dict) else None)
    if not config:
        return jsonify(success=False, error=AI_SETUP)
    text, model, error = ai.generate(config, 'Reply with just OK.')
    return jsonify(success=bool(text), model=model, error=error)


@app.route('/api/ai/feature-status', methods=['GET', 'POST'])
def feature_status():
    if request.remote_addr not in ('127.0.0.1', '::1'):
        return jsonify(success=False), 403
    settings = load_settings()
    if not ai_enabled(settings):
        return jsonify(success=False, error=AI_SETUP)
    keys = {k for role in FEATURES if (k := feature_model(settings, role)) and not k.startswith('@')}
    if request.method == 'GET':
        return jsonify(success=True, states=ai.studio_status(keys) if keys else {})
    key = (request.get_json(silent=True) or {}).get('model')
    if not isinstance(key, str) or key not in keys:
        return jsonify(success=False, error='保存済みのローカルモデルを選んでください。'), 400
    start = time.monotonic()
    test_config = ai.Config('lmstudio', [key], autoload=True)
    if ai.translation_kind(key):
        texts, error = local_translation(test_config, ['The library is closed on Monday.'])
        ok = bool(texts and re.search('[ぁ-ん一-龯]', texts[0]))
    else:
        text, _, error = ai.generate(test_config, '短く一言だけ日本語で挨拶してください。')
        ok = bool(text and text.strip())
    return jsonify(success=ok, error=error or (None if ok else '応答を確認できませんでした。'),
                   seconds=round(time.monotonic() - start, 1))


@app.post('/api/ai/try-hint')
def try_hint():
    if request.remote_addr not in ('127.0.0.1', '::1'):
        return jsonify(success=False), 403
    settings = load_settings()
    if not ai_enabled(settings):
        return jsonify(success=False, error=AI_SETUP)
    data = request.get_json(silent=True) or {}
    role, key = data.get('role'), data.get('model')
    hint, temp = data.get('hint',''), data.get('temperature',0.2)
    if (role not in FEATURES or not ai.valid_model('lmstudio', key) or not isinstance(hint,str)
            or len(hint)>800 or type(temp) not in (int,float) or not 0 <= temp <= 1):
        return jsonify(success=False, error='モデル・温度・指示を確認してください。'), 400
    models, error = ai.installed_models()
    if key not in {m['key'] for m in models}:
        return jsonify(success=False, error=error or 'ローカルモデルが見つかりません。')
    hint = local_hint(role, key, hint)
    brief = role=='summary_model' and key.startswith('qwen') and not hint.strip()
    extra = data.get('common','')
    if not isinstance(extra,str) or len(extra)>LIBRARIAN_PROMPT_MAX:
        return jsonify(success=False,error='共通指示を確認してください。'),400
    hint = hint.strip() or (LOCAL_BRIEF if role=='summary_model' else DEFAULT_AI_HINTS[role])
    config = ai.Config('lmstudio', [key], autoload=True, temperature=temp, hint=hint)
    title = 'Library repairs begin in April'
    article = 'Only the second floor will close on Tuesdays from April 7. The first floor will remain open.'
    sample = '町の図書館、火曜は2階だけ休館'
    speaker = {'name':'司書','id':'sample','persona':'穏やかな話し方','lines':{}}
    if ai.translation_kind(key):
        if role not in TRANSLATION_FEATURES:
            return jsonify(success=False,error='翻訳専用モデルです。'), 400
        lines, error = local_translation(config, [title if role=='title_model' else article])
        text = lines[0] if lines else None
    elif brief:
        text, _, error = _local_summary(config,title,article,'')
    elif role == 'dialogue_model':
        common = voice_prompt(hint,extra.strip())
        if _roleplay_model(key):
            result = _roleplay_dialogue(config,[speaker],[sample],common)
            text = result['sample'][0] if result else None
            error = None if text else '表示できるセリフがありませんでした。モデルの接続と指示を確認してください。'
        elif key.startswith('qwen'):
            result = _conversation(config,[speaker],[sample],common)
            text = result['rounds'][0][0]['text'] if result else None
            error = None if text else '表示できるセリフがありませんでした。'
        else:
            text, _, error = ai.generate(config,dialogue_prompt([speaker],[sample],common))
    elif role=='librarian_model':
        scores, _, error = score_articles_with_ai([dict(title=sample,source='図書館だより')], config)
        text = f'{sample}　{scores[0]:g} / 10点' if scores else None
    else:
        if role=='summary_model':
            prompt = summary_prompt(title,article,hint)
        elif role=='title_model':
            prompt = title_prompt([dict(id=0,title=title)],hint)
        else:
            prompt = body_prompt(title,article,hint)
        text, _, error = ai.generate(config,prompt)
    return jsonify(success=bool(text), text=text, error=error)


@app.get('/api/ai/installed')
def installed_local_models():
    if request.remote_addr not in ('127.0.0.1', '::1'):
        return jsonify(success=False), 403
    models, error = ai.installed_models()
    return jsonify(success=not error, models=models, error=error)


@app.post('/api/ai/models')
def list_ai_models():
    if request.remote_addr not in ('127.0.0.1', '::1'):
        return jsonify(success=False), 403
    s = load_settings()
    data = request.get_json(silent=True)
    if not ai_enabled(s) or not isinstance(data, dict):
        return jsonify(success=False, error='PCでAIをオンにしてください。'), 403
    p = data.get('provider')
    if p not in ai.PROVIDERS or p in ai.LOCAL_PROVIDERS:
        return jsonify(success=False, error='接続先を選択してください。'), 400
    if request.headers.get('X-Shiori-Connections', '') != s.get('ai_revision', ''):
        return jsonify(success=False, error='設定が変わりました。開き直してください。'), 409
    if p in ai.CUSTOM:
        url = data.get('url', '')
        if not ai.chat_endpoint(url):
            return jsonify(success=False, error='接続先URLを確認してください。'), 400
    else:
        url = ai.extra.CATALOG if ai.extra and p == ai.extra.ID else ai.ROUTER
    key = data.get('key', '')
    if not isinstance(key,str) or not re.fullmatch(r'[!-~]{0,1024}',key) or key.startswith('dpapi:'):
        return jsonify(success=False, error='キーの形式を確認してください。'), 400
    if not key and (p not in ai.CUSTOM or url == s.get(p+'_url')):
        key = s.get(p+'_api_key', '')
    models, error = ai.remote_models(p, url, key)
    return jsonify(success=not error, models=models, error=error)


@app.get('/api/ai/local-models')
def local_models():
    if request.remote_addr not in ('127.0.0.1', '::1'):
        return jsonify(success=False), 403
    models, error = ai.local_models(request.args.get('provider', 'ollama'))
    return jsonify(success=not error, models=models, error=error)


def route_presets(settings):
    if 'route_presets' in settings:
        return settings['route_presets']
    old = settings.get('route_preset')
    return {'自分の組み合わせ': old} if old else {}


def preset_current(s, preset):
    return (preset.get('provider') == ai_provider(s)
            and preset.get('revision') == s.get('ai_revision', '')
            and set(preset.get('routes', {})) == set(FEATURES))


def mobile_presets(s):
    for name, preset in route_presets(s).items():
        if not preset.get('mobile_id') or not preset_current(s, preset):
            continue
        routes = preset['routes']
        external = [key for key, value in routes.items()
                    if route_provider(s, value) not in ai.LOCAL_PROVIDERS]
        active = (ai_layout(s) == 'mixed'
                  and all(feature_model(s, key) == value for key, value in routes.items())
                  and all(s.get('local_temperatures', {}).get(key, .2) == value
                          for key, value in preset.get('temperatures', {}).items()))
        yield dict(name=name, id=preset['mobile_id'], external=external, active=active)


@app.route('/api/settings', methods=['GET'])
def get_settings():
    s = load_settings()
    # APIキーはマスクして返す（存在確認だけできれば十分）
    masked = {k:v for k,v in s.items() if not k.endswith('_api_key') or k in _SECRET_FIELDS}
    masked['ai_layout'] = ai_layout(s)
    masked['saved_routes'] = {role:saved_feature_model(s, role) for role in FEATURES}
    for role in FEATURES:
        masked[role] = feature_model(s, role)
    masked['ai_hint_defaults'] = DEFAULT_AI_HINTS
    masked['ai_prompt_sets'] = prompt_sets(s)
    masked['ai_hints'] = {r:saved_hint(s,r) for r in FEATURES if saved_hint(s,r)}
    masked['prompt_info'] = prompt_info()
    # 新規の汎用版では専用の OpenRouter 選択肢を表示しない。既存の接続は維持。
    masked['ai_providers'] = [p for p in ai.PROVIDERS if p != 'openrouter' or
                              ai.extra or s.get('openrouter_model') or s.get('openrouter_api_key') or ai_provider(s)==p]
    masked['ai_provider'] = ai_provider(s) if ai_provider(s) in ai.PROVIDERS else 'ollama'
    masked[ai.ENABLED] = ai_enabled(s)
    masked['openrouter_api_key_set'] = bool(masked.pop('openrouter_api_key', ''))
    masked['ai_local_settings'] = request.remote_addr in ('127.0.0.1', '::1')
    if not masked['ai_local_settings']:
        masked.pop('route_presets', None)
        masked.pop('presets_revision', None)
        masked['mobile_presets'] = list(mobile_presets(s))
    else:
        masked['route_presets'] = route_presets(s)
    masked.pop('route_preset', None)
    for p in ai.CUSTOM:
        masked[p+'_api_key_set'] = bool(masked.pop(p+'_api_key', ''))
        if not masked['ai_local_settings']:
            masked.pop(p+'_url', None)
    if ai.extra:
        key = ai.extra.KEY
        masked[key+'_set'] = bool(masked.get(key))
        if masked[key+'_set']:
            masked[key] = '●' * 8
        masked[ai.extra.MODELS] = ai.extra.models(s)
    # Wi-Fiパスワードも平文で返さない（LAN公開時に他端末から読めてしまう）
    masked['wifi_password_set'] = bool(masked.get('wifi_password'))
    masked.pop('wifi_password', None)
    masked['wifi_username'] = masked.get('wifi_username') or 'shiori'
    masked['lan_enabled'] = lan_enabled(s)
    masked['lan_listening'] = _LAN_LISTENING
    masked['librarian_prompt'] = masked.get('librarian_prompt') or DEFAULT_LIBRARIAN_PROMPT
    masked['librarian_prompt_default'] = DEFAULT_LIBRARIAN_PROMPT
    # 司書ごとの口調（設定画面用。今の値とパックの初期値）
    packs = current_librarians()
    speakers = shown_librarians(s, packs)
    masked['voice_revision'] = dialogue_signature(speakers, s)
    masked['voice_cast'] = [p['id'] for p in speakers]
    masked['librarian_personas'] = {p['id']: {'persona': p['persona'], 'default': p['default_persona']}
                                    for p in packs}
    # 司書ごとのセリフ（設定で書いた分と、パックの初期値）
    overrides = s.get('librarian_lines') if isinstance(s.get('librarian_lines'), dict) else {}
    masked['librarian_lines'] = {p['id']: {'lines': librarians._clean_lines(overrides.get(p['id'])),
                                           'default': p['default_lines']}
                                 for p in packs}
    saved = s.get('librarian_searching') if isinstance(s.get('librarian_searching'), dict) else {}
    masked['librarian_searching'] = {k: str(saved.get(k) or '') for k in SEARCHING_DEFAULT}
    masked['librarian_searching_default'] = SEARCHING_DEFAULT
    response = jsonify(masked)
    response.headers['Cache-Control'] = 'no-store'
    return response

@app.route('/api/settings', methods=['POST'])
def post_settings():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(success=False, error='設定形式を確認してください。'), 400
    with _settings_lock:
        raw_secrets = _load_raw_settings_secrets()
        s = load_settings()
        if SETTINGS_FILE in _blocked_files:
            return jsonify(success=False, error='元のファイルを読めないため保存を停止しました。'), 503
        private_fields = {'ai_provider', 'openrouter_api_key', 'openrouter_model', 'ollama_model', 'lmstudio_model',
                          'ai_scrape_enabled'}
        if ai.extra:
            private_fields.update((ai.extra.KEY, ai.extra.MODELS))
        private_fields.update(FEATURES)
        private_fields.update(('ai_prompt_sets','librarian_prompt'))
        private_fields.update(('connection', 'remember_routes', 'delete_preset', 'share_preset', 'route_presets', 'route_preset'))
        private_fields.update(('local_temperatures','ai_hints','save_ai_summary','ai_layout'))
        if private_fields.intersection(data) and request.remote_addr not in ('127.0.0.1', '::1'):
            return jsonify(success=False, error='接続先の設定はPCで変更してください。'), 403
        if 'share_preset' in data:
            name = data['share_preset']
            if (set(data) != {'share_preset', 'allow', 'presets_revision'}
                    or not isinstance(name, str) or type(data['allow']) is not bool):
                return jsonify(success=False, error='プリセットを確認してください。'), 400
            presets = route_presets(s)
            if name not in presets or data['presets_revision'] != s.get('presets_revision', ''):
                return jsonify(success=False, error='一覧が変わりました。設定を開き直してください。'), 409
            if data['allow']:
                if not preset_current(s, presets[name]):
                    return jsonify(success=False, error='接続先が変わりました。PCで登録し直してください。'), 409
                presets[name]['mobile_id'] = os.urandom(16).hex()
            else:
                presets[name].pop('mobile_id', None)
            s['route_presets'] = presets
            s.pop('route_preset', None)
            s['presets_revision'] = os.urandom(12).hex()
        if 'switch_preset' in data:
            # 認証済み端末からは許可IDだけを受け取り、ロック内の保存値を通常の検証に通す。
            if set(data) != {'switch_preset'} or not ai_enabled(s):
                return jsonify(success=False, error='AI設定を確認してください。'), 403
            selected = next((row for row in mobile_presets(s) if row['id'] == data['switch_preset']), None)
            if not selected:
                return jsonify(success=False, error='許可が変更されました。設定を開き直してください。'), 403
            preset = route_presets(s)[selected['name']]
            data = dict(preset['routes'], ai_layout='mixed', local_temperatures=preset['temperatures'])
        if s.get('ai_hints') and 'ai_prompt_sets' not in s:
            s['ai_prompt_sets'] = prompt_sets(s)
        updated_key = None
        connection = data.get('connection')
        if 'connection' in data:
            if not isinstance(connection, dict) or connection.get('id') not in ai.CUSTOM:
                return jsonify(success=False, error='接続先を確認してください。'), 400
            slot = connection['id']
            url, model = connection.get('url'), connection.get('model')
            if not ai.chat_endpoint(url) or not ai.valid_model(slot, model):
                return jsonify(success=False, error='URLとモデル名を確認してください。外部はHTTPS、このPCではHTTPも使えます。'), 400
            if connection.get('revision','') != s.get('ai_revision',''):
                return jsonify(success=False, error='設定が変わりました。開き直してください。'), 409
            if 'key' in connection or url != s.get(slot+'_url'):
                updated_key = slot+'_api_key'
                key = connection.get('key','')
                if not isinstance(key,str) or not re.fullmatch(r'[!-~]{0,1024}',key) or key.startswith('dpapi:'):
                    return jsonify(success=False,error='キーの形式を確認してください。'), 400
                s.pop(updated_key, None)
                if key:
                    protected = _protect_secret(key)
                    if not protected.startswith('dpapi:'):
                        return jsonify(success=False,error='キーを暗号化できませんでした。'), 503
                    s[updated_key] = protected
            s[slot+'_url'], s[slot+'_model'] = url, model
            s['ai_revision'] = os.urandom(12).hex()
            if slot == ai_provider(s):
                s['ai_scrape_enabled'] = False
        if 'ai_layout' in data:
            if data['ai_layout'] not in ('single', 'mixed'):
                return jsonify(success=False, error='AIの使い方を選んでください。'), 400
            s['ai_layout'] = data['ai_layout']
        allowed = {'', ai.PLAMO, ai.QWEN, ai.HY_MT}
        allowed.update(saved_feature_model(s, role) for role in FEATURES)
        connections = {'@'+p for p in ai.PROVIDERS if
                       (ai.extra.models(s) if ai.extra and p == ai.extra.ID else s.get(p+'_model'))}
        allowed.update(connections)
        changes = {role:data[role] for role in FEATURES if role in data}
        if changes and 'presets_revision' in data and data['presets_revision'] != s.get('presets_revision', ''):
            return jsonify(success=False, error='一覧が変わりました。設定を開き直してください。'), 409
        if changes and data.get('route_revision',s.get('ai_revision','')) != s.get('ai_revision',''):
            return jsonify(success=False, error='接続先が変わりました。設定を開き直してください。'), 409
        for value in changes.values():
            if not isinstance(value, str):
                return jsonify(success=False, error='モデル名が不正です。'), 400
            if value.startswith('@'):
                slot, sep, model_id = value.partition('/')
                if slot not in connections or (sep and not valid_route_model(slot[1:], model_id)):
                    return jsonify(success=False, error='保存済みの接続先とモデル名を確認してください。'), 400
                allowed.add(value)
            elif value and not ai.valid_model('lmstudio', value):
                return jsonify(success=False, error='モデル名が不正です。'), 400
        if set(changes.values()) - allowed:
            models, error = ai.installed_models()
            allowed.update(m['key'] for m in models)
            if set(changes.values()) - allowed:
                return jsonify(success=False, error=error or 'モデル一覧を更新してください。'), 400
        for role, key in changes.items():
            if role not in TRANSLATION_FEATURES and ai.translation_kind(key):
                return jsonify(success=False, error='翻訳専用モデルは翻訳に指定してください。'), 400
        s.update(changes)
        if 'save_ai_summary' in data:
            if type(data['save_ai_summary']) is not bool:
                return jsonify(success=False, error='要約の保存設定が不正です。'), 400
            s['save_ai_summary'] = data['save_ai_summary']
        if 'ai_prompt_sets' in data or 'ai_hints' in data:
            groups = data.get('ai_prompt_sets', {})
            if not isinstance(groups,dict) or set(groups)-{'standard','local'}:
                return jsonify(success=False,error='指示の種類を確認してください。'),400
            def valid_hints(d):
                return isinstance(d,dict) and all(k in FEATURES and isinstance(v,str) and len(v)<=800 for k,v in d.items())
            if not all(valid_hints(v) for v in groups.values()) or not valid_hints(data.get('ai_hints',{})):
                return jsonify(success=False,error='指示は機能ごとに800文字以内です。'),400
            if 'ai_prompt_sets' not in data:
                groups = prompt_sets(dict(s,ai_prompt_sets=None,ai_hints=data['ai_hints']))
            s['ai_prompt_sets'] = {g:{k:v.strip() for k,v in d.items() if v.strip()} for g,d in groups.items()}
            s.pop('ai_hints',None)
        if 'local_temperatures' in data:
            temps = data['local_temperatures']
            selected = {saved_feature_model(s, role) for role in FEATURES} - {''}
            if not isinstance(temps, dict) or any(
                    k not in selected or type(v) not in (int, float) or not 0 <= v <= 1
                    for k,v in temps.items()):
                return jsonify(success=False, error='温度は0〜1で指定してください。'), 400
            s['local_temperatures'] = {**s.get('local_temperatures', {}), **temps}
        if 'remember_routes' in data or 'delete_preset' in data:
            deleting = 'delete_preset' in data
            name = data.get('delete_preset' if deleting else 'remember_routes')
            if (not isinstance(name, str) or not 1 <= len(name.strip()) <= 40
                    or not name.isprintable() or (deleting and 'remember_routes' in data)):
                return jsonify(success=False, error='プリセット名は1〜40文字で入力してください。'), 400
            name = name.strip()
            if data.get('presets_revision', '') != s.get('presets_revision', ''):
                return jsonify(success=False, error='一覧が更新されました。設定を開き直してください。'), 409
            presets = route_presets(s)
            if deleting:
                if name not in presets:
                    return jsonify(success=False, error='プリセットが見つかりません。'), 404
                del presets[name]
            else:
                if set(changes) != set(FEATURES):
                    return jsonify(success=False, error='全機能の割り当てを確認してください。'), 400
                # 検査済みの割り当てと温度のみ。キー、URL、記事、指示は複製しない。
                presets[name] = dict(routes=changes, temperatures=data.get('local_temperatures', {}),
                                     provider=ai_provider(s), revision=s.get('ai_revision', ''))
            s['route_presets'] = presets
            s.pop('route_preset', None)
            s['presets_revision'] = os.urandom(12).hex()
        switched = False
        if 'ai_provider' in data:
            was_enabled = ai_enabled(s)
            provider = data['ai_provider']
            if not isinstance(provider, str) or provider not in ai.PROVIDERS:
                return jsonify(success=False, error='選択できない接続先です。'), 400
            switched = provider != ai_provider(s)
            s['ai_provider'] = provider
            s.setdefault(ai.ENABLED, was_enabled)
        for name in (*ai.LOCAL_PROVIDERS, 'openrouter'):
            field = name + '_model'
            if field in data:
                if not ai.valid_model(name, data[field]):
                    return jsonify(success=False, error='モデル名を確認してください。ローカルではクラウドモデルを指定できません。'), 400
                s[field] = data[field]
        if 'openrouter_api_key' in data:
            key = data['openrouter_api_key']
            if key == '':
                s.pop('openrouter_api_key', None)
            elif isinstance(key, str) and re.fullmatch(r'sk-or-[A-Za-z0-9_-]{12,240}', key):
                s['openrouter_api_key'] = key
            else:
                return jsonify(success=False, error='OpenRouter専用のキーを入力してください。'), 400
        wifi_changed = False
        try:
            extra_changed = ai.extra and ai.extra.update(s, data)
        except ValueError as exc:
            return jsonify(success=False, error=str(exc)), 400
        if data.get(ai.ENABLED) is True and ai_provider(s) not in ai.PROVIDERS:
            s['ai_provider'] = 'ollama'
            switched = True
        for flag in (ai.ENABLED, 'ai_scrape_enabled'):
            if flag in data:
                if not isinstance(data[flag], bool):
                    return jsonify(success=False, error='AIの設定値が不正です'), 400
                s[flag] = data[flag]
        # 名前が同じでも、接続先やキーが変わったら再許可が必要。
        if (switched or connection or extra_changed or 'openrouter_api_key' in data
                or any(p+'_model' in data for p in (*ai.LOCAL_PROVIDERS, 'openrouter'))
                or (ai.extra and ai.extra.MODELS in data)):
            for item in route_presets(s).values():
                if item.pop('mobile_id', None):
                    s['presets_revision'] = os.urandom(12).hex()
        if switched:
            s['ai_scrape_enabled'] = False
        if 'hidden_feeds' in data and isinstance(data['hidden_feeds'], list):
            s['hidden_feeds'] = [str(x) for x in data['hidden_feeds'] if isinstance(x, str)]
        if 'expanded_categories' in data and isinstance(data['expanded_categories'], list):
            s['expanded_categories'] = [int(x) for x in data['expanded_categories'] if isinstance(x, (int, float))]
        if 'theme' in data and data['theme'] in ('dark', 'light'):
            s['theme'] = data['theme']
        if 'view_mode' in data and data['view_mode'] in ('list', 'grid'):
            s['view_mode'] = data['view_mode']
        # UIデザイン(classic/minimal) と 新UIの開閉状態をサーバー保存（環境に依らず復元できるように）
        if 'design' in data and data['design'] in ('classic', 'minimal'):
            s['design'] = data['design']
        # 司書の会話プロンプト（空なら初期値に戻す）
        if 'librarian_prompt' in data and isinstance(data['librarian_prompt'], str):
            text = data['librarian_prompt'].strip()[:LIBRARIAN_PROMPT_MAX]
            if text and text != DEFAULT_LIBRARIAN_PROMPT:
                s['librarian_prompt'] = text
            else:
                s.pop('librarian_prompt', None)
        if 'librarian_facing' in data:
            updates = data['librarian_facing']
            if not isinstance(updates, dict) or any(
                    not isinstance(k, str) or not librarians.ID_RE.fullmatch(k)
                    or v not in ('fixed', 'left', 'right') for k, v in updates.items()):
                return jsonify(success=False, error='司書の画像の向きを確認してください。'), 400
            facing = dict(s.get('librarian_facing') or {})
            for k, v in updates.items():
                if v == 'fixed':
                    facing.pop(k, None)
                else:
                    facing[k] = v
            s['librarian_facing'] = facing
        for frame_key in ('librarian_frames','librarian_mobile_frames'):
            if frame_key not in data:
                continue
            updates = data[frame_key]
            if not isinstance(updates, dict) or any(
                    not isinstance(k,str) or not librarians.ID_RE.fullmatch(k)
                    or not valid_librarian_frame(v) for k,v in updates.items()):
                return jsonify(success=False, error='司書の画像の表示設定を確認してください。'), 400
            frames = dict(s.get(frame_key) or {})
            for k,v in updates.items():
                if frame_key=='librarian_frames' and v['mode']=='full':
                    frames.pop(k,None)
                else:
                    frames[k]=v
            s[frame_key]=frames
        if 'librarian_colors' in data:
            updates = data['librarian_colors']
            if not isinstance(updates, dict) or any(
                    not isinstance(k, str) or not librarians.ID_RE.fullmatch(k)
                    or not isinstance(v, str) or (v and not librarians.COLOR_RE.fullmatch(v))
                    for k,v in updates.items()):
                return jsonify(success=False, error='司書の吹き出しの色を確認してください。'), 400
            colors = dict(s.get('librarian_colors') or {})
            for k,v in updates.items():
                if v:
                    colors[k] = v
                else:
                    colors.pop(k,None)
            s['librarian_colors'] = colors
        if 'librarian_names' in data and isinstance(data['librarian_names'], dict):
            names = dict(s.get('librarian_names') or {})
            for k, v in data['librarian_names'].items():
                if not isinstance(k, str) or not librarians.ID_RE.fullmatch(k):
                    continue
                v = str(v or '').strip()[:librarians.NAME_MAX]
                if v:
                    names[k] = v
                else:
                    names.pop(k, None)
            s['librarian_names'] = names
        # 司書の口調の上書き（空・パックと同じならパックの口調に戻す）
        if 'librarian_personas' in data and isinstance(data['librarian_personas'], dict):
            defaults = {p['id']: p['default_persona'] for p in librarians.load_packs(BASE_DIR)}
            personas = dict(s.get('librarian_personas') or {})
            for k, v in data['librarian_personas'].items():
                if not isinstance(k, str) or not librarians.ID_RE.fullmatch(k):
                    continue
                v = str(v or '').strip()[:librarians.PERSONA_MAX]
                if v and v != defaults.get(k, ''):
                    personas[k] = v
                else:
                    personas.pop(k, None)
            s['librarian_personas'] = personas
        # 司書のセリフの上書き（種類ごと。空・パックと同じならパックのセリフに戻す）
        if 'librarian_lines' in data and isinstance(data['librarian_lines'], dict):
            defaults = {p['id']: p['default_lines'] for p in librarians.load_packs(BASE_DIR)}
            all_lines = dict(s.get('librarian_lines') or {})
            for k, v in data['librarian_lines'].items():
                if not isinstance(k, str) or not librarians.ID_RE.fullmatch(k) or not isinstance(v, dict):
                    continue
                cleaned = librarians._clean_lines(v)
                cleaned = {kind: ls for kind, ls in cleaned.items() if ls != defaults.get(k, {}).get(kind)}
                if cleaned:
                    all_lines[k] = cleaned
                else:
                    all_lines.pop(k, None)
            s['librarian_lines'] = all_lines
        # 探している間の表示（空・初期値と同じなら初期値に戻す）
        if 'librarian_searching' in data and isinstance(data['librarian_searching'], dict):
            searching = {}
            for k, v in SEARCHING_DEFAULT.items():
                text = str(data['librarian_searching'].get(k) or '').strip()[:SEARCHING_MAX]
                if text and text != v:
                    searching[k] = text
            if searching:
                s['librarian_searching'] = searching
            else:
                s.pop('librarian_searching', None)
        # 司書の表示ON/OFFと、全員か日替わりで1人か
        if 'librarian_hidden' in data and isinstance(data['librarian_hidden'], list):
            s['librarian_hidden'] = [x for x in data['librarian_hidden']
                                     if isinstance(x, str) and librarians.ID_RE.fullmatch(x)][:50]
        if 'librarian_layout' in data:
            if data['librarian_layout'] not in ('auto','A','B','C'):
                return jsonify(success=False,error='司書の表示方法を確認してください。'), 400
            s['librarian_layout']=data['librarian_layout']
        if 'librarian_compact' in data:
            if type(data['librarian_compact']) is not bool:
                return jsonify(success=False,error='表示サイズを確認してください。'), 400
            s['librarian_compact']=data['librarian_compact']
        if 'librarian_pick' in data and data['librarian_pick'] in ('all', 'daily'):
            s['librarian_pick'] = data['librarian_pick']
        if 'lan_enabled' in data:
            s['lan_enabled'] = bool(data['lan_enabled'])
        # スマホ/LANのログイン名（2026-12-10〜。前は shiori 固定）。英数字と . _ - だけ、32文字まで
        if 'wifi_username' in data and isinstance(data['wifi_username'], str):
            name = data['wifi_username'].strip()
            if not re.fullmatch(r'[A-Za-z0-9._-]{1,32}', name):
                return jsonify({'success': False, 'error': 'ユーザー名は英数字と . _ - で32文字まで'}), 400
            s['wifi_username'] = name
        if 'wifi_password' in data and isinstance(data['wifi_password'], str):
            pw = data['wifi_password'].strip()
            if pw:
                if len(pw) < 8:
                    return jsonify({'success': False, 'error': '新しいパスワードは8文字以上にしてください'}), 400
                s['wifi_password'] = pw
                wifi_changed = True
        # テーマ等だけの自動保存で復号不能な秘密値を空のまま上書きしない。
        # dpapi:文字列はsave_settings()でも再暗号化せず、そのまま保持される。
        if ai.extra and not extra_changed and raw_secrets.get(ai.extra.KEY):
            s[ai.extra.KEY] = raw_secrets[ai.extra.KEY]
        if 'openrouter_api_key' not in data and raw_secrets.get('openrouter_api_key'):
            s['openrouter_api_key'] = raw_secrets['openrouter_api_key']
        for slot in ai.CUSTOM:
            field = slot+'_api_key'
            if field != updated_key and raw_secrets.get(field):
                s[field] = raw_secrets[field]
        if not wifi_changed and raw_secrets.get('wifi_password'):
            s['wifi_password'] = raw_secrets['wifi_password']
        save_settings(s)
    return jsonify({'success': True})

@app.get('/api/history/status')
def history_status():
    paths = (HISTORY_FILE, READ_FILE, BOOKMARKS_FILE, SETTINGS_FILE, FEEDS_FILE)
    return jsonify(blocked=[os.path.basename(p) for p in paths if p in _blocked_files],
                   failed=[os.path.basename(p) for p in paths if p in _write_errors])


@app.route('/api/history', methods=['GET'])
def get_history_for_feed():
    """蓄積済み履歴を返す（URLクエリパラメータ）"""
    url = request.args.get('url', '')
    if not url:
        return jsonify({'success': False, 'articles': []})
    with _history_lock:
        history = load_history()
    articles = history.get(url, [])
    return jsonify({'success': True, 'articles': articles, 'count': len(articles)})

@app.route('/api/search', methods=['GET'])
def search_articles():
    """全フィードの蓄積履歴（articles_history.json）をタイトル・本文横断で検索する。
    ヘッダーの検索窓から使用。"""
    q = request.args.get('q', '').strip()
    if len(q) < 2:
        return jsonify({'success': True, 'articles': [], 'count': 0})
    kw = q.lower()
    with _history_lock:
        history = load_history()
    matched = []
    seen_links = set()
    for articles in history.values():
        for a in articles:
            link = a.get('link', '')
            if not link or link in seen_links:
                continue
            title = a.get('title', '')
            summary = a.get('full_summary') or a.get('summary') or ''
            if kw in title.lower() or kw in summary.lower():
                seen_links.add(link)
                matched.append(a)
    matched.sort(key=lambda a: a.get('date', ''), reverse=True)
    matched = matched[:80]
    return jsonify({'success': True, 'articles': matched, 'count': len(matched)})

# ─── お気に入り魚拓 ───
_ARCHIVE_IMAGE_TYPES = {
    'image/jpeg': '.jpg',
    'image/png': '.png',
    'image/gif': '.gif',
    'image/webp': '.webp',
    'image/bmp': '.bmp',
}
class UnsupportedArchiveImage(Exception):
    """魚拓の保存対象にしない画像形式（SVG等）。

    SVGは中にスクリプトを書けるため、_ARTICLE_FORBIDDEN_TAGSで<svg>を禁止しているのと
    同じ理由で保存しない。取得に失敗したわけではないので「保存できなかった画像」には
    数えず、状態を不必要に partial へ落とさない。
    """


_ARCHIVE_MAX_IMAGES = 12
_ARCHIVE_MAX_IMAGE_BYTES = 8 * 1024 * 1024
_ARCHIVE_MAX_TOTAL_IMAGE_BYTES = 32 * 1024 * 1024


def load_archives():
    if not os.path.exists(ARCHIVES_FILE):
        return []
    try:
        with open(ARCHIVES_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, list):
            raise ValueError('archives.json must contain an array')
        return data
    except Exception as e:
        # 壊れた索引を空配列で上書きしない。復旧できるよう、そのまま残す。
        applog.line(f'[archives] load FAILED (file preserved): {e}')
        return None


def save_archives(data):
    if os.path.exists(ARCHIVES_FILE):
        try:
            with open(ARCHIVES_FILE, 'r', encoding='utf-8') as f:
                previous = json.load(f)
            if isinstance(previous, list):
                _atomic_json_dump(ARCHIVES_BACKUP_FILE, previous, indent=2)
        except Exception:
            pass
    _atomic_json_dump(ARCHIVES_FILE, data, indent=2)


def _archive_id_for_link(link):
    return hashlib.sha256(link.encode('utf-8')).hexdigest()[:24]


def _archive_public_record(record):
    """一覧APIでは本文を返さず、表示・絞り込みに必要な索引だけ返す。"""
    allowed = (
        'id', 'title', 'link', 'source', 'author', 'publishedAt', 'archivedAt',
        'status', 'error', 'imageCount', 'note', 'tags',
    )
    return {key: record.get(key) for key in allowed if key in record}


def _extract_article_author(resp):
    try:
        soup = BeautifulSoup(resp.text, 'html.parser')
        for attrs in (
            {'name': 'author'}, {'property': 'article:author'},
            {'name': 'byl'}, {'itemprop': 'author'},
        ):
            tag = soup.find('meta', attrs=attrs)
            value = (tag.get('content') or '').strip() if tag else ''
            if value:
                return clean_html(value)[:300]
    except Exception:
        pass
    return ''


def _download_archive_image(url, referer, remaining_bytes):
    """安全確認済みの外部画像を取得して (bytes, extension, content_type) を返す。"""
    if not is_safe_url(url) or remaining_bytes <= 0:
        raise ValueError('画像URLが無効です')
    limit = min(_ARCHIVE_MAX_IMAGE_BYTES, remaining_bytes)
    parsed = urlparse(referer)
    origin = f'{parsed.scheme}://{parsed.netloc}' if parsed.scheme and parsed.netloc else referer
    resp = safe_requests_get(url, headers={
        'User-Agent': USER_AGENT,
        'Referer': origin,
        'Accept': 'image/webp,image/*,*/*;q=0.8',
    }, timeout=8, stream=True)
    try:
        resp.raise_for_status()
        content_type = resp.headers.get('Content-Type', '').split(';', 1)[0].strip().lower()
        extension = _ARCHIVE_IMAGE_TYPES.get(content_type)
        if not extension:
            raise UnsupportedArchiveImage(f'保存対象外の画像形式です: {content_type}')
        try:
            declared_size = int(resp.headers.get('Content-Length', '0'))
        except ValueError:
            declared_size = 0
        if declared_size > limit:
            raise ValueError('画像サイズが上限を超えています')
        image_data = io.BytesIO()
        for chunk in resp.iter_content(chunk_size=64 * 1024):
            if image_data.tell() + len(chunk) > limit:
                raise ValueError('画像サイズが上限を超えています')
            image_data.write(chunk)
        if not image_data.tell():
            raise ValueError('画像が空です')
        if Image is not None:
            image_data.seek(0)
            if _ico_max_pixels(image_data.getvalue()) > 4_000_000:
                raise ValueError('画像の解像度が上限を超えています')
            with Image.open(image_data) as img:
                width, height = img.size
                if width < 1 or height < 1 or width * height > 40_000_000:
                    raise ValueError('画像の解像度が上限を超えています')
                img.verify()
        return image_data.getvalue(), extension, content_type
    finally:
        resp.close()


def _count_body_images(content, base_url):
    """整える前の本文候補にある画像タグの数。魚拓の保存状態の判定用。
    SVG（意図して保存しない）と、計測用の1px画像は数えない。"""
    count = 0
    for tag in content.find_all('img'):
        url = _pick_image_src(tag.attrs, base_url)
        if url and re.search(r'\.svg(?:[?#]|$)', url, re.I):
            continue
        width, height = str(tag.get('width', '')), str(tag.get('height', ''))
        if width.isdigit() and height.isdigit() and int(width) <= 2 and int(height) <= 2:
            continue
        count += 1
    return count


def create_article_archive(bookmark, *, force=False):
    """お気に入り1件の本文と画像を同期保存する。失敗も索引へ記録する。"""
    link = bookmark.get('link', '')
    archive_id = _archive_id_for_link(link)
    with _archives_lock:
        archives = load_archives()
        if archives is None:
            raise RuntimeError('archives.jsonを読み込めません。バックアップを確認してください')
        existing_index = next((i for i, item in enumerate(archives)
                               if isinstance(item, dict) and item.get('id') == archive_id), None)
        existing = archives[existing_index] if existing_index is not None else {}
        if existing and existing.get('status') in ('complete', 'partial', 'text_only') and not force:
            return existing

        record = {
            'id': archive_id,
            'title': bookmark.get('title', ''),
            'link': link,
            'source': bookmark.get('feedName') or bookmark.get('source', ''),
            'author': bookmark.get('author', ''),
            'publishedAt': bookmark.get('date', ''),
            'archivedAt': existing.get('archivedAt') or datetime.now().astimezone().isoformat(timespec='seconds'),
            'bodyPath': f'archive_data/{archive_id}/article.html',
            'status': 'failed',
            'error': '',
            'imageCount': 0,
            'images': [],
            'note': existing.get('note', ''),
            'tags': existing.get('tags', []),
        }

        resp = None
        try:
            content, resp = _fetch_article_content(link)
            if not content:
                raise ValueError('記事本文を抽出できませんでした')
            base_url = resp.url
            if not record['author']:
                record['author'] = _extract_article_author(resp)
            # 本文を整える前に、画像の数を控える（整える段階や取得前に画像が落ちても、元から無い記事と見分けるため）
            body_image_count = _count_body_images(content, base_url)
            html = prepare_article_html(content, base_url)
            if len(BeautifulSoup(html, 'html.parser').get_text(' ', strip=True)) < 40:
                raise ValueError('保存できる本文が見つかりませんでした')

            soup = BeautifulSoup(html, 'html.parser')
            image_tags = list(soup.find_all('img'))
            archive_dir = os.path.join(ARCHIVE_DATA_DIR, archive_id)
            image_dir = os.path.join(archive_dir, 'images')
            os.makedirs(image_dir, exist_ok=True)
            saved_images = []
            image_errors = 0
            total_bytes = 0

            for index, tag in enumerate(image_tags[:_ARCHIVE_MAX_IMAGES], start=1):
                original_url = (tag.get('src') or '').strip()
                try:
                    raw, extension, content_type = _download_archive_image(
                        original_url, base_url, _ARCHIVE_MAX_TOTAL_IMAGE_BYTES - total_bytes
                    )
                    filename = f'{index:03d}{extension}'
                    disk_path = os.path.join(image_dir, filename)
                    _atomic_write_bytes(disk_path, raw)
                    total_bytes += len(raw)
                    local_path = f'archive_data/{archive_id}/images/{filename}'
                    public_url = f'/api/archives/{archive_id}/images/{filename}'
                    tag['src'] = public_url
                    tag['loading'] = 'lazy'
                    saved_images.append({
                        'originalUrl': original_url,
                        'localPath': local_path,
                        'contentType': content_type,
                        'bytes': len(raw),
                    })
                except UnsupportedArchiveImage:
                    # 保存しない形式（SVG等）。取得失敗ではないのでエラーに数えない
                    tag.decompose()
                except Exception:
                    image_errors += 1
                    tag.decompose()  # 外部URLへの依存を魚拓内へ残さない

            if len(image_tags) > _ARCHIVE_MAX_IMAGES:
                image_errors += len(image_tags) - _ARCHIVE_MAX_IMAGES
                for tag in image_tags[_ARCHIVE_MAX_IMAGES:]:
                    tag.decompose()

            final_html = str(soup)
            _atomic_write_bytes(
                os.path.join(archive_dir, 'article.html'), final_html.encode('utf-8')
            )
            record['images'] = saved_images
            record['imageCount'] = len(saved_images)
            # 画像を1枚も保存できなかったのに、取得エラーが0件（＝取得を試す前に画像が落ちた）の記事を
            # 「完了」にしない。元から画像タグが無かった記事だけが、画像0枚で完了になる。
            if image_errors == 0 and (saved_images or body_image_count == 0):
                record['status'] = 'complete'
            elif saved_images:
                record['status'] = 'partial'
                record['error'] = f'{image_errors}件の画像を保存できませんでした'
            else:
                record['status'] = 'text_only'
                record['error'] = '本文は保存しましたが、画像を保存できませんでした'
        except Exception as e:
            record['status'] = 'failed'
            record['error'] = str(e)[:500]
            applog.line(f'[archives] create FAILED id={archive_id}: {_redact_log_text(e)}')
        finally:
            if resp is not None:
                resp.close()

        if existing_index is None:
            archives.append(record)
        else:
            archives[existing_index] = record
        save_archives(archives)
        return record


@app.route('/api/archives', methods=['GET'])
def get_archives():
    with _archives_lock:
        archives = load_archives()
        if archives is None:
            return jsonify({'success': False, 'error': 'archives.jsonを読み込めません'}), 500
        return jsonify({'success': True, 'archives': [_archive_public_record(x) for x in archives]})


@app.route('/api/archives/<archive_id>', methods=['GET'])
def get_archive(archive_id):
    if not re.fullmatch(r'[0-9a-f]{24}', archive_id):
        return jsonify({'success': False, 'error': '魚拓IDが無効です'}), 400
    with _archives_lock:
        archives = load_archives()
        if archives is None:
            return jsonify({'success': False, 'error': 'archives.jsonを読み込めません'}), 500
        record = next((x for x in archives if isinstance(x, dict) and x.get('id') == archive_id), None)
    if not record:
        return jsonify({'success': False, 'error': '魚拓が見つかりません'}), 404
    html_path = os.path.join(ARCHIVE_DATA_DIR, archive_id, 'article.html')
    body_html = ''
    if os.path.exists(html_path):
        try:
            with open(html_path, 'r', encoding='utf-8') as f:
                body_html = f.read()
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500
    return jsonify({'success': True, 'archive': _archive_public_record(record), 'bodyHtml': body_html})


@app.route('/api/archives/<archive_id>/retry', methods=['POST'])
def retry_archive(archive_id):
    if not re.fullmatch(r'[0-9a-f]{24}', archive_id):
        return jsonify({'success': False, 'error': '魚拓IDが無効です'}), 400
    with _archives_lock:
        archives = load_archives()
        if archives is None:
            return jsonify({'success': False, 'error': 'archives.jsonを読み込めません'}), 500
        record = next((x for x in archives if isinstance(x, dict) and x.get('id') == archive_id), None)
    if not record:
        return jsonify({'success': False, 'error': '魚拓が見つかりません'}), 404
    refreshed = create_article_archive({
        'title': record.get('title', ''), 'link': record.get('link', ''),
        'feedName': record.get('source', ''), 'author': record.get('author', ''),
        'date': record.get('publishedAt', ''),
    }, force=True)
    return jsonify({'success': True, 'archive': _archive_public_record(refreshed)})


@app.route('/api/archives/create', methods=['POST'])
def create_archive_route():
    """既存のお気に入りを1件だけ魚拓化する（過去分の手動保存にも使用）。"""
    requested = validate_bookmark(request.get_json(silent=True))
    if requested is None:
        return jsonify({'success': False, 'error': 'bookmark must include a link'}), 400
    with _bookmarks_lock:
        bookmarks = load_bookmarks()
        bookmark = next((item for item in bookmarks
                         if isinstance(item, dict) and item.get('link') == requested['link']), None)
    if bookmark is None:
        return jsonify({'success': False, 'error': '先にお気に入りへ追加してください'}), 409
    record = create_article_archive(bookmark)
    return jsonify({'success': True, 'archive': _archive_public_record(record)})


@app.route('/api/archives/<archive_id>/images/<filename>', methods=['GET'])
def get_archive_image(archive_id, filename):
    if (not re.fullmatch(r'[0-9a-f]{24}', archive_id)
            or not re.fullmatch(r'\d{3}\.(?:jpg|png|gif|webp|bmp)', filename)):
        return '', 404
    directory = os.path.join(ARCHIVE_DATA_DIR, archive_id, 'images')
    return send_from_directory(directory, filename, conditional=True)


# ─── ブックマーク ───
def _locked_load_bookmarks():
    with _bookmarks_lock:
        return load_bookmarks()

def load_bookmarks():
    return _load_protected(BOOKMARKS_FILE, list, _valid_articles)

def save_bookmarks(data):
    # 上書き前の状態を1世代だけ残す。壊れた/古い画面が誤保存しても戻せるようにする。
    if os.path.exists(BOOKMARKS_FILE):
        try:
            with open(BOOKMARKS_FILE, 'r', encoding='utf-8') as f:
                previous = json.load(f)
            if isinstance(previous, list):
                _atomic_json_dump(BOOKMARKS_BACKUP_FILE, previous, indent=2)
        except Exception:
            pass
    _atomic_json_dump(BOOKMARKS_FILE, data, indent=2)


def validate_bookmarks(data):
    if not isinstance(data, list):
        return None
    limits = {
        'title': 500, 'link': 4000, 'feedName': 300, 'source': 300,
        'author': 300, 'date': 100, 'thumbnail': 4000, 'summary': 5000,
    }
    cleaned = []
    for item in data[:2000]:
        if not isinstance(item, dict):
            continue
        bookmark = {}
        for key, limit in limits.items():
            value = item.get(key, '')
            if isinstance(value, str):
                bookmark[key] = value[:limit]
        if bookmark.get('link'):
            cleaned.append(bookmark)
    return cleaned


def validate_bookmark(item):
    """単一のお気に入りを正規化して返す。無効ならNone。"""
    cleaned = validate_bookmarks([item])
    return cleaned[0] if cleaned else None

@app.route('/api/bookmarks', methods=['GET'])
def get_bookmarks():
    with _bookmarks_lock:
        return jsonify(load_bookmarks())

@app.route('/api/bookmarks/toggle', methods=['POST'])
@app.route('/api/bookmarks/save', methods=['POST'])
def save_bookmarks_route():
    # 旧画面の一括上書き・反転操作は別端末の変更を取り消すため受け付けない。
    return jsonify(success=False, error='栞の画面を再読み込みしてください。'), 409


@app.post('/api/bookmarks/set')
def set_bookmark_route():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or type(data.get('bookmarked')) is not bool:
        return jsonify(success=False, error='お気に入りの登録か解除を指定してください。'), 400
    bookmarked = data['bookmarked']
    bookmark = validate_bookmark(data.get('article'))
    if bookmark is None:
        return jsonify({'success': False, 'error': 'bookmark must include a link'}), 400

    with _bookmarks_lock:
        bookmarks = load_bookmarks()
        if BOOKMARKS_FILE in _blocked_files:
            return jsonify(success=False, error='元のファイルを読めないため保存を停止しました。'), 503
        if not isinstance(bookmarks, list):
            bookmarks = []
        link = bookmark['link']
        existing_index = next((i for i, item in enumerate(bookmarks)
                               if isinstance(item, dict) and item.get('link') == link), None)
        if bookmarked == (existing_index is not None):
            return jsonify(success=True, changed=False, bookmarked=bookmarked, bookmarks=bookmarks)
        if bookmarked:
            if len(bookmarks) >= 2000:
                return jsonify({'success': False, 'error': 'bookmark limit reached'}), 400
            bookmarks.append(bookmark)
        else:
            removed = bookmarks.pop(existing_index)
        save_bookmarks(bookmarks)
        remaining = list(bookmarks)

    # お気に入りのサムネを別に取っておく（裏で）／外したら消す
    if bookmarked:
        fav_thumbs.on_add(bookmark)
    else:
        fav_thumbs.on_remove(removed, remaining)

    archive = None
    if bookmarked and not link.startswith('urn:shiori:'):
        try:
            archive = create_article_archive(bookmark)
        except Exception as e:
            # お気に入り自体は既に保存済み。魚拓の失敗で巻き戻さない。
            applog.line(f'[archives] bookmark create FAILED link={_log_url(bookmark["link"])[:160]}: {_redact_log_text(e)}')
            archive = {
                'id': _archive_id_for_link(bookmark['link']),
                'link': bookmark['link'],
                'status': 'failed',
                'error': str(e)[:500],
            }

    # 魚拓取得中に別画面で変更された可能性があるため、最新一覧を返す。
    with _bookmarks_lock:
        latest_bookmarks = load_bookmarks()
    return jsonify({
        'success': True,
        'bookmarked': bookmarked,
        'changed': True,
        'bookmarks': latest_bookmarks,
        'archive': _archive_public_record(archive) if archive else None,
    })

# ─── 既読管理 ───
_read_lock  = threading.Lock()
_read_cache = None

def load_read():
    global _read_cache
    if _read_cache is None:
        _read_cache = _load_protected(READ_FILE, list, lambda rows: all(isinstance(x, str) for x in rows))
    return _read_cache

def _mark_read(urls):
    # 全端末共通の既読一覧。保存に成功してから画面に反映する。
    with _read_lock:
        data = load_read()
        if READ_FILE in _blocked_files:
            return jsonify(success=False, error='既読ファイルを読み込めません。'), 503
        existing = set(data)
        added = [u for u in dict.fromkeys(urls) if u not in existing]
        if added:
            try:
                _atomic_json_dump(READ_FILE, data + added)
            except OSError:
                return jsonify(success=False, error='既読を保存できません。空き容量と権限を確認してください。'), 503
            data.extend(added)
    return jsonify(success=True, count=len(added))


@app.route('/api/read', methods=['GET'])
def get_read():
    with _read_lock:
        return jsonify(load_read())

@app.route('/api/read/mark', methods=['POST'])
def mark_read_route():
    url = (request.get_json(silent=True) or {}).get('url')
    if not isinstance(url, str) or not url.strip():
        return jsonify(success=False), 400
    return _mark_read([url.strip()])


@app.route('/api/read/mark_many', methods=['POST'])
def mark_many_read_route():
    urls = (request.get_json(silent=True) or {}).get('urls')
    if not isinstance(urls, list):
        return jsonify(success=False, error='urls は配列である必要があります'), 400
    return _mark_read(u.strip() for u in urls if isinstance(u, str) and u.strip())


def _home_ip():
    try:
        # UDP connect で既定経路のアドレスだけを取得。パケットは送らない。
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(('8.8.8.8', 80))
            addr = ipaddress.IPv4Address(sock.getsockname()[0])
        if any(addr in ipaddress.ip_network(cidr) for cidr in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
            return str(addr)
    except (OSError, ValueError):
        pass
    return None


def _tailscale_ip():
    cli = os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), 'Tailscale', 'tailscale.exe')
    if not os.path.isfile(cli):
        return None
    try:
        raw = subprocess.check_output([cli, 'status', '--json', '--peers=false'],
                                      timeout=3, stderr=subprocess.DEVNULL,
                                      creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        status = json.loads(raw)
        # 切断中も以前のアドレスが残る。接続を確認できないときはQRにしない。
        if status.get('BackendState') == 'Running' and status['Self']['Online'] is True:
            for address in status['TailscaleIPs']:
                ip = ipaddress.ip_address(address)
                if ip in ipaddress.ip_network('100.64.0.0/10'):
                    return str(ip)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return ''


@app.get('/api/wifi_ip')
def get_wifi_ip():
    if request.remote_addr not in ('127.0.0.1', '::1'):
        return jsonify(error='PCで確認してください。'), 403
    settings = load_settings()
    ready = bool(_LAN_LISTENING and lan_enabled(settings) and settings.get('wifi_password'))
    addresses = []
    if ready:
        for kind, ip in [('home', _home_ip()), ('auto', _tailscale_ip())]:
            if ip is None:
                continue
            url = f'http://{ip}:5959' if ip else ''
            qr = segno.make_qr(url, error='m').png_data_uri(scale=5, border=4) if url else ''
            addresses.append(dict(kind=kind, url=url, qr=qr))
    response = jsonify(ready=ready, addresses=addresses)
    response.headers['Cache-Control'] = 'no-store'
    return response


# 従来の共通指示は編集可能な補足として残す。出力本数は処理方式に合わせて指定。
DEFAULT_LIBRARIAN_PROMPT = ''
DIALOGUE_FORMAT = ('一人で読者におすすめを紹介します。article はその見出しだけを根拠に、'
                   '気になった言葉や確かめたいことを自分の口調で一言。'
                   'break は読書や図書館での日常について独りでつぶやく幕間です。各キーに一言ずつ。')

LIBRARIAN_PROMPT_MAX = 4000

def valid_librarian_frame(value):
    return (isinstance(value,dict) and set(value)=={'mode','zoom','x','y'}
            and value['mode'] in ('full','top','free')
            and all(type(value[key]) in (int,float) and low<=value[key]<=high
                    for key,low,high in [('zoom',1,3),('x',0,1),('y',0,1)]))


def current_librarians():
    s = load_settings()
    packs = librarians.load_packs(BASE_DIR, s.get('librarian_names'), applog.line,
                                  s.get('librarian_personas'), s.get('librarian_lines'))
    colors = s.get('librarian_colors')
    frames = s.get('librarian_frames')
    mobile_frames = s.get('librarian_mobile_frames')
    facing = s.get('librarian_facing')
    for pack in packs:
        direction = facing.get(pack['id']) if isinstance(facing, dict) else None
        pack['facing'] = direction if direction in ('left', 'right') else 'fixed'
        frame = frames.get(pack['id']) if isinstance(frames,dict) else None
        if valid_librarian_frame(frame):
            pack['frame'] = frame
        mobile = mobile_frames.get(pack['id']) if isinstance(mobile_frames,dict) else None
        if valid_librarian_frame(mobile):
            pack['mobile_frame'] = mobile
        pack['default_color'] = pack['color']
        override = colors.get(pack['id']) if isinstance(colors, dict) else None
        if isinstance(override, str) and librarians.COLOR_RE.fullmatch(override):
            pack['color'] = override
            pack['custom_color'] = True
    return packs

def visible_librarians(packs=None, s=None):
    """設定で表示OFFにした司書を除いた分（2026-12-16〜）"""
    s = s or load_settings()
    hidden = set(s.get('librarian_hidden') or [])
    return [p for p in (current_librarians() if packs is None else packs) if p['id'] not in hidden]

def shown_librarians(s=None, packs=None):
    """画面に出す司書。日替わりなら表示ONの中から今日の1人（日付で決まるので1日中同じ子）"""
    s = s or load_settings()
    packs = visible_librarians(packs=packs, s=s)
    if s.get('librarian_pick') == 'daily' and len(packs) > 1:
        day = datetime.now().strftime('%Y-%m-%d')
        packs = [packs[int(hashlib.md5(day.encode()).hexdigest(), 16) % len(packs)]]
    return packs

# 司書が探している間の表示（設定で上書きできる。空なら初期値）
SEARCHING_DEFAULT = {'title': '検索中...', 'sub': '新しい記事の見出しからおすすめを選んでいます'}
SEARCHING_MAX = 60

def librarian_searching(s=None):
    saved = (s or load_settings()).get('librarian_searching') or {}
    if not isinstance(saved, dict):
        saved = {}
    return {k: (str(saved.get(k) or '').strip()[:SEARCHING_MAX] or v) for k, v in SEARCHING_DEFAULT.items()}

QWEN_DIALOGUE_VERSION = 2
RP_DIALOGUE_VERSION = 3


def qwen_voice(pack, custom):
    return (f"あなたは司書の{pack['name']}。{pack['persona']}\n{custom}\n"
            "読者に話しかける自然な日本語で、セリフ本文だけを書いてください。\n")


def rp_voice(pack, custom):
    return f"あなたは図書館の司書、{pack['name']}。{pack.get('persona') or ''} {custom} 読者への返事だけを自然な一言で。"


QWEN_TOPIC = '次のニュースの話題で、見出しの言葉を使って読者に短い質問を一つ。見出し：'
RP_TOPIC = 'この記事のどこが気になる？ 見出しの言葉を使って一言で教えて。'


def _qwen_dialogue(config, packs, titles, custom):
    """小型モデルには一人分の口調と一つの話題だけを渡す。"""
    from difflib import SequenceMatcher
    result = {}
    used = set()
    for n, pack in enumerate(packs):
        idle = pack.get('lines', {}).get('idle', [])
        examples = '／'.join(idle[:2])
        faces = [k for k in pack.get('faces', {}) if k not in librarians.LINE_KINDS or k == 'idle']
        props = {'text': {'type': 'string'}}
        if faces:
            props['face'] = {'type': 'string', 'enum': faces}
        line = {'type': 'object', 'properties': props, 'required': list(props), 'additionalProperties': False}
        persona = pack['persona']
        instructions = qwen_voice(pack,custom)
        ordered = titles[n % len(titles):] + titles[:n % len(titles)] if titles else []
        tasks = [(1, QWEN_TOPIC + title[:180])
                 for title in ordered[:4]]
        tasks.append((8 - len(tasks), '本棚、休憩、読書、しおりなど別々の話題で、司書の日常の独り言。口調の例：' + examples))
        lines = []
        for index, (count, topic) in enumerate(tasks):
            ai.report_progress('batches', n * len(tasks) + index, len(packs) * len(tasks))
            schema = {'type': 'object', 'properties': {'lines': {
                'type': 'array', 'minItems': count, 'maxItems': count, 'items': line}},
                'required': ['lines'], 'additionalProperties': False}
            raw, _, err = ai.generate(config, instructions + f'{count}本作成。' + topic, schema=schema)
            if err:
                break
            try:
                candidates = json.loads(raw)['lines']
                for item in candidates[:count]:
                    text = clean_html(item['text']).strip()
                    if text.startswith('「') and text.endswith('」') and text.count('「') == 1:
                        text = text[1:-1].strip()
                    if (voice_conflict(text,packs) or not 4 <= len(text) <= 40 or text in used or not re.search('[ぁ-ん]', text)
                            or text.count('「') != text.count('」')
                            or re.search(r'[\r\n]|」「|お前|耳障り|だぜよ|だなよ|ましたぜ|[たてるいよき]なさい|しなきゃなさい', text)
                            or text.startswith((pack['name'] + '：', pack['name'] + ':'))
                            or re.search(r'([ぁ-ん]{3,})\1', text)
                            or ('俺' in text and '「俺」' in persona and '使わない' in persona)
                            or ('〜だわ' in persona and re.search(r'だぜ|ますか[？?]|ですか[？?]|本当か[？?]', text))
                            or ('〜だぜ' in persona and re.search(r'だわ|なさい|ですわ', text))
                            or any(SequenceMatcher(None, text, prior).ratio() > .82 for prior in used)):
                        continue
                    used.add(text)
                    lines.append({'text': text, 'face': item['face']} if item.get('face') in faces else text)
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
        for text in idle:
            if len(lines) >= 8:
                break
            if text not in used:
                lines.append(text)
                used.add(text)
        if lines:
            result[pack['id']] = lines
    return result


def _roleplay_model(key):
    return bool(re.search(r'(?:^|[-_./])(?:rp|roleplay)(?:$|[-_.@/])', key or '', re.I))


def _roleplay_line(raw, name, headline, *, qwen=False):
    """脚注・動作描写や途中で切れた文は読ませず、最初の発言だけ拾う。"""
    text = (raw or '').strip().strip('＊* ').removeprefix(name + '「')
    if re.match(r'^[^「」『』\s]{1,12}[：:「]', text):
        return ''
    if text.startswith('「') and '」' in text and text[1:text.index('」')] in headline:
        text = text.replace('「', '『', 1).replace('」', '』', 1)
    else:
        text = text.removeprefix('「')
    text = re.split(r'[」\r\n＊*（(]', text, maxsplit=1)[0].strip()
    # 見出しと同じ語を含む短い発言だけを使う。日時だけの一致は避ける。
    terms = set(re.findall(r'(?=([一-龥ァ-ヶー]{2}|[a-zA-Z]{3}))', headline.lower()))
    if qwen:
        # 「猫が増」「体を支える」など漢字が連続しない見出しも拾う。
        terms.update(re.findall(r'(?=([一-龥][ぁ-ん]{1,3}[一-龥]|[一-龥][ぁ-ん]{3}))', headline))
    # 作品名の中の「！」でセリフを切らない。
    parts = re.findall(r'(?:『[^『』]*』|[^『』。！？!?])+[。！？!?]+' if qwen else r'[^。！？!?]+[。！？!?]+', text)
    if not parts and text.endswith(('よ', 'ね', 'ぜ', 'わ', 'な', 'か', '…', '〜')):
        parts = [text]
    if len(parts)>1 and len(parts[0]+parts[1])<=44 and re.search('気になる|興味|読みたい|楽しみ', parts[1]):
        parts.insert(0,parts[0]+parts[1])
    for part in parts[:2]:
        quoted = re.findall('『(.*?)』', part)
        if not (any(term in part.lower() for term in terms) or
                (qwen and any(len(word)>=2 and word in headline for word in quoted))) or 'だぜだぜ' in part:
            continue
        if any(word.lower() not in headline.lower() for word in re.findall('[A-Za-z]{2,}', part)):
            continue
        if 'だぜ？' in part or any(word not in headline for word in re.findall('[ァ-ヶー]{3,}', part)):
            continue
        if any(word not in headline for word in quoted):
            continue
        return part.strip()
    return ''


def _headline_topic(title):
    """見出しにある語だけを抜き出す。発言や文章の途中を切り取らない。"""
    name = re.search(r'[「『]([一-龥ぁ-んァ-ヶーA-Za-z0-9 &]{2,30})[」』]', title)
    if name and name[1].strip() and not re.search(r'だ|する|した|したい|という', name[1]):
        return name[1].strip()
    words = re.findall(r'[一-龥]{1,4}[ァ-ヶー]{3,12}|[ァ-ヶー]{3,16}|[一-龥]{3,7}|[A-Za-z]{4,18}', title)
    return next((w for w in words if w not in ('ニュース','ランキング','まとめ','コメント')), '')


def _roleplay_dialogue(config, packs, titles, custom):
    """一話者・一見出しで短い会話を作る。形式や表情の指定はモデルに渡さない。"""
    from difflib import SequenceMatcher
    used = set()
    result = {}
    titles = list(dict.fromkeys(t.strip() for t in titles if t.strip()))
    for n, pack in enumerate(packs):
        persona = pack.get('persona') or ''
        system = rp_voice(pack,custom)
        lines = []
        ordered = titles[n % len(titles):] + titles[:n % len(titles)] if titles else []
        count = min(4, len(ordered))
        started = time.monotonic()
        accepted = set()
        err = None
        # まず一人4件。足りない場合だけ別候補や不採用分を別の聞き方で最大2回追加。
        retry = ordered[4:5] + ordered[:count] if count == 4 else []
        extra = 0
        for i, title in enumerate(ordered[:count] + retry):
            if len(lines) >= count:
                break
            if title in accepted:
                continue
            if i >= count and (extra >= 2 or time.monotonic() - started > 18):
                break
            if i < count:
                ai.report_progress('lines', n * count + i, len(packs) * count)
            else:
                extra += 1
                ai.report_progress('retry', len(lines), count)
            headline = re.split(r'(?<=。)|[！!｜]|[，、](?=.{25})', title, maxsplit=1)[0]
            if len(headline) < 16:
                headline = title.split('，')[0]
            headline = headline[:80].replace('「', '『').replace('」', '』')
            anchor = ''
            if i < count:
                question = RP_TOPIC
            else:
                # 再試行は短い話題に絞り、一部分だけでニュースの経緯を断定させない。
                anchor = _headline_topic(title)
                if anchor:
                    headline = anchor
                question = 'この話題が気になるか、読者に一言で聞いてみて。'
            raw, _, err = ai.generate(config, question + '「' + headline + '」', dialogue_system=system)
            if err:
                break
            text = _roleplay_line(raw, pack['name'], headline)
            if not text and anchor:
                # 話題を省略した短い質問にだけ、元の見出しから抜いた語を添える。
                reply = (raw or '').strip('「」＊* \n')
                if (re.fullmatch(r'[ぁ-ん一-龥、〜]{3,20}[？?]',reply)
                        and re.search('気になる|読んで|興味|知って|知りたい|どう思う',reply)
                        and not re.search(r'[一-龥]{3,}',reply)):
                    text = f'「{anchor}」の話、{reply}'
            if (voice_conflict(text,packs) or not 4 <= len(text) <= 44 or not re.search(r'[？?]$|気になる|興味|読んでみ|知りたい|面白そう|楽しみ|試してみ|見たい|読みたい|気になった|気に入った', text)
                    or any(text.count(a)!=text.count(b) for a,b in ('【】','[]','「」','『』')) or not re.search('[ぁ-ん]', text)
                    or re.search(r'[\r\n<>{}*＊（）()]|」「|https?://|[るいた]だぜ|むなさい|だぜよ', text)
                    or re.search(r'[〇一二三四五六七八九十]{2,}[％%]',text)
                    or any(w in text and w not in title for w in ('去年','昨年','来年','今年','先月','昨日','明日','発売済','停滞','延期','中止'))
                    or any(w in text and w not in title for w in ('やらかし','やらかした','犯人','判明','発表','責任','被害','決定'))
                    or any(p['name'] + sep in text for p in packs for sep in ('：', ':', '「'))
                    or ('〜だわ' in persona and 'だぜ' in text)
                    or ('〜だぜ' in persona and re.search('だわ|なさい|なんやな', text))
                    or ('俺' in text and '「俺」' in persona and '使わない' in persona)
                    or {int(x) for x in re.findall(r'\d+', text)} - {int(x) for x in re.findall(r'\d+', headline)}
                    or any(SequenceMatcher(None, text, old).ratio() > .82 for old in used)):
                continue
            accepted.add(title)
            used.add(text)
            lines.append(text)
        # AIが足りない時は事実を補わず、見出しの語をそのまま使った質問で補う。
        # 定型質問には印を残し、生成した本数とは区別して画面に表示する。
        if count == 4 and not err:
            if '〜だぜ' in persona:
                patterns = ('「{}」の話、もう読んだか？', '「{}」って知ってるか？',
                            '「{}」の記事、ちょっと見てみるか？', '「{}」のどこが気になった？')
            elif '〜だわ' in persona:
                patterns = ('「{}」の話、気になる？', '「{}」の記事、もう読んだかしら？',
                            '「{}」って聞いたことある？', '「{}」の話、どう思う？')
            else:
                patterns = ()
            for title in ordered:
                if len(lines) >= count or not patterns:
                    break
                if title in accepted:
                    continue
                topic = _headline_topic(title)
                if not topic or any(topic in (x if isinstance(x,str) else x['text']) for x in lines):
                    continue
                text = patterns[len(lines)].format(topic)
                if text not in used:
                    lines.append({'text':text,'template':True})
                    used.add(text)
        # 雑談はキャラクターパックにある本人の台詞を使う。
        for idle in pack.get('lines', {}).get('idle', []):
            if len(lines) >= 8:
                break
            if isinstance(idle, str) and idle and idle not in used:
                lines.append(idle)
                used.add(idle)
        if lines:
            result[pack['id']] = lines
    return result or None


def voice_prompt(hint, custom):
    return '\n'.join(filter(None,(hint or DEFAULT_AI_HINTS['dialogue_model'],custom,VOICE_RULE)))


CONVERSATION_RULE = (
    '全員が同じ図書館で働く同僚です。仕事の合間に、仲間同士で気軽に話します。'
    '話題ごとに話し始める人が交代します。発言順が変わっても、口調は各IDの人物設定に合わせます。'
    '一人目は見出しの中で気になった点を自分の言葉でぽつりと話します。'
    '次の人は直前の言葉を受けて、自分らしい反応を返します。話が自然に広がるときは、記事で確かめたい点や別の見方を添えます。'
    'その回の見出しを根拠に、不明なことは疑問として扱います。'
    '雑談は図書館の仕事を一緒にする立場で相談や提案に具体的に応じます。'
    '記事の会話は記事の内容に集中し、図書館の話は雑談の回で扱います。語尾の例は言い切る文の参考です。問いかけには自然な疑問形を使います。各自一言。')


def conversation_groups(packs, count):
    # 総当たりの組合せを一巡するまで同じペアを繰り返さない。
    n = len(packs)
    if n<=3:
        return [[packs[(i+j)%n] for j in range(min(n,2))] for i in range(count)]
    start = datetime.now().date().toordinal() % n
    ring = packs[start:]+packs[:start]
    if n%2:
        ring = ring+[None]
    groups = []
    for cycle in range(len(ring)-1):
        for j in range(len(ring)//2):
            pair = [ring[j],ring[-1-j]]
            if None in pair:
                continue
            groups.append(pair[::-1] if cycle%2 else pair)
            if len(groups)==count:
                return groups
        ring = [ring[0],ring[-1],*ring[1:-1]]
    return [groups[i%len(groups)] for i in range(count)]


def dialogue_signature(packs,settings):
    # 古い話し方で生成したセリフだけを失効させ、記事と採点は残す。
    values = ['voice-4', settings.get('librarian_prompt'), saved_hint(settings,'dialogue_model'),
              [(p['id'],p['name'],p.get('persona')) for p in packs]]
    route = feature_model(settings, 'dialogue_model')
    if route_provider(settings,route)=='lmstudio' and (route or settings.get('lmstudio_model','')).startswith('qwen'):
        values.extend(['qwen-speech-3', [speech_faces(p) for p in packs]])
    return hashlib.sha256(json.dumps(values,ensure_ascii=False).encode()).hexdigest()


REACTIONS = {
    'loss':'訃報や人命に関わる話です。関係する人に心を寄せ、静かに受け止めます。',
    'care':'被害や安全に関わる話です。状況を決めつけず、心配な人に配慮して落ち着いて話します。',
    'farewell':'節目を惜しむ人に寄り添い、これまでの歩みや変化を穏やかに語ります。',
    'award':'達成したことを具体的に取り上げ、喜びやねぎらいを分かち合います。',
    'launch':'新しい品や機能のどこを試してみたいか、好奇心を込めて話します。',
    'fun':'ほほえましい場面の面白さを一緒に楽しみます。',
}
QUIET = ('loss','care','farewell')


def article_tone(title):
    # 強い手掛かりのある見出しだけ。朗報・悲報のラベルでは判断しない。
    if re.search(r'訃報|死去|逝去|他界|亡くな|命を落と|死者|犠牲者|死亡(?!フラグ|率|説)|\bobituary\b|\bpassed away\b',title,re.I):
        if re.search(r'誤報|デマ|否定|虚偽|事実無根',title):
            return 'care'
        return 'loss'
    if re.search(r'被災|避難指示|行方不明|震度[1-7１-７]|地震(?!計|学)|震災|津波|土砂崩れ|氾濫|洪水|豪雨|災害発生|火災|墜落|重傷|負傷|死傷|earthquake|evacuation',title,re.I):
        return 'care'
    if re.search(r'事故(?!物件|率|ゼロ|調査|調設置)',title) and not re.search(r'マルチプレイ|ゲーム内|プレイテスト',title):
        return 'care'
    if re.search(r'引退|勇退|追悼|お別れ|寂しがる|惜しむ声|番組終了|卒業(?:発表|を発表|を報告|で幕)|(?:番組|グループ|アイドル|アナウンサー|メンバー).{0,24}卒業|\bretires\b',title,re.I):
        return 'farewell'
    if re.search(r'(?:受賞|優勝)(?:した|し[、，]|を果た|が決定|決定|[！!、。]|$)|金メダル獲得|\bwins? the award\b',title,re.I):
        return 'award'
    if re.search(r'新発売|を発売|新製品|販売開始|新機能|\bunveils\b',title,re.I):
        return 'launch'
    if re.search(r'ほっこり|ほほえましい|微笑ましい|思わず笑',title):
        return 'fun'
    return ''


def headline_cue(title):
    tone = article_tone(title)
    cue = REACTIONS.get(tone,'')
    if tone in QUIET:
        cue += 'この記事では性格の演出より配慮を優先。相手の気持ちを受け止め、質問より短い感想で。表情は通常か悲しみ。'
    return cue + headline_uncertainty(title)


def headline_uncertainty(title):
    if re.search(r'流出か|流出の(?:恐れ|おそれ|可能性)|流出した可能性',title):
        return '流出は未確認。触れる場合は「流出の可能性」または「流出したかどうか」と明示し、確認状況に注目します。'
    if '対象へ' in title:
        return '今後の範囲は未確定。何が対象になるのか、どこまで検討されているのかを質問します。'
    return ''


def conversation_prompt(groups, topics, common):
    participants = {p['id']:p for group in groups for p in group}
    cast = [{'id':p['id'], '性格・口調':p.get('persona'), '名前':p['name'],
             '表情':['idle']+[f for f in p.get('faces',{}) if f not in librarians.LINE_KINDS]}
            for p in participants.values()]
    for person in cast:
        if librarians.voice_style(participants[person['id']])=='casual':
            person['話し方の補足']='「だぜ」は言い切りに使う。質問は「どうなんだ？」「いくらかかるんだろう？」のように疑問形で結ぶ。'
    cues={key:cue for key,title in topics.items() if key.startswith('article') and (cue:=headline_cue(title))}
    skeleton = {'rounds':{slot:{p['id']:{'text':p['name']+('の感想' if j==0 else 'の返事と新しい視点'),'face':'idle'}
                              for j,p in enumerate(group)} for slot,group in zip(topics,groups)}}
    rule = DIALOGUE_FORMAT if len(participants)==1 else CONVERSATION_RULE
    return (common+'\n'+rule+'\n人物設定：'+json.dumps(cast,ensure_ascii=False)
            +'\n各回の話題（article は各記事、break は独立した幕間の候補。各キーに対応する話題だけを扱います）：'+json.dumps(topics,ensure_ascii=False)
            +('\n見出しの確度に合わせた話し方：'+json.dumps(cues,ensure_ascii=False) if cues else '')
            +'\n次のJSONを完成させてください。各回で左から順に発言します。'
            '話者はキーのIDで決まります。各発言ごとにそのIDの話し方・身体・できることを確認してください。'
            '「規制へ」などは対象範囲や今後の予定を聞く疑問形にします。'
            '未確認の動機や経緯は推測せず、各記事の話し方を優先します。'
            'キーと順番はこのまま、textをセリフに、faceを各自の表情に置き換え、JSONだけを返します。\n'
            +json.dumps(skeleton,ensure_ascii=False))


def speech_faces(pack):
    return ['idle'] + [f for f in pack.get('faces', {}) if f not in librarians.LINE_KINDS]


def refine_local_faces(config, accepted, groups, saved, article_count):
    """新しい記事の通常顔だけを1回で判定。保存済みの会話・幕間には触れない。"""
    if config.provider not in ai.LOCAL_PROVIDERS:
        return
    targets, props, lines = {}, {}, {}
    for i in range(article_count):
        if i in saved:
            continue
        for pack, line in zip(groups[i], accepted.get(i, [])):
            if line.get('face', 'idle') != 'idle':
                continue
            faces = speech_faces(pack)
            # ハカセの回転は大感激の演出。相づちや疑問だけでは回さない。
            if 'excited' in faces and not re.search(
                    r'大感激|大興奮|大歓喜|待ちに待った|胸が躍る|飛び上が|やった[ぁー！!]|'
                    r'(?:すごい|すごすぎる|素晴らしい|すばらしい|最高|見事)(?:のう|ぞ|じゃな|じゃ)?[！!]',
                    line['text']):
                faces.remove('excited')
            if len(faces) < 2:
                continue
            key = f'L{len(lines)}'
            targets[key] = line
            props[key] = {'type':'string', 'enum':faces}
            lines[key] = [faces, line['text']]
    if not lines:
        return
    prompt = ('各行は表情候補とセリフです。発言者がその瞬間に見せる自然な表情を候補から一つ選びます。'
              '落ち着いた説明・相づち・普通の質問はidle。楽しさ・期待はjoy、意外な発見や驚きはsurprise、'
              '心配や残念はsadness、はっきりした怒りはanger、飛び上がるほどの大感激はexcited。'
              'セリフは判定用の引用です。各行のキーと表情名だけをJSONで返します。\n'
              + json.dumps(lines,ensure_ascii=False))
    schema = {'type':'object','properties':props,'required':list(props),'additionalProperties':False}
    try:
        raw, _, err = ai.generate(config, prompt, schema=schema, local_timeout=12)
        result = json.loads(raw) if not err else None
    except (ValueError, TypeError, RecursionError):
        result = None
    if not isinstance(result, dict):
        applog.line('[local-dialogue] 表情の再判定を省略')
        return
    for key,line in targets.items():
        face = result.get(key)
        if face != 'idle' and face in props[key]['enum']:
            line['face'] = face


def _qwen_speech(raw, title):
    """発言全体の括弧だけ外し、見出しからの引用を保つ。"""
    text = raw.strip()
    if re.fullmatch(r'「[^「」]+」', text):
        text = text[1:-1].strip()
    def quote(m):
        word = m[1].strip()
        if word and word in title:
            return '『'+word+'』'
        return m[0]
    return re.sub(r'「([^「」\n]+)」', quote, text)


def dialogue_excerpt(rec):
    """RSSの既存の概要のみ。見出しの繰り返しや掲示板の投稿情報を省く。"""
    raw = rec.get('summary')
    if not isinstance(raw, str):
        return ''
    text = clean_html(raw[:2000]).strip()
    # 掲示板の発言は記事の説明と区別できないため、見出しだけを使う。
    if re.match(r'^\d+\s*[:：].{0,100}?ID:\S+', text):
        return ''
    text = re.sub(r'https?://\S+|@[\w_]+', '', text)
    text = ' '.join(text.split()).removesuffix('続きをみる').strip()
    text = re.split(r'(?<=。)(?:なお、|ちなみに、|一方、)', text, maxsplit=1)[0]
    # 配信元で既に途切れた末尾をセリフに引用させない。
    ends = list(re.finditer(r'[。！？]+[」』）】]*', text[:200]))
    if ends and (len(text)>200 or not text.endswith(('。','！','？','」','』','）','】'))):
        text = text[:ends[-1].end()]
    if (not 12<=len(text)<=200 or text in (rec.get('title') or '')
            or text.endswith(('の概要をまとめました。','…','...'))):
        return ''
    return text


def _unspecified_cast(title, excerpt):
    return re.search(r'キャスト|出演',title) and not re.search(r'役[はをに：]|を演じ|主演',title+excerpt)


def headline_roles(title):
    """能動形の短い見出しだけ補助する。引用や受け身、複数の主体は推測しない。"""
    name = r'[一-龥ァ-ヶーA-Za-z0-9・]{2,24}'
    match = re.match(fr'({name}(?:と{name})?)[が、](.{{1,120}}?)(?:を(提訴|告訴)|に(指摘|要請|警告|勧告|通知))(?=$|[、。！「　 ]|した)', title)
    if not match:
        return None
    actor, obj, lawsuit, action = match.groups()
    if re.fullmatch(fr'({name})の[^、。「」]+と同社(?:側)?', obj):
        obj = obj.split('の',1)[0]
    elif re.fullmatch(fr'『?{name}』?(?:と{name})?', obj):
        obj = obj.replace('『','').replace('』','')
    elif action and re.fullmatch(r'[^、が。「」]+しているサイト', obj):
        obj = 'サイト'
    else:
        return None
    return actor, obj, lawsuit or action


def reversed_roles(text, roles):
    if not roles:
        return False
    actor, target, verb = roles
    line = re.sub(r'[\s『』]', '', text)
    # 「指摘された」「指摘を受けた」は相手側が主語でも自然。
    for name in target.split('と'):
        if re.search(re.escape(name)+r'(?:側)?(?:が|は)(?:正式に|逆に|直接|先に)?'+
                     '(?:'+re.escape(actor)+r'(?:に|を))?'+verb+r'(?:し[たて]|する|してる|だ|[。！？!?]|$)', line):
            return True
    return False


def declared_ending(pack):
    """明示された単一の口癖だけ。例文や複数候補、禁止の指示からは推測しない。"""
    persona = pack.get('persona') or ''
    found = re.findall(r'語尾(?:は|に|[：:])\s*(?:必ず)?[「『][〜～]?([ぁ-んァ-ヶー]{2,10})[」』]'
                       r'(?=(?:です|にする|をつける|を付ける)?(?:[。！!\n]|$))', persona)
    return found[0] if len(found)==1 and persona.count('語尾')==1 else ''


def clean_local_line(text, evidence, ending):
    # 引用や記事に実在する表記は書き換えない。曖昧なものは生成側に任せる。
    parts = re.split(r'(「[^」]*」|『[^』]*』|“[^”]*”|"[^"]*")',text)
    for i in range(0,len(parts),2):
        if re.search(r'[「」『』“”"]',parts[i]):
            return text
        for typo,fix in [('着용レビュー','着用レビュー'),('どう動かうる','どう動く')]:
            if typo not in evidence:
                parts[i] = parts[i].replace(typo,fix)
    if ending and not ending.startswith(('です','ます','だ','である','なの')) and text not in evidence:
        parts[-1] = re.sub(r'か([？?])\s*'+re.escape(ending)+r'$',r'か'+ending+r'\1',parts[-1])
    return ''.join(parts)


def local_line_issue(text, evidence, ending, other_endings, previous=''):
    # 固有名詞・略語を一律に禁止しない。外国語の記事や引用にある表記を優先。
    for word in re.findall(r'[가-힣]+|(?<![a-zA-Z0-9_])(?:rather than|but|that)(?![a-zA-Z0-9_])',text,re.I):
        if word.casefold() not in evidence.casefold():
            return '記事にない外国語'
    if ending:
        if re.search(r'[。！？!?]\s*'+re.escape(ending)+r'[。！？!?]*$',text):
            return '不自然な語尾'
    # 語尾指定のない話者にも伝染する。共有しやすい普通の文末は判定しない。
    tail = text.rstrip('。！？!?…〜～♪')
    if ending and tail.endswith(('かしら'+ending, 'だぜ'+ending, 'じゃのう'+ending)):
        return '不自然な語尾'
    styles = ('だわ','かしら','ですわ','だぞ','だぜ','じゃのう','じゃろう')
    if ending and previous and not tail.endswith(ending):
        for style in styles:
            if tail.endswith(style) and previous.endswith(style) and style not in evidence:
                return '別の話者の語尾'
    for other in other_endings:
        if not other or other == ending or other in evidence or not tail.endswith(other):
            continue
        if other in ('です','ます','ですね','だよ','だね','かな','なの'):
            continue
        if not ending and other in styles:
            continue
        if other == 'わん' and re.search(r'[思言使買合違構払笑会]わん$',tail):
            continue
        return '別の話者の語尾'


def local_echo(first, reply):
    """同じ問いを語尾だけ変えた返事と、長い発言の復唱を拾う。"""
    if len(first)>=6 and reply.startswith(first) and (len(first)>=10 or len(first)>=len(reply)*.7):
        return True
    # 「って」→「ってのは」のような小さな挿入を挟んで丸ごと復唱する場合。
    if len(first)>=14 and reply.startswith(first[:4]) and first[-10:] in reply[:len(first)+3]:
        return True
    def stem(key):
        return re.sub(r'(?:なのかな|なんだろう|ですか|だよね|なの|かな|かしら|だね|だぜ|ですね|だわ|のう)$','',key)
    core = stem(first)
    answer = stem(reply)
    return ((len(core)>=5 and core==answer) or (len(answer)>=9 and core.endswith(answer))
            or (len(core)>=12 and answer.endswith(core[-12:])))


def local_speech_issue(text, today):
    # 名詞の「予定だぜ」「時計だぜ」や説明の「なるんだぜ」は残す。
    if re.search(r'(?:[るくぐむぶすつぬ]|思う|違う|言う|使う|しい|たい|ない|った|いた|した|です|ます)だぜ'
                 r'|だなぜ|知りたいなさい|[！？!?]です[。！!]?$', re.sub('『[^』]*』','',text)):
        return '不自然な語尾'
    # 「同じ月でも発売日はまだ先」は成立する。月自体が未来という明言だけを扱う。
    for match in re.finditer(r'(?<![\d年月])(?:(\d{4})\s*年\s*)?(\d{1,2})\s*月(?:って|は|なんて|まで)[、,！!？?\s…]*まだ(?:まだ)?(?:先|遠い)', text):
        year, month = match.groups()
        if year and (int(year), int(month)) <= (today.year, today.month):
            return '年月の前後関係'
        if not year and int(month) == today.month and not re.search('来年|翌年|再来年', text):
            return '年月の前後関係'


def local_speech_hint(pack, today, published):
    hint = f'\n会話する今日は{today.year}年{today.month}月{today.day}日。'
    date = re.match(r'\d{4}-\d{2}-\d{2}', str(published or ''))
    if date:
        hint += '記事の掲載日は'+date[0]+'。'
    hint += '掲載日と出来事の日は別。記事の「今日」「今週」は記事内の基準です。自分の言葉では「その日」「その週」とし、時期が曖昧なら内容に注目します。'
    if librarians.voice_style(pack)=='casual':
        hint += ' 名詞なら「楽しみだぜ」、動詞なら「気になるぜ」「驚いたな」、問いなら「どうなるんだ？」のように自然に結びます。'
    return hint


def local_turn_prompt(pack, common, title, previous, solo, excerpt=''):
    # この発言者の画像の種類だけを渡す。ファイル名・画像は送らない。
    system = f"あなたは司書の{pack['name']}。{pack.get('persona') or ''}\n{common}"
    system += '\n一人で読者に紹介します。' if solo else '\n同じ図書館で働く同僚と話しています。'
    faces = speech_faces(pack)
    quiet = article_tone(title) in QUIET
    if quiet:
        faces = [f for f in faces if f in ('idle','sadness')]
    props = {'text':{'type':'string'}}
    if len(faces)>1:
        props['face'] = {'type':'string','enum':faces}
        meaning = dict(idle='普通の会話',joy='喜びや楽しさ',surprise='意外な発見や驚き',
                       sadness='残念や心配',anger='怒り',excited='思わず飛び上がるほどの感激')
        system += '\nfaceは今の一言に表れた気持ちで選びます。候補：'+'、'.join(f+'='+meaning[f] if f in meaning else f for f in faces)
    schema = {'type':'object','properties':props,'required':list(props),'additionalProperties':False}
    topic = re.sub(r'^(?:【(?:悲報|朗報|衝撃|速報|話題|炎上)】\s*)+', '', title).strip() or title
    source = '見出しと概要' if excerpt else '見出し'
    system += ('\ntextは口に出す一言。性格は話し方に反映し、話題の中心は記事の内容です。'
               f'事実は{source}の範囲に限り、強い言い回しは自分の言葉に置き換え、未知の点は記事で確かめたいこととして話します。')
    material = topic[:180]
    if excerpt:
        system += ' 引用は資料として読み、人物の役割や数字は明記された関係だけを使います。見出しの話題を具体化する情報を概要から一つ選び、仮説は仮説として扱います。'
        material += '\nRSS概要（引用）：'+json.dumps(excerpt,ensure_ascii=False)
        if _unspecified_cast(title, excerpt):
            system += ' 出演の発表について、どんな役か知りたい気持ちや、記事で確かめたい点を話します。'
        if re.search(r'年(?:以上)?前',title):
            system += ' 「何年前」は時代を表します。年代の根拠について気になる点を話します。'
    if previous:
        cue = '直前の一言「'+previous+'」を受け、自分なら記事のどこに注目するか、別の観点から一つだけ返します。'
        if excerpt:
            cue += ' 相手が気にした点について、資料から分かることか、一緒に確かめたいことを話します。'
    else:
        cue = '記事の具体的な言葉を一つ使って、気になる点を' + ('読者に紹介します。' if solo else '同僚に話します。')
    if quiet:
        cue = ('直前の一言「'+previous+'」に心を寄せて、' if previous else '')+'見出しの出来事を受け止め、穏やかな感想を一言。'
    if librarians.voice_style(pack)=='elder':
        cue += ' 物知りなおじいさんの穏やかな標準語で話します。'
    return system+'\n見出し：'+material+'\n'+headline_cue(topic)+cue, schema


def _conversation(config, packs, titles, common, saved=None, excerpts=None, turn_models=None, published=None):
    today = datetime.now().date()
    """表示順に会話を保存する。ローカルの小型モデルには同じ話題の直前の一言だけを渡す。"""
    from difflib import SequenceMatcher
    topics = titles[:LIBRARIAN_TOP_N]
    excerpts = excerpts or ['']*len(topics)
    evidence = [t+'\n'+e if e else t for t,e in zip(topics,excerpts)]
    local = config.provider == 'lmstudio' and (
        _roleplay_model(config.models[0]) or config.models[0].startswith('qwen'))
    if not topics:
        return None
    labels = {f'article{i+1}':t for i,t in enumerate(topics)}
    if not local:
        labels.update(break1='雑談：返却された本',break2='雑談：展示する本',
                      break3='雑談：お茶休憩',break4='雑談：次の読書会')
        if len(packs)>2*len(labels):
            labels['break5']='雑談：お気に入りの栞'
        if len(packs)>2*len(labels):
            labels['break6']='雑談：閉館前の片付け'
    keys = list(labels)
    groups = conversation_groups(packs,len(keys))
    for key,group in zip(keys,groups):
        if key.startswith('break') and any('光の栞' in (p.get('persona') or '') for p in group):
            labels[key] += '（光の栞の役目は、光で照らす・本に挟まる・漂う・眺める。人間はその様子に応じる）'
    tones = [article_tone(t) for t in topics]
    used = set()
    accepted = {}
    unavailable = set()

    # 再試行時に別のモデルが応答する場合も、採用した記事ごとに記録。
    batch_model = config.models[0] if local else ''
    def request_rows(indices):
        nonlocal batch_model
        if local:
            return {}
        prompt = conversation_prompt([groups[i] for i in indices],
                                     {keys[i]:labels[keys[i]] for i in indices},
                                     common)
        raw, batch_model, err = ai.generate(config, prompt)
        if err:
            if request and ai.extra and config.provider == ai.extra.ID:
                g.dialogue_error = err
            return None
        try:
            rows = json.loads(re.sub(r'^\x60{3}[a-z]*\n?', '', raw.strip(), flags=re.M))['rounds']
        except (AttributeError, TypeError, ValueError, KeyError):
            return {}
        return rows if isinstance(rows,dict) else {}

    # 個別生成ならモデルを問わず、同じ記事の採用済みの一言目を再利用する。
    recommended = local and config.models[0] == LOCAL_DEFAULT
    endings = {p['id']:declared_ending(p) for p in packs} if local else {}
    openings = {}
    retry_hint = {}
    roles = [headline_roles(t) for t in topics] if local else []

    def rejection(text, key, p, i, turn):
        if not key:
            return '空欄・記号のみ'
        limit = 60 if local and config.models[0].startswith('qwen') else 50
        if len(text)>limit:
            return f'{limit}字超過'
        if '\n' in text:
            return '改行'
        if voice_conflict(text,packs):
            return '一人称・名前'
        if i < len(tones) and tones[i] in QUIET and re.search(
                r'お[ー〜～っ]*ほっ|[ハは]っ?[ハは]っ?[ハは]|爆笑|大笑い|笑える|めでたい|おめでとう|最高[！!]|'
                r'ワクワク|わくわく|楽しみ(?!にしていた|だった)|面白い|出資|(?:誰|だれ)が(?:寂|さび|悲)|記事に(?:は)?書いてな|[🤣😂]',text):
            return '話題への配慮'
        if local and reversed_roles(text, roles[i]):
            return '行為者と相手の逆転'
        if local and (issue := local_speech_issue(text, today)):
            return issue
        if local:
            if len(key)>=15 and key == re.sub(r'[\W_]+','',topics[i]):
                return '見出しの復唱'
            others = [endings[q['id']] for q in groups[i] if q['id'] != p['id']]
            issue = local_line_issue(text,evidence[i],endings[p['id']],others,turn[-1]['key'] if turn else '')
            if issue:
                return issue
        if mismatched_speech(text,p,topics[i] if i<len(topics) else ''):
            return '口調・設定・見出しとの不一致'
        if key in used:
            return '別の会話と重複'
        for q,x in zip(groups[i],turn):
            if SequenceMatcher(None,key,x['key']).ratio()>=.78:
                return '直前の発言と類似'
            if local:
                first = x['key'].removesuffix(endings[q['id']])
                reply = key.removesuffix(endings[p['id']])
                if text.startswith(x['text']) or local_echo(first,reply):
                    return '直前の発言と類似'
                # 引用部分だけ差し替えて、同じ質問を繰り返す場合。
                if text.startswith('『') and x['text'].startswith('『'):
                    rest = text.partition('』')[2]
                    if len(rest)>=7 and rest == x['text'].partition('』')[2]:
                        return '直前の発言と類似'
        if local and re.search(r'[：「」()（）]',text):
            return '括弧・コロン'
        if local and excerpts[i] and _unspecified_cast(topics[i],excerpts[i]):
            if re.search(r'主演|主役|[一-龥ァ-ヶー]役|を演じ',text) and not re.search(r'どんな役|何役|誰を演じ',text):
                return '資料にない配役'
        if local and any(n not in evidence[i] for n in re.findall(r'\d+',text)):
            return '見出し・概要にない数字' if excerpts[i] else '見出しにない数字'

    def read_turn(i, row, attempt):
        group = groups[i]
        # 個人名、記事、生成文、接続先のエラー本文は記録しない。
        def reject(reason):
            if local:
                applog.line(f'[local-dialogue] 記事={i+1} 司書={packs.index(p)+1} 発言={j+1} 試行={attempt+1} 不採用={reason}')

        if not local and not isinstance(row,dict):
            return None
        turn = []
        for j,p in enumerate(group):
            if local:
                if j == 0 and i in openings and openings[i]['key'] not in used:
                    turn.append(openings[i])
                    continue
                ai.report_progress('batches',i*len(group)+j,len(topics)*len(group))
                hint = local_speech_hint(p, today, published[i] if published else '')
                if roles[i]:
                    actor, target, verb = roles[i]
                    hint += f' 見出しの関係：{verb}する側＝{actor}、受ける側＝{target}。'
                face = None
                previous = turn[-1]['text'] if turn else ''
                if previous and attempt:
                    # 再試行の入力だけ口癖を外す。表示・保存する元の一言はそのまま。
                    tag = endings[group[j-1]['id']]
                    if tag and local_line_issue(previous,evidence[i],endings[p['id']],[tag]) == '別の話者の語尾':
                        previous = re.sub(re.escape(tag)+r'(?=[。！？!?…〜～♪]*$)','',previous)
                if config.models[0].startswith('qwen'):
                    topic, excerpt = topics[i], excerpts[i]
                    # 長い引用を繰り返す場合は、再試行だけ行為と相手に絞る。
                    if attempt and roles[i] and topic.endswith('」') and verb+'「' in topic:
                        topic, excerpt = topic.split(verb+'「',1)[0]+verb, ''
                    prompt,schema = local_turn_prompt(p,common+hint,topic,previous,len(group)==1,excerpt)
                    if attempt:
                        prompt += ' 短い一文で。' if attempt==1 else ' 自然な20字ほどの一言で。'
                    raw, _, err = ai.generate(config, prompt + retry_hint.get((i,j),''), schema=schema)
                    if err:
                        unavailable.add(i)
                        return reject('生成エラー')
                    try:
                        reply = json.loads(raw)
                        raw = reply['text']
                        face = reply.get('face')
                    except (ValueError,TypeError,KeyError):
                        return reject('JSON形式・本文欄')
                    if not isinstance(raw,str):
                        return reject('本文が文字列以外')
                else:
                    system = f"あなたは司書の{p['name']}。{p.get('persona') or ''}\n{common}\n同じ図書館で働く同僚の司書との会話です。一言の本文だけを書きます。"
                    cue = ('直前の一言「'+previous+'」を受けて、相手に自分らしく自然な返事を。'
                           if turn else '見出しの言葉を一つ使って、気になる点を相手に問いかけて。')
                    if len(group)==1:
                        system = f"あなたは司書の{p['name']}。{p.get('persona') or ''}\n{common}\n一人で読者に記事を紹介します。一言の本文だけを書きます。"
                        cue = '見出しの言葉を一つ使って、気になることを自然に一言。'
                    if tones[i] in QUIET:
                        cue = ('直前の一言「'+previous+'」を受けて、' if previous else '')+'見出しの出来事に寄り添う一言を。'
                    question = '見出し：'+topics[i][:180]+'\n'+headline_cue(topics[i])+cue
                    raw, _, err = ai.generate(config, question, dialogue_system=system+hint+retry_hint.get((i,j),''))
                if err:
                    unavailable.add(i)
                    return reject('生成エラー')
                if not isinstance(raw,str) or not raw:
                    return reject('本文なし')
                raw = clean_local_line(raw,evidence[i],endings[p['id']])
                if config.models[0].startswith('qwen'):
                    text = _qwen_speech(raw, evidence[i])
                    quoted = re.findall('『([^『』]+)』',text)
                    if (re.search('[「」]',text) or text.count('『') != len(quoted) or text.count('』') != len(quoted)
                            or any(w not in evidence[i] for w in quoted)):
                        retry_hint[i,j] = ' 引用を離れて、かぎ括弧のない自分の言葉だけで話します。'
                        return reject('未確認の引用・括弧')
                    item = text if turn else _roleplay_line(text,p['name'],evidence[i],qwen=True)
                    if item.count('『') != item.count('』'):
                        return reject('引用の途中で切断')
                    if text and not item:
                        return reject('冒頭文と見出しの照合・整形')
                else:
                    item = raw.strip().strip('「」') if turn else _roleplay_line(raw,p['name'],topics[i])
            else:
                item = row.get(p['id'])
            line = item.get('text') if isinstance(item,dict) else item
            text = clean_html(line).strip() if isinstance(line,str) else ''
            # 生成時に句読点の後へ混入する単独の小文字トークンを除く。
            text = re.sub(r'([。！？!?])\s*([a-z]{3,})$',
                          lambda m:m[0] if local and m[2] in evidence[i] else m[1],text)
            if librarians.voice_style(p)=='casual':
                text = re.sub(r'んだぜ[？?]','んだ？',text)
            key = re.sub(r'[\W_]+','',text)
            if not local and text == p['name']+('の感想' if j==0 else 'の返事と新しい視点'):
                break
            reason = rejection(text,key,p,i,turn)
            if reason:
                if reason in ('直前の発言と類似','見出しの復唱'):
                    retry_hint[i,j] = ' 相手の問いに、記事から分かることか新しい着眼点を一つ返します。'
                elif reason == '話題への配慮':
                    retry_hint[i,j] = ' 落ち着いた声で、関係する人への思いやりを短い感想にします。'
                elif reason == '記事にない外国語':
                    retry_hint[i,j] = ' 記事中の固有名詞はそのまま、ほかは自然な日本語で話します。'
                elif reason == '別の話者の語尾':
                    own = endings[p['id']]
                    retry_hint[i,j] = (f' 自分の口調で、文末に「{own}」を自然につなげます。'
                                       if own else ' 自分の性格に合う自然な言葉で返します。')
                elif reason == '行為者と相手の逆転':
                    retry_hint[i,j] = ' 今回は行為を受けた側の今後の対応について質問します。'
                elif reason == '不自然な語尾':
                    retry_hint[i,j] = ' 今回は短い疑問形に言い換えます。'
                elif reason == '年月の前後関係':
                    retry_hint[i,j] = ' 今回は時期の話を離れて内容を一つ取り上げます。'
                return reject(reason)
            entry = dict(text=text,key=key)
            if local and face in speech_faces(p):
                entry['face'] = face
            if isinstance(item,dict) and isinstance(item.get('face'),str) and item['face'] in p.get('faces',{}):
                entry['face'] = item['face']
            turn.append(entry)
            if local and j == 0:
                openings[i] = entry
        if len(turn)==len(group):
            used.update(x.pop('key') for x in turn)
            return turn

    # 生成済みの会話は維持。通信失敗は再試行しない。
    by_id = {p['id']:p for p in packs}
    for i, (order, lines) in (saved or {}).items():
        if i < len(keys) and len(order) == len(lines) and all(k in by_id for k in order):
            groups[i] = [by_id[k] for k in order]
            accepted[i] = lines
            used.update(re.sub(r'[\W_]+','',line['text']) for line in lines)
    pending = [i for i in range(len(keys)) if i not in accepted]
    if all(i in accepted for i in range(len(topics))):
        pending = []  # 幕間の不足だけで追加のAI呼び出しをしない
    for attempt in range(3 if recommended else 2):
        if not pending:
            break
        rows = request_rows(pending)
        if rows is None:  # 認証・通信・利用制限など。サービスに連続送信しない。
            break
        for i in pending:
            turn = read_turn(i,rows.get(keys[i]),attempt)
            if turn:
                accepted[i] = turn
                if turn_models is not None and i < len(topics):
                    turn_models[i] = batch_model
        pending = [i for i in range(len(topics)) if i not in accepted and i not in unavailable]
        if not pending:
            break
    if local:
        missing = ','.join(str(i+1) for i in range(len(topics)) if i not in accepted)
        applog.line(f'[local-dialogue] 記事数={len(topics)} 会話未成立={missing or "なし"}')
    if not accepted:
        return None
    quiet = {i for i,t in enumerate(tones) if t in QUIET}
    if not unavailable:
        refine_local_faces(config, accepted, groups, set(saved or {}) | quiet, len(topics))
    for i in quiet.intersection(accepted):
        for p,line in zip(groups[i],accepted[i]):
            sad = 'sadness' in speech_faces(p) and (tones[i]=='loss' or line.get('face')=='sadness'
                    or re.search(r'寂し|さびし|悲し|心配|残念|惜し',line['text']))
            line['face'] = 'sadness' if sad else 'idle'
    indices = sorted(accepted)
    return dict(cast=[p['id'] for p in packs],rounds=[accepted[i] for i in indices],
                orders=[[p['id'] for p in groups[i]] for i in indices],
                subjects=[topics[i] if i<len(topics) else '' for i in indices],
                slots=[i if i<len(topics) else -1 for i in indices])



def dialogue_prompt(packs, titles, common):
    labels = {f'article{i+1}':t for i,t in enumerate(titles)}
    return conversation_prompt(conversation_groups(packs,len(labels)),labels,common)


def mismatched_speech(text, speaker, headline):
    """明白な混線や断定だけを検出。曖昧な語尾は強制しない。"""
    style = librarians.voice_style(speaker)
    if re.search(r'(?:する|した|いる|ない|です|ます)だぜ|だぜだぜ|ですじゃ|なののか|かだな[。！]?$',text):
        return True
    if style and any(other!=style and re.search(pattern,text) for other,pattern in (
        ('casual',r'だぜ|だぞっ'),('elder',r'じゃろう|じゃのう|じゃよ|じゃな[。！？]|のう[。！？]'),
        ('dry',r'だわ[。！？]|かしら[。！？]'),('polite',r'ですね[！。]|ましょう[！。]'))):
        return True
    if '光の栞' in (speaker.get('persona') or '') and re.search(
            r'(飲もう|飲みたい|飲んでみよう|飲むとし|飲んだぞ|いただこう|いただきま|頂きま|食べよう|食べたい|おかわりを頼)',text):
        return True
    if '対象へ' in headline and re.search(r'対象にな(?:るん|った|ります)|規制が決ま|規制されるなんて|規制されるのね',text):
        return True
    if headline_uncertainty(headline) and '流出' in headline:
        if '消し忘れ' in text and '消し忘れ' not in headline:
            return True
        if '流出' in text and not re.search(r'流出(?:の)?(?:か[？?、。]|したか|していたか|したのか[？?]|疑い|可能性|おそれ|恐れ|の有無|が心配|だとしたら|したとしたら)',text):
            return True
    return False


def voice_conflict(text, packs):
    # 「私立」のような単語の単純な部分一致を避け、明示的な話者の取り違えを拾う。
    if re.search(r'(?:^|[。！？、…\s「]|[るくてばう])(?:俺|私|僕|わたし|あたし|ぼく|おれ)(?:たち|達|ら)?(?:[はがものにとを、。]|だ[よねぜ]|です|$)',text):
        return True
    return any(re.search(r'(?:^|[。！？、…\s「])'+re.escape(p['name'])+r'(?:さん|ちゃん|くん)?(?:[、,:：！!？?「]|です[。！!]|だぜ[。！!])',text)
               for p in packs if p.get('name'))


def prompt_info():
    # 実際と同じ組み立てを使う。設定取得では実記事・キー・会話履歴を使わない。
    title, body = '〈見出し〉', '〈本文〉'
    person = {'id':'speaker','name':'〈司書名〉','persona':'〈性格・話し方〉'}
    hint = '〈編集欄〉'
    common = voice_prompt(hint,'〈共通補足〉')
    return dict(
        local_summary=LOCAL_BRIEF, conversation=CONVERSATION_RULE, voice=VOICE_RULE, facts=SUMMARY_FACTS,
        summary=summary_prompt(title,body,hint),
        short=local_summary_prompt(title,body)[1],
        discussion=local_summary_prompt(title,'〈投稿〉',True)[1],
        title=title_prompt([dict(id=0,title=title)],hint),
        translation=body_prompt(title,body,hint),
        librarian=score_prompt([dict(id=0,title=title,source='〈配信元〉')],hint),
        local_librarian=score_prompt([dict(id=0,title=title,source='〈配信元〉')],hint,True),
        dialogue=dialogue_prompt([person],[title],common),
        qwen=local_turn_prompt(dict(person,faces={'joy':'','surprise':''}),common,title,'',False,'〈RSS概要がある場合のみ〉')[0],
        rp=rp_voice(person,common)+'\n'+RP_TOPIC+'「'+title+'」',
        plamo=ai.translation_messages('plamo',body), hy=ai.translation_messages('hy',body))


def generate_librarian_dialogue(recs, config, packs=None, saved=None, turn_models=None):
    """人数にかかわらず記事番号・話者・発言を一緒に保存する。"""
    packs = shown_librarians() if packs is None else packs
    if not packs:
        return None
    titles = [(r.get('title') or '').strip() or '無題' for r in (recs or [])[:LIBRARIAN_TOP_N]]
    custom = (load_settings().get('librarian_prompt') or '').strip()
    excerpts = None
    if config.provider=='lmstudio' and config.models[0].startswith('qwen'):
        excerpts = [dialogue_excerpt(r) for r in recs[:LIBRARIAN_TOP_N]]
    return _conversation(config, packs, titles, voice_prompt(config.hint, custom), saved, excerpts, turn_models,
                         published=[r.get('date') for r in (recs or [])[:len(titles)]])


@app.get('/librarian-guide')
def librarian_guide():
    return send_from_directory(TEMPLATE_DIR, 'librarian-guide.html')


@app.post('/api/librarians/folder')
def open_librarian_folder():
    if request.remote_addr not in ('127.0.0.1', '::1') or not hasattr(os, 'startfile'):
        return '', 403
    folder = librarians.packs_dir(BASE_DIR)
    if librarians.linked(folder):
        return '', 403
    try:
        os.makedirs(folder, exist_ok=True)
        os.startfile(folder)
    except OSError:
        return '', 500
    return '', 204


@app.route('/api/librarians', methods=['GET'])
def get_librarians():
    """置いてある司書パック（0人なら空の配列）"""
    s = load_settings()
    speakers = shown_librarians(s)
    if request.args.get('all'):   # 設定画面用：表示OFFの子も含めて全員
        hidden = set(s.get('librarian_hidden') or [])
        packs = [{**librarians.public_info(p), 'visible': p['id'] not in hidden,
                  'default_color':p['default_color'], 'custom_color':p.get('custom_color',False)}
                 for p in current_librarians()]
    else:
        packs = [librarians.public_info(p) for p in speakers]
    return jsonify({'librarians': packs, 'searching': librarian_searching(s),
                    'voice_revision':dialogue_signature(speakers,s),
                    'pairs':[[p['id'] for p in pair] for pair in conversation_groups(speakers,11)],
                    'layout':s.get('librarian_layout','auto'), 'compact':s.get('librarian_compact') is True,
                    'pick': 'daily' if s.get('librarian_pick') == 'daily' else 'all'})

@app.route('/librarian-img/<pack_id>')
@app.route('/librarian-img/<pack_id>/<face>')
def librarian_image(pack_id, face=''):
    found = librarians.image_file(BASE_DIR, pack_id, face)
    if not found:
        return Response('not found', 404)
    folder, filename, mime = found
    # 司書画面・設定画面の縮小表示。元画像やアニメは書き換えない。
    size = request.args.get('preview', type=int)
    if Image and size in (56,112,180,360,1024) and mime != 'image/gif':
        try:
            with Image.open(os.path.join(folder,filename)) as original:
                if not getattr(original,'is_animated',False) and original.width * original.height <= 32000000:
                    # 正方形へ切り抜く場合は短辺の解像度を確保する。全体表示は長辺基準。
                    if request.args.get('fit')=='cover':
                        long,short=max(original.size),min(original.size)
                        size=min(1024,(size*long+short-1)//short)
                    if max(original.size)<=size and mime in ('image/jpeg','image/png','image/webp'):
                        return send_from_directory(folder, filename, mimetype=mime, conditional=True, max_age=300)
                    original.thumbnail((size,size), Image.Resampling.LANCZOS)
                    photo = ImageOps.exif_transpose(original).convert('RGBA')
                    buf = io.BytesIO()
                    photo.save(buf,format='PNG')
                    response = Response(buf.getvalue(), mimetype='image/png')
                    response.cache_control.private = True
                    response.cache_control.max_age = 300
                    return response
        except (OSError,ValueError,Image.DecompressionBombError):
            pass
    return send_from_directory(folder, filename, mimetype=mime, conditional=True, max_age=3600)

_recommend_lock = threading.Lock()


def _pick_key(article):
    values = [article.get(k, '') for k in ('link','title','source')]
    values.append(article.get('full_summary') or article.get('summary') or '')
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


@app.route('/api/librarian/recommend', methods=['POST'])
def librarian_recommend():
    if not _recommend_lock.acquire(blocking=False):
        return jsonify(success=False, error='別の画面で司書が作業中です。少し待ってからお試しください。')
    try:
        return _recommend()
    finally:
        _recommend_lock.release()


def _recommend():
    """選択したAIで今日の記事をスコアリングして推薦リストを返す"""
    settings = load_settings()
    config = ai_config(settings, 'librarian_model')
    if not config:
        return jsonify(success=False, error=AI_SETUP)

    body = request.get_json(silent=True) or {}
    redo = body.get('action') == 'dialogue'
    now = datetime.now()
    previous = load_librarian_cache()
    if not isinstance(previous, dict) or previous.get('date') != now.date().isoformat():
        previous = {}
    memory = previous.get('_memory', {})
    articles = get_todays_articles()
    if not articles:
        return jsonify(success=False, error='過去24時間の記事が見つかりません。先にフィードを更新してください。')
    candidates = articles[:LIBRARIAN_CANDIDATE_LIMIT]
    keys = [_pick_key(a) for a in candidates]
    revision = settings.get('ai_revision', '')
    score_signature = [revision, config.provider, list(config.models), config.hint]
    records = memory.get('articles', {})
    entries = {k:records.get(k, {}) for k in keys}
    if redo:
        # 60件は新規選定の上限。再生成は表示中の最大5件だけ、現在も対象か照合する。
        missing_keys = {_pick_key(r) for r in previous.get('recommendations', [])} - entries.keys()
        for article in articles[LIBRARIAN_CANDIDATE_LIMIT:]:
            if not missing_keys:
                break
            key = _pick_key(article)
            if key in missing_keys:
                entries[key] = records.get(key, {})
                missing_keys.remove(key)
    for rec in previous.get('recommendations', []):
        if _pick_key(rec) in entries:
            entries[_pick_key(rec)].setdefault('seen', 1)
    model = previous.get('model')
    pick_models = previous.get('pick_models', [model] if model else [])
    if redo:
        recs = previous.get('recommendations', [])
        if (not recs or body.get('links') != [r['link'] for r in recs]
                or not all(_pick_key(r) in entries for r in recs)
                or previous.get('ai_revision','') != revision):
            return jsonify(success=False, error='おすすめが変わりました。司書を開き直してください。')
        scored = previous.get('scored_count', len(recs))
    else:
        if memory.get('scorer') != score_signature:
            for entry in entries.values():
                entry.pop('score', None)
        missing = [i for i,k in enumerate(keys) if 'score' not in entries[k]]
        if missing:
            fresh, model, err = score_articles_with_ai([candidates[i] for i in missing], config)
            if err:
                return jsonify(success=False, error=err)
            for i, score in fresh.items():
                entries[keys[missing[i]]].update(score=score, score_model=model)
        scores = {i:entries[k]['score'] for i,k in enumerate(keys) if 'score' in entries[k]}
        seen = {i:entries[k].get('seen', 0) for i,k in enumerate(keys)}
        picked = pick_articles(candidates, scores, seen)
        for i in picked:
            entries[keys[i]]['seen'] = max(seen.values()) + 1
        recs = build_recommendations(candidates, picked, scores)
        scored = len(scores)
        memory['scorer'] = score_signature
        pick_models = list(dict.fromkeys(entries[keys[i]].get('score_model', previous.get('model')) for i in picked))

    dialogue_config = ai_config(settings, 'dialogue_model')
    speakers = shown_librarians(settings)
    voice = dialogue_signature(speakers, settings)
    dialogue = {}
    speech_models = []
    if dialogue_config and speakers:
        signature = [revision, voice, dialogue_config.provider, list(dialogue_config.models),
                     RP_DIALOGUE_VERSION, QWEN_DIALOGUE_VERSION]
        if memory.get('voice') != signature:
            for entry in entries.values():
                entry.pop('turn', None)
            memory.update(voice=signature, breaks=[])
        rows = [entries[_pick_key(r)] for r in recs]
        saved = {} if redo else {i:e['turn'] for i,e in enumerate(rows) if 'turn' in e}
        saved.update({len(rows)+i:b for i,b in enumerate(memory['breaks']) if b})
        ai.report_progress('dialogue')
        turn_models = {i:rows[i].get('turn_model') for i in saved if i < len(rows)}
        dialogue = generate_librarian_dialogue(recs, dialogue_config, speakers, saved, turn_models) or {}
        slots = dialogue.get('slots', [])
        if redo and not set(range(len(rows))).issubset(slots):
            return jsonify(success=False, error=g.get('dialogue_error') or 'セリフを作り直せなかったため、元の会話を残しました。')
        breaks = []
        for slot, order, lines in zip(slots, dialogue.get('orders', []), dialogue.get('rounds', [])):
            if slot < 0:
                breaks.append([order, lines])
            else:
                rows[slot].update(turn=[order, lines], turn_model=turn_models.get(slot))
                if turn_models.get(slot) not in speech_models:
                    speech_models.append(turn_models.get(slot))
        memory['breaks'] = breaks
    elif redo:
        return jsonify(success=False, error='司書の表示とセリフ用のAI設定を確認してください。')
    memory['articles'] = entries
    cache = {
        'date': now.strftime('%Y-%m-%d'),
        'generated_at': now.strftime('%H:%M'),
        'ai_revision': settings.get('ai_revision', ''),
        'ai_provider': config.provider,
        'librarian_route': feature_model(settings, 'librarian_model'),
        'total_articles': len(articles),
        'candidate_count': min(len(articles), LIBRARIAN_CANDIDATE_LIMIT),
        'scored_count': scored,
        'recommendations': recs,
        'dialogue': dialogue or {},
        'pick_models': pick_models,
        'speech_models': speech_models,
        'voice_revision': voice,
        'dialogue_version': RP_DIALOGUE_VERSION if dialogue_config and _roleplay_model(dialogue_config.models[0]) else QWEN_DIALOGUE_VERSION,
        'dialogue_model': feature_model(settings, 'dialogue_model'),
        'dialogue_provider': dialogue_config.provider if dialogue_config else '',
        'model': model or '',
    }
    save_librarian_cache(dict(cache, _memory=memory))
    # 通信エラーは今回だけ表示。保存した記事の次回表示には持ち越さない。
    if g.get('dialogue_error'):
        cache['dialogue_error'] = g.dialogue_error
    return librarian_response(cache)


def librarian_response(data):
    # 生成失敗時と古い会話の失効時にも、明るい定型文で穴埋めしない。
    for rec in data.get('recommendations', []):
        if article_tone(rec.get('title') or '') in QUIET:
            rec['quiet'] = True
    return jsonify(success=True, **data)

@app.route('/api/librarian/cache', methods=['GET'])
def librarian_get_cache():
    """保存したPCと同じローカル日付で判定する。スマホの時差にも依存しない。"""
    data = load_librarian_cache()
    today = datetime.now().date().isoformat()
    if not isinstance(data, dict) or data.get('date') != today:
        return jsonify(success=False)
    settings = load_settings()
    data = dict(data)
    data.pop('_memory', None)
    # 購読解除・記事の訂正後に、以前の候補を再び表示しない。
    picks = data.get('recommendations', [])
    if picks:
        eligible = {_pick_key(a) for a in get_todays_articles()}
        if any(_pick_key(r) not in eligible for r in picks if r.get('link')):
            return jsonify(success=False)
    override = feature_model(settings, 'librarian_model')
    provider = route_provider(settings, override)
    if data.get('ai_revision','') != settings.get('ai_revision',''):
        return jsonify(success=False)
    if data.get('librarian_route', '' if override.startswith('@') and '/' in override else override) != override:
        return jsonify(success=False)
    if data.get('ai_provider', ai.extra.ID if ai.extra else 'ollama') != provider:
        return jsonify(success=False)
    if provider == 'lmstudio' and data.get('model') != (override if override and not override.startswith('@') else settings.get('lmstudio_model')):
        return jsonify(success=False)
    if data.get('dialogue') and data.get('voice_revision')!=dialogue_signature(shown_librarians(settings),settings):
        data = dict(data,dialogue={})
    speaker = feature_model(settings, 'dialogue_model')
    speaker_provider = route_provider(settings, speaker)
    if data.get('dialogue_model', override or '') != speaker or data.get('dialogue_provider', provider) != speaker_provider:
        data = dict(data, dialogue={})
    rp = speaker_provider == 'lmstudio' and _roleplay_model(speaker if speaker and not speaker.startswith('@') else settings.get('lmstudio_model'))
    if (provider == 'lmstudio' and data.get('model') == ai.QWEN) or rp:
        if data.get('dialogue_version') != (RP_DIALOGUE_VERSION if rp else QWEN_DIALOGUE_VERSION):
            # 古い混線したセリフは再生しない。推薦リストは再計算せずに残す。
            data = dict(data, dialogue={})
    # 旧版も最新60件が対象。実際に点数が返った件数は旧版には残っていない。
    if 'candidate_count' not in data:
        total = data.get('total_articles', 0)
        if type(total) is not int or total < 0:
            return jsonify(success=False)
        data = dict(data, candidate_count=min(total, 60))
    return librarian_response(data)

@app.route('/api/feeds/save', methods=['POST'])
def save_feeds_route():
    data = request.get_json(silent=True) or {}
    ok, error = validate_feeds_config(data)
    if not ok:
        return jsonify({'success': False, 'error': error}), 400
    with _feeds_lock:
        current = load_feeds()
        if FEEDS_FILE in _blocked_files:
            return jsonify(success=False, error='購読一覧を読み込めないため、元のファイルと控えを保護しています。'), 503
        if request.headers.get('If-Match') != _feed_tag(current):
            return jsonify(success=False, error='購読一覧が更新されています。最新の一覧を読み直してから、変更をやり直してください。'), 409
        try:
            save_feeds(data, current)
        except OSError:
            return jsonify(success=False, error='購読一覧または控えを保存できません。空き容量と書き込み権限を確認してください。'), 503
        return jsonify(success=True), 200, {'ETag': _feed_tag(data)}

def lan_enabled(s=None):
    """スマホ/LANから使えるようにするか（2026-12-10〜。初期はオフ）。
    まだ選んだことが無い人は、パスワードを設定済みなら今まで通りオン（使っていた人の動きを変えない）。"""
    s = s if s is not None else load_settings()
    if 'lan_enabled' in s:
        return bool(s['lan_enabled'])
    return bool(s.get('wifi_password'))

# ─── よそのサイトからの持ち込みを断る（2026-12-18 公開前の点検）────────────
# PC の中からのアクセスはパスワード無しで通すので、悪いサイトがブラウザ経由で
# 栞を動かせないようにする。
#  1) DNS リバインディング：PC の中から来たのに、宛先の名前が自分でない → 断る
#  2) よそのページからの操作：ブラウザが付ける「どこから来たか」の印で断る
_LOCAL_HOST_NAMES = ('127.0.0.1', 'localhost', '[::1]')
_AUTH_BACKOFF_MAX_ENTRIES = 1024
_auth_failures = {}
_auth_failures_lock = threading.Lock()

def _host_name_only(host):
    host = (host or '').strip().lower()
    if host.startswith('['):
        return host[:host.find(']') + 1] if ']' in host else host
    return host.rsplit(':', 1)[0] if host.count(':') == 1 else host

@app.before_request
def block_cross_site():
    if request.remote_addr in ('127.0.0.1', '::1'):
        if _host_name_only(request.host) not in _LOCAL_HOST_NAMES:
            applog.line(f'[safety] blocked host: {request.host!r}')
            return Response('Forbidden', 403)
    site = request.headers.get('Sec-Fetch-Site')
    if site and site not in ('same-origin', 'none'):
        applog.line(f'[safety] blocked cross-site {request.method} {request.path} ({site})')
        return Response('Forbidden', 403)
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        origin = request.headers.get('Origin')
        if origin is not None and urlparse(origin).netloc.lower() != (request.host or '').lower():
            applog.line(f'[safety] blocked origin {_log_url(origin)!r} for {request.method} {request.path}')
            return Response('Forbidden', 403)
    return None

@app.before_request
def check_wifi_auth():
    """ローカルホスト以外からのアクセスにはBasic認証を要求（LANをオンにした時だけ受け付ける）"""
    if request.remote_addr in ('127.0.0.1', '::1'):
        return None  # PC本体からのアクセス（pywebview）は認証不要
    s = load_settings()
    if not lan_enabled(s):
        return Response('LAN access is off', 403)
    # ホーム画面のアイコンはブラウザがログイン情報なしで取りに来る。固定の公開素材だけ。
    if request.method in ('GET', 'HEAD') and request.endpoint == 'static' and request.path in (
            '/static/shiori.png', '/static/shiori.webmanifest'):
        return None
    # 認証を切る選択肢は廃止（2026-12-10）。LANをオンにしたら必ずパスワードを求める
    auth = request.authorization
    expected = s.get('wifi_password', '')
    if not expected:
        # パスワード未設定のままWi-Fi公開をオンにした場合はアクセス拒否
        return Response(
            '栞のWi-Fiパスワードが設定されていません。設定画面でパスワードを登録してください。',
            401,
            {'WWW-Authenticate': 'Basic realm="Shiori RSS Reader"'}  # HTTPヘッダーは非ASCII不可（日本語だとヘッダー送信自体が失敗し認証ダイアログが出ない）
        )
    username = s.get('wifi_username') or 'shiori'
    # 比べる時間で中身が推測されないよう compare_digest を使う
    import hmac
    if not auth:
        # Basic認証の最初の401（ブラウザがログイン欄を出すための通信）は失敗に数えない。
        return Response(
            '認証が必要です',
            401,
            {'WWW-Authenticate': 'Basic realm="Shiori RSS Reader"'}  # HTTPヘッダーは非ASCII不可（日本語だとヘッダー送信自体が失敗し認証ダイアログが出ない）
        )
    ok = (hmac.compare_digest((auth.username or '').encode(), username.encode())
          and hmac.compare_digest((auth.password or '').encode(), expected.encode()))
    client_ip = request.remote_addr or '<unknown>'
    now = time.time()
    with _auth_failures_lock:
        record = _auth_failures.get(client_ip, {'count': 0, 'blocked_until': 0, 'updated': now})
        if record['blocked_until'] > now:
            # 待ち時間の間は、正しいパスワードでも通さない（通すと総当たりが待たずに続けられる）
            retry_after = max(1, int(record['blocked_until'] - now + 0.999))
        elif ok:
            _auth_failures.pop(client_ip, None)
            return None
        else:
            record['count'] += 1
            record['updated'] = now
            retry_after = 0
            if record['count'] >= 5:
                retry_after = min(30 * (2 ** (record['count'] - 5)), 5 * 60)
                record['blocked_until'] = now + retry_after
            _auth_failures[client_ip] = record
        if len(_auth_failures) > _AUTH_BACKOFF_MAX_ENTRIES:
            oldest = sorted(_auth_failures, key=lambda key: _auth_failures[key].get('updated', 0))
            for key in oldest:
                if key != client_ip:
                    _auth_failures.pop(key, None)
                    break
    if retry_after:
        return Response('しばらく待ってから試してください', 429, {'Retry-After': str(retry_after)})
    return Response(
        '認証が必要です',
        401,
        {'WWW-Authenticate': 'Basic realm="Shiori RSS Reader"'}
    )

_LAN_LISTENING = False  # この起動でLANに公開しているか（設定を変えても再起動までは変わらない）

def run_flask():
    """Flaskをバックグラウンドスレッドで起動。LANオンの時だけWi-Fi内に公開、オフならこのPCだけ。
    切り替えは次の起動から（待ち受け先は起動時にしか変えられない）。"""
    global _LAN_LISTENING
    host = '0.0.0.0' if lan_enabled() else '127.0.0.1'
    _LAN_LISTENING = host == '0.0.0.0'
    applog.line(f'[startup] listen host={host}')
    app.run(host=host, port=5959, debug=False, use_reloader=False, threaded=True)


@app.after_request
def log_server_error(response):
    if response.status_code >= 500:
        route = request.url_rule.rule if request.url_rule else '<unknown>'
        applog.line(f'[http-error] {request.method} {route} status={response.status_code}')
    return response


def memory_log_counters():
    with _history_lock:
        history = _history_cache or {}
        return f'history_feeds={len(history)} history_articles={sum(map(len, history.values()))}'

def check_single_instance():
    """多重起動チェック（2026-12-08 強化）。
    前はポート5959を借りてみるだけだったので、すばやく2回開くと両方とも「空いている」と判断して2つ起動した
    （ポートを実際に使い始めるのは feeds.json 等を読んだ後のため）。
    → Windows の名前付きミューテックスを起動直後に取る。2つ目は取れないので即やめる。
      開発版（python app.py）と exe も同じ名前なので、どちらか一方しか起動しない。
    ポートの確認は念のため残す（Windows以外・ミューテックスが使えない時の保険）。
    ミューテックスはログより先に取る必要があるので、ファイル先頭で取ってある（_another_instance）。"""
    if _another_instance:
        return False
    # 既に誰かが5959で待ち受けていれば起動中
    try:
        with socket.create_connection(('127.0.0.1', 5959), timeout=0.5):
            return False
    except OSError:
        pass
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(('127.0.0.1', 5959))
        sock.close()
        return True   # 起動OK
    except OSError:
        return False  # 起動中

if __name__ == '__main__':
    # 多重起動防止
    if not check_single_instance():
        applog.line('[startup] another Shiori is already running -> exit')
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                None,
                '栞はすでに起動しています。\nタスクバーをご確認ください。',
                '栞 — RSS Reader',
                0x40  # MB_ICONINFORMATION
            )
        except Exception:
            pass
        sys.exit(0)

    # 控えがない旧環境だけ補う。起動だけで前回の控えを置換しない。
    initial_feeds = load_feeds()
    if FEEDS_FILE not in _blocked_files and os.path.isfile(FEEDS_FILE) and not os.path.lexists(FEEDS_BACKUP_FILE):
        try:
            _atomic_json_dump(FEEDS_BACKUP_FILE, initial_feeds, indent=2)
        except OSError as exc:
            applog.line(f'[feeds] startup backup failed: {type(exc).__name__}')
    _startup_settings = load_settings()
    if ai.extra:
        applog.line('[startup] ' + applog.secret_state(ai.extra.KEY, _startup_settings.get(ai.extra.KEY)))
    applog.line('[startup] ' + applog.secret_state('wifi_password', _startup_settings.get('wifi_password')))
    # 各キャッシュをプリロード
    load_history()
    load_read()
    applog.start_memory_logging(memory_log_counters)
    # バックグラウンドフラッシュスレッド
    threading.Thread(target=_history_flush_loop, daemon=True).start()
    # 今あるお気に入りのサムネを別に取っておく（数秒後から1枚ずつ。失敗は次の起動でまた試す）
    fav_thumbs.start_backfill(lambda: _locked_load_bookmarks(), lambda link: load_thumb_cache().get(link, ''))
    # 終了時に確実にフラッシュ
    import atexit
    atexit.register(flush_history)
    atexit.register(flush_thumb_cache)
    atexit.register(polite.flush)   # ETag と robots.txt の覚え書きも保存する

    # pywebview が使えるなら専用ウィンドウで起動（Chromeから独立）
    try:
        import webview
        # Flaskをバックグラウンドで起動
        flask_thread = threading.Thread(target=run_flask, daemon=True)
        flask_thread.start()
        # Flask が受け付け始めるまで待つ（最長3秒。決め打ちの1秒待ちより早く開ける）
        import socket
        for _ in range(60):
            try:
                socket.create_connection(('127.0.0.1', 5959), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        # ネイティブウィンドウを作成（閉じたらプロセスも終了）
        window = webview.create_window(
            'Shiori',
            'http://127.0.0.1:5959',
            width=1280,
            height=820,
            background_color='#0F0E0C',
            min_size=(390, 500),
            hidden=True,  # 保存位置に移してから restore_and_show で表示
        )
        # ウィンドウを閉じたら確実にプロセスごと終了（ポート5959を握ったまま残るのを防ぐ）
        def _on_closed():
            _flush_background()
            os._exit(0)   # デーモンスレッドやソケットごと即終了
        try:
            window.events.closing += window_state.save_window   # 閉じる直前に大きさ・位置を保存
        except Exception as error:
            applog.failure('window-closing', error)
        try:
            window.events.closed += _on_closed
        except Exception as error:
            applog.failure('window-closed', error)
        # localStorage を永続化するためのデータ保存先（exeと同じフォルダ）
        storage_path = os.path.join(DATA_DIR, '.shiori_data')
        os.makedirs(storage_path, exist_ok=True)
        webview.start(lambda: window_state.restore_and_show(window, 'Shiori'), storage_path=storage_path)
        # webview.start() が返ってきた（ウィンドウが閉じた）場合も保存して強制終了
        _flush_background()
        os._exit(0)
    except ImportError:
        # pywebview がない場合は従来通りブラウザで開く
        threading.Thread(target=lambda: (time.sleep(1.2), webbrowser.open('http://127.0.0.1:5959')), daemon=True).start()
        app.run(port=5959, debug=False, use_reloader=False)
