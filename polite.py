"""栞の「礼儀作法」まとめ（polite.py）

外のサイトへ取りに行くときのマナーを、app.py から切り離してここに集めたもの。
app.py は「聞く（ask）」「伝える（note）」だけ呼べばよく、細かい決まりはこのファイルで完結する。

  1. 名乗る          … USER_AGENT。Chromeのふりをせず「栞です」と名乗る
  2. 待ってと言われたら待つ … 429/503 を受けたら Retry-After（無ければ既定時間）の間、そのサイトへ行かない
  3. 同じものを続けて取らない … 同じフィードを短時間に2回取りに行かない（起動直後の二重取得対策）
  4. 変わってなければ送ってもらわない … ETag / Last-Modified を覚えて、次回 304 で済ませる
  5. 「取らないで」に従う … robots.txt を見て、自動の取得（スクレイプ・サムネ）は禁止されていれば行かない
  6. 失敗したら少し休む  … サムネ取得に失敗した記事は、しばらく取り直さない
  7. つないだ線を使い回す … 同じサイトへの2回目からは、前の接続（keep-alive）をそのまま使う。
                         毎回つなぎ直す手間（1枚あたり約0.5秒）が省け、相手サーバーの負担も減る

どれもメモリ上の小さな辞書（バケツ）で動く。ファイルに残すのは ETag（fetch_validators.json）・
引っ越し先（moved_urls.json）・robots.txt（robots_cache.json）。
"""

import json
import os
import re
import tempfile
import threading
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse, urlunparse

# ─── 1. 名乗り ───────────────────────────────────────────────
# 「Mozilla/5.0 (compatible; ...)」は Feedly などのRSSリーダーも使う定番の書き方。
# ブラウザのふりはしないが、「Mozilla」で始まらないと弾く古いサイトでも通りやすい。
APP_TOKEN = 'ShioriRSSReader'
from edition import APP_VERSION, APP_INFO_URL
# 名乗りは「アプリ名＋版＋説明ページのURL」だけ（2026-12-10 決定）。ユーザー名やIDは入れない。
# 説明ページ（公開版のリポジトリ等）ができたらここにURLを入れる。空なら付けない。
USER_AGENT = (f'Mozilla/5.0 (compatible; {APP_TOKEN}/{APP_VERSION}; +{APP_INFO_URL})' if APP_INFO_URL
              else f'Mozilla/5.0 (compatible; {APP_TOKEN}/{APP_VERSION}; personal RSS reader)')

# ─── 設定値（あとから変えたくなったらここだけ） ───────────────────
BACKOFF_DEFAULT = {429: 10 * 60, 503: 5 * 60}   # Retry-After が無いときの休み時間（秒）
BACKOFF_MAX = 6 * 60 * 60                       # どんなに長く言われても最大6時間で再開
RECENT_TTL = 90                                 # 同じフィードの結果を使い回す時間（秒）
ROBOTS_TTL = 24 * 60 * 60                       # robots.txt を覚えておく時間
THUMB_FAIL_TTL = 6 * 60 * 60                    # サムネ取得に失敗した記事を休ませる時間

NOT_MODIFIED = '__not_modified__'               # 304 を表す合図

_base_dir = None
_getter = None          # app.py の safe_requests_get（危ないURLを弾く版）を借りる
_log = None

_lock = threading.Lock()
_backoff = {}           # host -> 再開してよい時刻
_recent = {}            # url -> (時刻, 結果)
_inflight = {}          # url -> threading.Lock（同時に来た2回目を待たせる）
_robots = None          # origin -> [時刻, ルール]（robots_cache.json に保存して、起動のたびに取り直さない）
_robots_dirty = False
_robots_gates = {}      # origin -> threading.Lock（同じサイトの robots.txt を同時に何回も取らない）
_thumb_fail = {}        # 記事url -> 時刻
_validators = None      # url -> {'etag':..., 'last_modified':...}
_validators_dirty = False
_moved = None           # フィードurl -> 引っ越し先（301/308 の行き先。moved_urls.json に保存）
_moved_dirty = False


def init(base_dir, getter, log=None):
    """app.py から1回だけ呼ぶ。保存先フォルダと、取りに行く関数を受け取る。"""
    global _base_dir, _getter, _log
    _base_dir = base_dir
    _getter = getter
    _log = log


# ─── 7. つないだ線を使い回す ─────────────────────────────────
# requests.get() は毎回「名前を引く→つなぐ→暗号の握手」からやり直す（初めての画像1枚で約0.5秒）。
# 共有の Session にすると、同じサイトへの接続を残しておいて次に使い回せる。
# ・1サイトに残す接続は4本まで（画面側の「1サイト3枚」より少し多め）
# ・クッキーは受け取らない（今までどおり、サイトごとの記録を持ち歩かない）
POOL_PER_HOST = 4
POOL_HOSTS = 32         # 接続を残しておくサイトの数（古い順に閉じる）

_session = None
_session_lock = threading.Lock()


def session():
    """共有の requests.Session を返す（初回だけ作る）。safe_requests_get が使う。"""
    global _session
    if _session is None:
        with _session_lock:
            if _session is None:
                import http.cookiejar
                import requests
                from safe_net import SafeAdapter
                s = requests.Session()
                s.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
                # 環境変数のプロキシを使わない。プロキシ経由だと名前を引くのがプロキシになり、
                # つなぐ瞬間の確かめ（safe_net）が効かなくなるため（2026-12-18）
                s.trust_env = False
                # つなぐ瞬間にも宛先を確かめる（DNS のすり替え対策・2026-12-18）
                adapter = SafeAdapter(pool_connections=POOL_HOSTS, pool_maxsize=POOL_PER_HOST)
                s.mount('https://', adapter)
                s.mount('http://', adapter)
                _session = s
    return _session


def _note(msg):
    if _log:
        try:
            _log(f'[polite] {msg}')
        except Exception:
            pass


def _host(url):
    return (urlparse(url).hostname or '').lower()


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


# ─── 2. 待ってと言われたら待つ ─────────────────────────────────
def backoff_left(url):
    """このサイトがまだ「休み中」なら残り秒数、そうでなければ 0。"""
    until = _backoff.get(_host(url), 0)
    left = until - time.time()
    return int(left) if left > 0 else 0


def _retry_after_seconds(value):
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return int(value)
    try:
        dt = parsedate_to_datetime(value)
        return max(0, int(dt.timestamp() - time.time()))
    except Exception:
        return None


def note_response(url, resp):
    """取得した応答を見せてもらう。429/503 なら休みを登録して True を返す。"""
    code = getattr(resp, 'status_code', 0)
    if code not in BACKOFF_DEFAULT:
        return False
    wait = _retry_after_seconds(resp.headers.get('Retry-After'))
    if wait is None:
        wait = BACKOFF_DEFAULT[code]
    wait = min(max(wait, 30), BACKOFF_MAX)
    host = _host(url)
    with _lock:
        _backoff[host] = max(_backoff.get(host, 0), time.time() + wait)
    _note(f'{host} returned {code}; pausing {wait}s')
    return True


# ─── 3. 同じものを続けて取らない ───────────────────────────────
def once(url, fn):
    """同じ url の取得を RECENT_TTL 秒のあいだ1回にまとめる。
    同時に2回来たら2回目は1回目の終わりを待って、同じ結果を受け取る。"""
    with _lock:
        hit = _recent.get(url)
        if hit and time.time() - hit[0] < RECENT_TTL:
            return hit[1]
        gate = _inflight.setdefault(url, threading.Lock())
    with gate:
        with _lock:
            hit = _recent.get(url)
            if hit and time.time() - hit[0] < RECENT_TTL:
                return hit[1]
        result = fn()
        with _lock:
            _recent[url] = (time.time(), result)
            # 古いものを掃除（辞書が育ちすぎないように）
            if len(_recent) > 500:
                cutoff = time.time() - RECENT_TTL
                for k in [k for k, v in _recent.items() if v[0] < cutoff]:
                    _recent.pop(k, None)
        return result


def forget(url):
    """使い回し用の結果を捨てる（304 なのに手元に記事が無かった時など）。"""
    with _lock:
        _recent.pop(url, None)


# ─── 4. ETag / Last-Modified ────────────────────────────────
def _validators_path():
    return os.path.join(_base_dir, 'fetch_validators.json') if _base_dir else None


def _load_validators():
    global _validators
    if _validators is not None:
        return _validators
    _validators = {}
    path = _validators_path()
    if path and os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                _validators = data
        except Exception:
            _validators = {}   # 壊れていたら覚え直すだけ（実害なし）
    return _validators


def conditional_headers(url):
    """前回の目印があれば If-None-Match / If-Modified-Since を返す。"""
    with _lock:
        v = _load_validators().get(url) or {}
    h = {}
    if v.get('etag'):
        h['If-None-Match'] = v['etag']
    if v.get('last_modified'):
        h['If-Modified-Since'] = v['last_modified']
    return h


def remember_validators(url, resp):
    global _validators_dirty
    etag = resp.headers.get('ETag')
    lm = resp.headers.get('Last-Modified')
    with _lock:
        vals = _load_validators()
        new = {}
        if etag:
            new['etag'] = etag
        if lm:
            new['last_modified'] = lm
        if vals.get(url) != new:
            if new:
                vals[url] = new
            else:
                vals.pop(url, None)
            _validators_dirty = True


def drop_validators(url):
    global _validators_dirty
    with _lock:
        if _load_validators().pop(url, None) is not None:
            _validators_dirty = True


def _write_json(path, data):
    fd, tmp = tempfile.mkstemp(prefix='.shiori-', suffix='.tmp', dir=os.path.dirname(path))
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def flush():
    """覚えた ETag・robots.txt・引っ越し先をファイルへ書く（変更があるときだけ）。"""
    global _validators_dirty, _robots_dirty, _moved_dirty
    mpath = _moved_path()
    with _lock:
        mdata = dict(_moved) if (_moved_dirty and _moved is not None and mpath) else None
        if mdata is not None:
            _moved_dirty = False
    if mdata is not None:
        try:
            _write_json(mpath, mdata)
        except Exception as e:
            _moved_dirty = True
            _note(f'moved flush failed: {e}')
    rpath = _robots_path()
    with _lock:
        rdata = dict(_robots) if (_robots_dirty and _robots is not None and rpath) else None
        if rdata is not None:
            _robots_dirty = False
    if rdata is not None:
        try:
            _write_json(rpath, rdata)
        except Exception as e:
            _robots_dirty = True
            _note(f'robots flush failed: {e}')
    path = _validators_path()
    with _lock:
        if not _validators_dirty or _validators is None or not path:
            return
        data = dict(_validators)
        _validators_dirty = False
    try:
        _write_json(path, data)
    except Exception as e:
        _validators_dirty = True
        _note(f'flush failed: {e}')


# ─── 4b. 引っ越し先を覚える（301/308） ─────────────────────────
# 「このフィードは引っ越しました（301/308）」と言われたら、次からは引っ越し先へ直接行く。
# 転送を何回もたどると1回ごとに接続し直すので遅く、相手にも余計な往復をさせるため。
# 記録の鍵（履歴・ETag・二重取得防止）は元のURLのまま。引っ越し先で失敗したら忘れて元へ戻る。
def _moved_path():
    return os.path.join(_base_dir, 'moved_urls.json') if _base_dir else None


def _load_moved():
    global _moved
    if _moved is not None:
        return _moved
    _moved = {}
    path = _moved_path()
    if path and os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                _moved = {k: v for k, v in data.items() if isinstance(v, str)}
        except Exception:
            _moved = {}
    return _moved


def moved_to(url):
    """覚えている引っ越し先（無ければ元のURL）。"""
    with _lock:
        return _load_moved().get(url) or url


def remember_moved(url, final):
    global _moved_dirty
    with _lock:
        m = _load_moved()
        if final and final != url and m.get(url) != final:
            m[url] = final
            _moved_dirty = True
            _note(f'moved: {_log_url(url)} -> {_log_url(final)}')


def drop_moved(url):
    global _moved_dirty
    with _lock:
        if _load_moved().pop(url, None) is not None:
            _moved_dirty = True


# ─── 5. robots.txt ─────────────────────────────────────────
def _parse_robots(text):
    """robots.txt から、栞（または * ）向けの Allow/Disallow を取り出す。"""
    groups, agents, rules, saw_rule = [], [], [], False
    for raw in text.splitlines():
        line = raw.split('#', 1)[0].strip()
        if ':' not in line:
            continue
        key, val = [p.strip() for p in line.split(':', 1)]
        key = key.lower()
        if key == 'user-agent':
            if saw_rule:
                groups.append((agents, rules))
                agents, rules, saw_rule = [], [], False
            agents.append(val.lower())
        elif key in ('allow', 'disallow'):
            saw_rule = True
            rules.append((key == 'allow', val))
    if agents:
        groups.append((agents, rules))
    token = APP_TOKEN.lower()
    # 栞の名前とぴったり同じ時だけ「栞宛て」とみなす（「rss」のような短い名前で勘違いしない）
    mine = [r for a, r in groups if any(x.split('/')[0].strip() == token for x in a if x != '*')]
    if mine:
        return [rule for rs in mine for rule in rs]
    return [rule for a, r in groups if '*' in a for rule in r]


def _rule_match(pattern, path):
    if not pattern:
        return False
    rx = re.escape(pattern).replace(r'\*', '.*')
    if rx.endswith(r'\$'):
        rx = rx[:-2] + '$'
    return re.match(rx, path) is not None


def _robots_path():
    return os.path.join(_base_dir, 'robots_cache.json') if _base_dir else None


def _load_robots():
    global _robots
    if _robots is not None:
        return _robots
    _robots = {}
    path = _robots_path()
    if path and os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                _robots = {k: [v[0], [tuple(r) for r in v[1]]] for k, v in data.items()}
        except Exception:
            _robots = {}
    return _robots


def _fetch_robots(origin):
    """robots.txt を1回だけ取りに行って覚える（同じサイトへの同時呼び出しは1回にまとめる）。"""
    global _robots_dirty
    with _lock:
        gate = _robots_gates.setdefault(origin, threading.Lock())
    with gate:
        hit = _load_robots().get(origin)
        if hit and time.time() - hit[0] <= ROBOTS_TTL:
            return hit
        rules = []
        t0 = time.time()
        try:
            resp = _getter(origin + '/robots.txt', headers={'User-Agent': USER_AGENT}, timeout=4)
            if resp.status_code in (401, 403):
                rules = [(False, '/')]      # robots.txt すら見せない＝全部お断りと読む
            elif resp.status_code == 200:
                rules = _parse_robots(resp.text[:200_000])
        except Exception:
            rules = []
        if time.time() - t0 > 2:
            _note(f'robots.txt slow: {_log_url(origin)} {time.time() - t0:.1f}s')
        with _lock:
            _load_robots()[origin] = [time.time(), rules]
            _robots_dirty = True
        return _robots[origin]


def robots_allows(url, wait=True):
    """自動の取得をしてよいか。分からないとき（robots.txtが無い・読めない）は許可。
    wait=False のときは、まだ知らないサイトなら robots.txt を裏で取りに行き、今回は待たずに許可する
    （サムネのように1件ずつ小さく取るものを、robots.txt待ちで遅くしないため）。"""
    p = urlparse(url)
    origin = f'{p.scheme}://{p.netloc}'
    with _lock:
        hit = _load_robots().get(origin)
    if not hit or time.time() - hit[0] > ROBOTS_TTL:
        if not wait:
            threading.Thread(target=_fetch_robots, args=(origin,), daemon=True).start()
            if not hit:
                return True
        else:
            hit = _fetch_robots(origin)
    path = urlunparse(('', '', p.path or '/', p.params, p.query, '')) or '/'
    best = None   # いちばん長く一致したルールが勝つ（Googleと同じ決め方）
    for allow, pattern in hit[1]:
        if _rule_match(pattern, path):
            if best is None or len(pattern) > len(best[1]) or (len(pattern) == len(best[1]) and allow):
                best = (allow, pattern)
    return True if best is None else best[0]


# ─── 計測（遅いサイトをログに残す） ─────────────────────────────
def note_slow(kind, url, seconds, limit=3.0):
    if seconds >= limit:
        _note(f'slow {kind}: {_host(url)} {seconds:.1f}s')


# ─── ページの頭だけ読む ────────────────────────────────────────
HEAD_LIMIT = 512 * 1024     # </head> が見つからなくても、ここまでで読むのをやめる


def read_head(resp, limit=HEAD_LIMIT):
    """stream=True で取った応答から、</head> までのバイト列だけ読んで接続を返す。
    サムネ（og:image）はページの頭に書いてあるので、本文まで受け取る必要はない。"""
    buf = bytearray()
    try:
        for chunk in resp.iter_content(16 * 1024):
            if not chunk:
                continue
            buf.extend(chunk)
            if b'</head' in buf[-(len(chunk) + 8):].lower() or len(buf) >= limit:
                break
    finally:
        resp.close()
    return bytes(buf)


# ─── 6. サムネ失敗を休ませる ──────────────────────────────────
def thumb_resting(url):
    t = _thumb_fail.get(url)
    return bool(t and time.time() - t < THUMB_FAIL_TTL)


def note_thumb_failure(url):
    _thumb_fail[url] = time.time()
    if len(_thumb_fail) > 5000:
        cutoff = time.time() - THUMB_FAIL_TTL
        for k in [k for k, v in _thumb_fail.items() if v < cutoff]:
            _thumb_fail.pop(k, None)
