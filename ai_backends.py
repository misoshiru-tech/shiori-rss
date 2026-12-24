"""記事ごとに接続先を固定。PCで保存した設定だけを使い、別サービスに転送しない。"""
from dataclasses import dataclass, field
import json
import re
import threading
from contextvars import ContextVar

import requests
from urllib.parse import urlsplit
import safe_net

from edition import extra, ENABLED

# 進捗は呼び出し元の処理にだけ通知する。記事本文やモデル名は渡さない。
progress_sink = ContextVar('progress_sink', default=None)


def report_progress(stage, done=0, total=0):
    sink = progress_sink.get()
    if sink:
        sink(stage, done, total)


HY_MT = 'hy-mt2-1.8b'
PLAMO = 'plamo-3-translate-2b'
QWEN = 'qwen3.5-2b'
_load_lock = threading.Lock()
LOCAL_PROVIDERS = ('ollama', 'lmstudio')
STUDIO = 'http://127.0.0.1:1234'
CUSTOM = tuple(f'custom{i}' for i in range(1, 6))
PROVIDERS = [*CUSTOM, *LOCAL_PROVIDERS, 'openrouter'] + ([extra.ID] if extra else [])
LOCAL = 'http://127.0.0.1:11434/api/'
ROUTER = 'https://openrouter.ai/api/v1/chat/completions'


@dataclass(frozen=True)
class Config:
    provider: str
    models: list
    key: str = field(default='', repr=False)
    autoload: bool = field(default=False, compare=False)
    temperature: float = 0.2
    hint: str = field(default="", repr=False)
    endpoint: str = ''


def chat_endpoint(url):
    """Only saved PC settings. No tokens, query strings, redirects or LAN hosts."""
    if not isinstance(url, str) or len(url)>500 or not re.fullmatch(
            r'https?://[a-zA-Z0-9.-]+(?::[0-9]+)?(?:/[a-zA-Z0-9._~-]+)*/?', url):
        return ''
    try:
        parsed = urlsplit(url)
        if not parsed.hostname or parsed.hostname.startswith('.') or parsed.port == 0 or '..' in url or '/.' in url:
            return ''
        if parsed.scheme != 'https' and parsed.hostname not in ('localhost', '127.0.0.1'):
            return ''
    except ValueError:
        return ''
    base = url.rstrip('/')
    return base if base.endswith('/chat/completions') else base + '/chat/completions'


def valid_model(provider, name):
    if not isinstance(name, str) or len(name) > 160 or name.startswith(('sk-', 'AIza')):
        return False
    if provider == 'ollama' and 'cloud' in name.lower():
        return False
    part = r'[a-zA-Z0-9][a-zA-Z0-9_.-]*'
    suffix = r'(?:@' + part + ')?' if provider == 'lmstudio' or provider in CUSTOM else ''
    return bool(re.fullmatch(part + r'(?:/' + part + r')*(?::' + part + ')?' + suffix, name))


def _request(session, endpoint, body=None, key='', timeout=12):
    headers = {'Authorization': 'Bearer ' + key} if key else {}
    response = session.request('GET' if body is None else 'POST', endpoint, json=body,
                               headers=headers, timeout=(6, timeout), allow_redirects=False)
    if response.status_code != 200:
        raise requests.HTTPError(response=response)
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError()
    return data


def _remote(data):
    return any(data.get(k) for k in ('remote_host', 'remote_model', 'remote', 'cloud'))


def _studio_catalog(session):
    # 埋め込み・クラウドのモデルは候補に含めない。
    items = _request(session, STUDIO + '/api/v1/models')['models']
    return [model for model in items
            if isinstance(model, dict) and model.get('type') == 'llm'
            and model.get('format') == 'gguf' and model.get('size_bytes')
            and not _remote(model)]


def _studio_entry(entries, key):
    # 同じモデルの量子化違いを追加すると、既存のキーにも @q4_k_m が付く。
    # 旧設定を別の量子化へ勝手に振り替えない。
    if key == QWEN:
        for entry in entries:
            if entry.get('key') == QWEN + '@q4_k_m':
                return entry
    return next((m for m in entries if m.get('key') == key), None)


def _studio_id(entry, key):
    if not entry:
        return None
    for item in entry.get('loaded_instances', []):
        if item.get('id') in (key, entry.get('key')) and not _remote(item):
            return item['id']
    return None


def installed_models():
    """実体のあるローカルGGUFを列挙。導入や読み込みは行わない。"""
    try:
        with requests.Session() as session:
            session.trust_env = False
            items = _studio_catalog(session)
            output = []
            for entry in items:
                key = entry.get('key')
                if not valid_model('lmstudio', key):
                    continue
                if key == QWEN + '@q4_k_m':
                    key = QWEN
                output.append(dict(key=key, name=entry.get('display_name') or key,
                                   quant=(entry.get('quantization') or {}).get('name', ''),
                                   gb=round(entry['size_bytes']/1e9, 2),
                                   loaded=bool(_studio_id(entry, key)),
                                   translation=translation_kind(key)))
            return output, None
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
        return [], 'LM Studioのローカルサーバー（1234）を確認してください。'


def translation_kind(key):
    name = key.lower().split('/')[-1]
    if name.startswith('plamo-3-translate'):
        return 'plamo'
    if name.startswith('hy-mt2-'):
        return 'hy'
    return ''


def studio_status(keys):
    """一覧を読むだけ。モデルのロードや推論は行わない。"""
    try:
        with requests.Session() as session:
            session.trust_env = False
            entries = _studio_catalog(session)
            states = {}
            for key in keys:
                entry = _studio_entry(entries, key)
                if not entry:
                    states[key] = 'missing'
                elif _studio_id(entry, key):
                    states[key] = 'loaded'
                elif entry.get('loaded_instances'):
                    states[key] = 'alias'
                else:
                    states[key] = 'ready'
            return states
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
        return dict.fromkeys(keys, 'offline')


def _studio_loaded(session):
    return {item['id']: model for model in _studio_catalog(session)
            for item in model.get('loaded_instances', [])
            if isinstance(item, dict) and valid_model('lmstudio', item.get('id')) and not _remote(item)}


def _ensure_studio(session, key):
    # 設定で指定したローカルモデルだけを読む。別モデルには切り替えない。
    with _load_lock:
        entries = _studio_catalog(session)
        entry = _studio_entry(entries, key)
        if not entry:
            return False
        active = _studio_id(entry, key)
        if active:
            return active
        resolved = entry['key']
        if entry.get('loaded_instances') or any(
                i.get('id') in (key, resolved) for m in entries for i in m.get('loaded_instances', [])):
            return False
        report_progress('load')
        result = _request(session, STUDIO + '/api/v1/models/load',
                          {'model': resolved, 'context_length': min(entry.get('max_context_length') or 8192,
                                                                  4096 if translation_kind(key) else 8192)},
                          timeout=120)
        report_progress('resume')
        actual = result.get('instance_id')
        if actual in (key, resolved) and _studio_loaded(session).get(actual, {}).get('key') == resolved:
            return actual
        return None


def translate_plamo(parts):
    return translate_local(parts, PLAMO)


def translation_messages(kind, part):
    messages = [
                {'role': 'system', 'content': '[plamo-translate]\ntarget_lang=ja\n---'},
                {'role': 'user', 'content': part}]
    if kind == 'hy':
        prompt = ('Translate the following text into Japanese. Note that you should only '
                  'output the translated result without any additional explanation:\n\n')
        messages = [{'role': 'user', 'content': prompt + part}]
    return messages


def translate_local(parts, key, temperature=0.2):
    """PLaMoは英語の原文を渡し、訳だけを受け取る。失敗時に部分訳を保存しない。"""
    try:
        with requests.Session() as session:
            session.trust_env = False
            instance = _ensure_studio(session, key)
            if not instance:
                return None, 'LM Studioで選択した翻訳モデルのGGUFを確認してください。'
            output = []
            total = sum(bool(x.strip()) for x in parts)
            done = 0
            for part in parts:
                if not part.strip():
                    output.append('')
                    continue
                report_progress('translate', done, total)
                # 自動判定のままでは日本語混じりの記事が英訳される。
                messages = translation_messages(translation_kind(key),part)
                body = {'model': instance, 'messages': messages, 'temperature': temperature, 'stream': False}
                result = _request(session, STUDIO + '/v1/chat/completions', body, timeout=180)
                choice = result['choices'][0]
                text = choice['message']['content']
                if choice.get('finish_reason') != 'stop' or not text.strip():
                    return None, '翻訳が途中で止まりました。原文を確認してください。'
                if (len(re.findall(r'[a-zA-Z]{2,}', part)) >= 12
                        and not re.search(r'[ぁ-んァ-ヶ一-龯]', text)):
                    return None, '日本語の訳を確認できませんでした。原文を表示します。'
                output.append(text.strip())
                done += 1
            return output, None
    except (requests.RequestException, ValueError, KeyError, IndexError, TypeError, AttributeError):
        return None, '翻訳できません。LM Studioのサーバー（1234）とモデルを確認してください。'


def remote_models(provider, url, key):
    endpoint = chat_endpoint(url)
    if not endpoint:
        return [], '接続先URLを確認してください。'
    # chat と同じホスト・同じベースパスだけを使う。外部の次ページURLにはキーを渡さない。
    target = endpoint.removesuffix('/chat/completions') + '/models'
    try:
        with requests.Session() as session:
            session.trust_env = False
            if urlsplit(target).hostname not in ('127.0.0.1', 'localhost'):
                session.mount('https://', safe_net.SafeAdapter())
            headers = {'Authorization': 'Bearer ' + key} if key else {}
            with session.get(target, headers=headers, timeout=(6, 15), allow_redirects=False, stream=True) as response:
                if response.status_code != 200:
                    return [], {401:'APIキーを確認してください。', 403:'モデル一覧の取得権限がありません。',
                                404:'一覧取得に未対応か、URLが違います。', 429:'しばらく待って再試行してください。'}.get(
                                    response.status_code, f'一覧取得に失敗しました（HTTP {response.status_code}）。')
                raw = bytearray()
                for chunk in response.iter_content(65536):
                    raw.extend(chunk)
                    if len(raw) > 4 * 1024 * 1024:
                        raise ValueError()
                data = json.loads(raw)
        rows = data.get('data') if isinstance(data, dict) else None
        if not isinstance(rows, list) or data.get('has_more') or data.get('next_page_token'):
            return [], '完全なモデル一覧を取得できませんでした。'
        models = {}
        for row in rows:
            name = row.get('id') if isinstance(row, dict) else None
            if extra and provider == extra.ID and isinstance(name,str):
                name = name.removeprefix('models/')
                if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name):
                    continue
            if not valid_model(provider, name) or name == key:
                continue
            arch = row.get('architecture')
            if isinstance(arch, dict) and isinstance(arch.get('output_modalities'), list) and 'text' not in arch['output_modalities']:
                continue
            price = row.get('pricing')
            free = isinstance(price, dict) and all(price.get(k) in ('0', '0.0', 0) for k in ('prompt','completion'))
            expiry = row.get('expiration_date')
            if not isinstance(expiry, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}', expiry):
                expiry = ''
            models[name] = dict(id=name, free=free, expiry=expiry)
        if models or not rows:
            return sorted(models.values(), key=lambda m:m['id'].lower()), None
    except (requests.RequestException, ValueError, RecursionError):
        pass
    return [], '一覧を取得できません。接続先と通信状態を確認してください。'


def local_models(provider='ollama'):
    if provider not in LOCAL_PROVIDERS:
        return [], 'ローカルAIを選択してください。'
    try:
        with requests.Session() as session:
            session.trust_env = False
            if provider == 'lmstudio':
                models = list(_studio_loaded(session))
                return models, None if models else 'LM StudioでGGUFの言語モデルを読み込んでください。'
            data = _request(session, LOCAL + 'tags')
            models = [m['name'] for m in data['models'] if isinstance(m, dict)
                      and valid_model('ollama', m.get('name')) and not _remote(m)]
            return models, None if models else 'Ollamaにローカルモデルを追加してください。'
    except (requests.RequestException, ValueError, TypeError, KeyError):
        if provider == 'lmstudio':
            return [], 'LM Studioのローカルサーバー（ポート1234）を確認してください。'
        return [], 'このPCのOllamaを起動し、もう一度お試しください。'


def generate(config, prompt, schema=None, *, dialogue_system=None, local_timeout=None):
    """(text, model, error) を返す。応答本文や例外に含まれる機密情報を画面に出さない。"""
    provider = config.provider
    model = config.models[0] if config.models else ''
    if extra and provider == extra.ID:
        try:
            return extra.generate(config.key, prompt, config.models)
        except Exception:
            return None, model, extra.UI['name'] + ' に接続できませんでした。'
    if provider not in (*CUSTOM, *LOCAL_PROVIDERS, 'openrouter') or not valid_model(provider, model):
        return None, None, '接続先とモデルの設定を確認してください。'
    messages = [{'role': 'user', 'content': prompt}]
    local = provider == 'ollama'
    try:
        with requests.Session() as session:
            session.trust_env = False
            if provider == 'lmstudio':
                instance = model
                if model == QWEN or config.autoload:
                    instance = _ensure_studio(session, model)
                    if not instance:
                        return None, model, 'LM Studioで選択したローカルモデルを確認してください。'
                info = _studio_loaded(session).get(instance)
                if not info:
                    return None, model, 'LM Studioで選択中のGGUFモデルを読み込んでください。'
                if dialogue_system:
                    messages.insert(0, {'role': 'system', 'content': dialogue_system})
                    body = {'model': instance, 'messages': messages, 'temperature': config.temperature,
                            'stream': False, 'max_tokens': 80, 'stop': ['\n', '（', '＊ ＊']}
                    result = _request(session, STUDIO + '/v1/chat/completions', body, timeout=25)
                    text = result['choices'][0]['message']['content']
                elif schema:
                    body = {'model':instance, 'messages':messages, 'temperature':config.temperature,
                            'stream':False, 'reasoning_effort':'none',
                            'response_format':{'type':'json_schema','json_schema':{
                                'name':'dialogue','strict':True,'schema':schema}}}
                    # 一言だけのJSONに限定。複数記事の採点を途中で切らない。
                    if model.startswith('qwen') and 'text' in schema.get('properties', {}):
                        body['max_tokens'] = 96
                    result = _request(session, STUDIO + '/v1/chat/completions', body, timeout=local_timeout or 180)
                    text = result['choices'][0]['message']['content']
                else:
                    body = {'model': instance, 'input': prompt, 'stream': False, 'store': False,
                            'integrations': [], 'temperature': config.temperature}
                    reasoning = (info.get('capabilities') or {}).get('reasoning') or {}
                    if 'off' in reasoning.get('allowed_options', []):
                        body['reasoning'] = 'off'
                    result = _request(session, STUDIO + '/api/v1/chat', body, timeout=240)
                    text = '\n'.join(part['content'] for part in result['output']
                                     if isinstance(part, dict) and part.get('type') == 'message')
            elif provider in CUSTOM:
                endpoint = chat_endpoint(config.endpoint)
                if not endpoint:
                    return None, model, '接続先URLを確認してください。'
                if urlsplit(endpoint).hostname not in ('127.0.0.1', 'localhost'):
                    session.mount('https://', safe_net.SafeAdapter())
                body = {'model':model, 'messages':messages, 'stream':False}
                result = _request(session, endpoint, body, key=config.key, timeout=180)
                text = result['choices'][0]['message']['content']
            elif local:
                # OllamaのローカルAPIでもクラウドモデルが使える。記事を渡す前に実体を確認。
                info = _request(session, LOCAL + 'show', {'model': model})
                meta = info.get('model_info')
                if _remote(info) or not isinstance(meta, dict) or not meta.get('general.architecture'):
                    return None, model, 'ローカルモデルと確認できないため送信しませんでした。'
                body = {'model': model, 'messages': messages, 'stream': False, 'options': {'num_ctx': 16384}}
                if schema and local_timeout is not None:
                    body['format'] = schema
                result = _request(session, LOCAL + 'chat', body, timeout=local_timeout or 240)
                text = result['message']['content']
            else:
                if not config.key.startswith('sk-or-'):
                    return None, model, 'OpenRouterのキーを確認してください。'
                result = _request(session, ROUTER,
                                  {'model': model, 'messages': messages, 'stream': False,
                                   'provider': {'allow_fallbacks': False, 'data_collection': 'deny'}},
                                  key=config.key, timeout=100)
                text = result['choices'][0]['message']['content']
            if not isinstance(text, str) or not text.strip():
                raise ValueError()
            return text.strip(), model, None
    except requests.HTTPError as exc:
        code = exc.response.status_code
        msg = {401: 'キーを確認してください。', 402: 'クレジット残高を確認してください。',
               404: '接続先URLとモデル名を確認してください。一覧を更新して選び直せます。', 429: '利用上限に達しました。'}.get(code, '設定を確認してください。')
        return None, model, f'{provider} (HTTP {code}) {msg}'
    except requests.Timeout:
        return None, model, 'AIの応答がタイムアウトしました。'
    except (requests.RequestException, ValueError, KeyError, IndexError, TypeError):
        if provider in CUSTOM:
            return None, model, '接続先URL・モデル名とAPIの対応形式を確認してください。'
        if provider == 'lmstudio':
            return None, model, 'LM Studioのローカルサーバーとモデルを確認してください。'
        return None, model, ('Ollamaの起動とモデルを確認してください。' if local else 'OpenRouterの接続とモデルを確認してください。')
