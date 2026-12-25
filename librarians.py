"""司書パック（2026-12-10〜）

librarians\\<id>\\ フォルダに 画像（pack.json は任意）を置くだけで司書が増える（MOD式）。
フォルダが無い・空なら司書は0人（おすすめ記事の機能はそのまま動く）。

pack.json の例:
{
  "name": "しおり",               // 表示名（設定画面で上書きできる）
  "order": 1,                     // 並び順（小さい方が左）
  "image": "image.png",           // 同じフォルダの画像（png/jpg/webp/gif。svgは不可）
  "color": "#c84040",             // 吹き出しの色（無ければアクセント色）
  "working_anim": "spin",         // 探している間の動き（今は spin だけ。無ければふわふわのまま）
  "faces": {                      // 表情（どれも省略可。無い表情は image を使う）
    "working": "think.png",       //   セリフの種類（idle/working/done/empty/error）と同じ名前なら、そのセリフの時の顔
    "surprise": "wow.png"         //   それ以外の名前は、AIが日々のセリフに合わせて選ぶ顔
  },
  "persona": "クールで…",          // 会話を作るときのキャラ説明（AIに渡す）
  "lines": {                      // 決まったセリフ（どれも省略可）
    "idle":    ["..."],           // ふだん（AIの今日のセリフが無い時）
    "working": ["..."],           // 探している間
    "done":    ["{total}件から{count}件選んだわ"],  // {total} {count} が数字に置き換わる
    "empty":   ["..."],           // 記事が少ない時
    "error":   ["..."]            // 失敗した時
  }
}
"""
import hashlib
import json
import os
import re

ID_RE = re.compile(r'[A-Za-z0-9_-]{1,40}')
IMAGE_TYPES = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
               '.webp': 'image/webp', '.gif': 'image/gif'}
LINE_KINDS = ('idle', 'working', 'done', 'empty', 'error')
COLOR_RE = re.compile(r'#[0-9A-Fa-f]{3}(?:[0-9A-Fa-f]{3})?')
NAME_MAX = 20
# パックにセリフが無い時の共通セリフ（どのキャラでも浮かないよう敬語。2026-12-16〜）
FALLBACK_LINES = {
    'idle': ['今日も新着をチェックしておきますね。', 'おすすめを選んでおきました。', '気になる記事があれば、ゆっくり読んでくださいね。'],
    'working': ['ただいま記事を探しています。少々お待ちください。'],
    'done': ['{total}件の中から{count}件選びました。'],
    'empty': ['新着記事がまだ少ないようです。フィードを更新してから、もう一度お試しください。'],
    'error': ['うまくいきませんでした。もう一度お試しください。'],
}
PERSONA_MAX = 600


def packs_dir(base_dir):
    return os.path.join(base_dir, 'librarians')


def linked(path):
    return os.path.islink(path) or getattr(os.path, 'isjunction', lambda _: False)(path)


def _image(folder, name):
    path = os.path.join(folder, name)
    return (not name.startswith('.') and ':' not in name and os.path.splitext(name)[1].lower() in IMAGE_TYPES
            and os.path.isfile(path) and not linked(path))


def _from_images(folder, main=None):
    images = [n for n in sorted(os.listdir(folder)) if _image(folder, n)]
    if not images:
        return None
    by_stem = {os.path.splitext(n)[0].casefold(): n for n in images}
    faces = {}
    for key, aliases in {
        'idle': '通常 normal idle default neutral',
        'joy': '喜び 笑顔 笑い joy smile happy',
        'anger': '怒り anger angry',
        'sadness': '悲しみ 泣き sadness sad',
        'surprise': '驚き びっくり surprise surprised',
        'proud': '得意げ 得意気 得意顔 ドヤ顔 proud',
        'excited': '大感激 大興奮 excited',
        'wink': 'ウインク ウィンク wink',
        'puzzled': 'きょとん キョトン puzzled',
        'working': '検索中 考え中 working',
        'done': '完了 done', 'empty': '該当なし empty', 'error': 'エラー error',
    }.items():
        for alias in aliases.split():
            if alias in by_stem:
                faces[key] = by_stem[alias]
                break
    idle = faces.pop('idle', None)
    main = (main or idle or by_stem.get(os.path.basename(folder).casefold())
            or next((n for n in images if n not in faces.values()), images[0]))
    return {'image': main, 'faces': {k:v for k,v in faces.items() if v != main}}


def _find_image(folder, wanted):
    if isinstance(wanted, str) and wanted:
        name = os.path.basename(wanted)          # フォルダの外は指せない
        if _image(folder, name):
            return name
    for name in sorted(os.listdir(folder)):     # 指定が無ければ最初に見つかった画像
        if _image(folder, name):
            return name
    return ''


def _clean_faces(folder, raw):
    """{表情名: 画像ファイル名}。フォルダに実在する画像だけ残す。"""
    out = {}
    if not isinstance(raw, dict):
        return out
    for face, name in list(raw.items())[:20]:
        if not isinstance(face, str) or not ID_RE.fullmatch(face) or not isinstance(name, str):
            continue
        name = os.path.basename(name)
        if _image(folder, name):
            out[face] = name
    return out


def _clean_lines(raw):
    out = {}
    if not isinstance(raw, dict):
        return out
    for kind in LINE_KINDS:
        items = raw.get(kind)
        if isinstance(items, list):
            lines = [str(x).strip()[:100] for x in items if str(x).strip()][:50]
            if lines:
                out[kind] = lines
    return out


def load_packs(base_dir, name_overrides=None, log=None, persona_overrides=None, lines_overrides=None):
    """置いてある司書パックを並び順で返す。壊れたパックは飛ばす（栞は止めない）。"""
    root = packs_dir(base_dir)
    if not os.path.isdir(root) or linked(root):
        return []
    overrides = name_overrides if isinstance(name_overrides, dict) else {}
    p_overrides = persona_overrides if isinstance(persona_overrides, dict) else {}
    l_overrides = lines_overrides if isinstance(lines_overrides, dict) else {}
    packs = []
    for label in sorted(os.listdir(root)):
        folder = os.path.join(root, label)
        if label.startswith('.') or not os.path.isdir(folder) or linked(folder):
            continue
        # AIの応答キーと既存の設定には英数字のIDを使う。
        pack_id = label if ID_RE.fullmatch(label) and label != '__proto__' else 'auto_' + hashlib.sha256(label.encode()).hexdigest()[:24]
        if label != pack_id and os.path.exists(os.path.join(root, pack_id)):
            continue
        path = os.path.join(folder, 'pack.json')
        try:
            if linked(path):
                continue
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8-sig') as f:
                    data = json.load(f)
            else:
                data = _from_images(folder)
                if not data:
                    continue
            if not isinstance(data, dict):
                raise ValueError('pack.json is not an object')
        except Exception as e:
            if log:
                log(f'[librarians] skip {pack_id}: {e}')
            continue
        image = _find_image(folder, data.get('image'))
        faces = _clean_faces(folder, data.get('faces'))
        if image and os.path.exists(path):
            # 既存の配役・状態画像を維持し、足りない感情だけをファイル名から補う。
            detected = _from_images(folder, image) or {}
            for key, filename in detected.get('faces', {}).items():
                if key not in LINE_KINDS and len(faces) < 20:
                    faces.setdefault(key, filename)
        default_name = str(data.get('name') or label).strip()[:NAME_MAX] or pack_id
        name = str(overrides.get(pack_id) or '').strip()[:NAME_MAX] or default_name
        color = data.get('color') if isinstance(data.get('color'), str) and COLOR_RE.fullmatch(data.get('color')) else ''
        try:
            order = int(data.get('order', 100))
        except (TypeError, ValueError):
            order = 100
        default_lines = {**FALLBACK_LINES, **_clean_lines(data.get('lines'))}
        # 設定画面で書いたセリフ（種類ごと。書いた種類だけパックのセリフと入れ替える）
        lines = {**default_lines, **_clean_lines(l_overrides.get(pack_id))}
        packs.append({
            'id': pack_id, '_folder': label,
            'name': name,
            'default_name': default_name,
            'order': order,
            'image': image,
            'color': color,
            'working_anim': 'spin' if data.get('working_anim') == 'spin' else '',
            'faces': faces,
            'default_persona': str(data.get('persona') or '').strip()[:PERSONA_MAX],
            'persona': (str(p_overrides.get(pack_id) or '').strip()[:PERSONA_MAX]
                        or str(data.get('persona') or '').strip()[:PERSONA_MAX]),
            'lines': lines,
            'default_lines': default_lines,
        })
    packs.sort(key=lambda p: (p['order'], p['id']))
    return packs


def image_file(base_dir, pack_id, face=''):
    """(フォルダ, ファイル名, MIME) か None。画像の配信用。face があればその表情の画像。"""
    if not ID_RE.fullmatch(pack_id or ''):
        return None
    for p in load_packs(base_dir):
        if p['id'] != pack_id:
            continue
        name = p['faces'].get(face) if face else p['image']
        if name:
            ext = os.path.splitext(name)[1].lower()
            return os.path.join(packs_dir(base_dir), p['_folder']), name, IMAGE_TYPES[ext]
    return None


def voice_style(pack):
    # 名前やIDでなく、本人の設定に明記された話し方から定型文を選ぶ。
    persona=pack.get('persona') or ''
    for style,token in [('casual','だぜ'),('dry','だわ'),('elder','じゃろう'),('polite','敬語')]:
        if token in persona:
            return style
    return ''


def public_info(pack):
    """画面へ渡す分（persona はAI用なので渡さない）"""
    return {
        'voice_style':voice_style(pack), 'id': pack['id'], 'name': pack['name'], 'default_name': pack['default_name'],
        'color': pack['color'], 'working_anim': pack['working_anim'], 'lines': pack['lines'],
        'facing': pack.get('facing', 'fixed'),
        'frame': pack.get('frame'), 'mobile_frame': pack.get('mobile_frame'),
        'image_url': f"/librarian-img/{pack['id']}" if pack['image'] else '',
        'faces': {f: f"/librarian-img/{pack['id']}/{f}" for f in pack['faces']},
    }
