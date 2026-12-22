"""データの置き場所（data フォルダ）を決めて、古い置き場所から引っ越す（2026-12-17〜）。

前は feeds.json などを app.py / Shiori.exe と同じフォルダに直接置いていた。
本体とデータが混ざって見分けにくいので、data フォルダにまとめる。

- 開発版: rss_reader\\data\\ 、exe版: dist\\data\\ （今までどおり別々）
- 起動時、data に無くて古い場所にあるものだけを移す（data 側にあるものは上書きしない）
- 同じドライブ内の「名前の付け替え」なので、大きなフォルダでも一瞬で終わる
"""
import os
import glob

# 古い場所から data へ移すもの（ファイル名・フォルダ名・ワイルドカード）
MOVE = [
    'feeds.json', 'feeds.json.bak', 'feeds.json.broken-*',
    'articles_history.json', 'read_articles.json',
    'settings.json', 'settings.json.bak*',
    'bookmarks.json', 'bookmarks.json.bak',
    'archives.json', 'archives.json.bak', 'archive_data',
    'librarian_cache.json', 'thumb_cache.json', 'img_cache',
    'fetch_validators.json', 'moved_urls.json', 'robots_cache.json',
    'window_state.json', 'fav_thumbs', '.shiori_data',
]

NAME = 'data'


def setup(base_dir, migrate=True, log=None):
    """data フォルダのパスを返す。migrate=True なら古い場所から引っ越す。"""
    log = log or (lambda *_: None)
    data_dir = os.path.join(base_dir, NAME)
    if not migrate:
        return data_dir
    try:
        os.makedirs(data_dir, exist_ok=True)
    except Exception as e:
        log(f'[data] cannot create {data_dir}: {e}')
        return data_dir
    moved, kept = [], []
    for pattern in MOVE:
        for src in glob.glob(os.path.join(glob.escape(base_dir), pattern)):
            name = os.path.basename(src)
            dst = os.path.join(data_dir, name)
            if os.path.exists(dst):
                kept.append(name)       # data 側を正とする。古い方は触らない
                continue
            try:
                os.replace(src, dst)
                moved.append(name)
            except Exception as e:
                log(f'[data] move failed {name}: {e}')
    if moved:
        log(f'[data] moved to {NAME}\\: {", ".join(moved)}')
    if kept:
        log(f'[data] both places have (kept data\\ side, old left as is): {", ".join(kept)}')
    return data_dir
