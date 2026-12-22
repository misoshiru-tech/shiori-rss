# -*- mode: python ; coding: utf-8 -*-
# PyInstallerでexeを作るための設定ファイル
# 使い方: pyinstaller rss_reader.spec --clean

import os

# Windowsのファイル表示と、pywebviewが実行ファイルから取得するウィンドウ用。
ICON = os.path.join(SPECPATH, 'icon.ico')

a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=[],
    datas=[
        ('templates', 'templates'),
        ('static', 'static'),
    ],
    hiddenimports=[
        # Flask 関連
        'flask',
        'werkzeug',
        'werkzeug.serving',
        'werkzeug.routing',
        'werkzeug.exceptions',
        'jinja2',
        'jinja2.ext',
        'click',
        'itsdangerous',
        # RSS
        'feedparser',
        'feedparser.api',
        'feedparser.encodings',
        # HTTP / スクレイピング
        'requests',
        'requests.adapters',
        'requests.auth',
        'requests.cookies',
        'requests.structures',
        'urllib3',
        'urllib3.util',
        'certifi',
        'chardet',
        'charset_normalizer',
        'idna',
        # BeautifulSoup
        'bs4',
        'bs4.builder',
        'bs4.builder._html5lib',
        'bs4.builder._htmlparser',
        'html.parser',
        # pywebview（ネイティブウィンドウ）
        'webview',
        'webview.platforms.winforms',  # Windows用
        'clr',
        'proxy_tools',
        # 標準ライブラリ（念のため）
        'threading',
        'webbrowser',
        'json',
        're',
        # 画像プロキシ(/api/imgproxy)で使うPillow（関数内ローカルimportのため明示が必要）
        'PIL',
        'PIL.Image',
        'PIL.ImageOps',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'matplotlib',
        'numpy',
        'scipy',
        # PIL は画像プロキシ(/api/imgproxy)で使うため除外しない（上のhiddenimportsで明示的に同梱）
        'PyQt5',
        'PyQt6',
    ],
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data)

# ダウンロードしたZIPの展開時に外付けDLLに付く印で.NETの読み込みが止まるため、exeに同梱。
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='Shiori',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,          # UPXなし（インストール不要・互換性優先）
    runtime_tmpdir=None,
    console=False,      # コンソール非表示
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=ICON,
)
