"""公開前の安全対策だけを、実データとネットワークに触れず確認するテスト。"""
import base64
from contextlib import redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock


SOURCE_FILES = (
    'app.py', 'edition.py', 'ai_backends.py', 'applog.py', 'data_dir.py', 'fav_thumbs.py', 'librarians.py',
    'polite.py', 'safe_net.py', 'window_state.py',
)


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source_dir = Path(__file__).resolve().parent
        cls.temp_dir = tempfile.TemporaryDirectory(prefix='shiori-security-')
        cls.temp_path = Path(cls.temp_dir.name)
        for name in SOURCE_FILES:
            shutil.copy2(cls.source_dir / name, cls.temp_path / name)
        (cls.temp_path / 'templates').mkdir()
        for name in ('index.html', 'librarian-guide.html'):
            shutil.copy2(cls.source_dir/'templates'/name, cls.temp_path/'templates'/name)
        shutil.copytree(cls.source_dir / 'static' / 'fonts', cls.temp_path / 'static' / 'fonts')
        for name in ('shiori.png', 'shiori.webmanifest'):
            shutil.copy2(cls.source_dir/'static'/name, cls.temp_path/'static'/name)

        cls.old_cwd = os.getcwd()
        os.chdir(cls.temp_path)
        sys.path.insert(0, str(cls.temp_path))
        for name in ('edition', 'ai_backends', 'applog', 'data_dir', 'fav_thumbs', 'librarians', 'polite', 'safe_net', 'window_state'):
            sys.modules.pop(name, None)
        spec = importlib.util.spec_from_file_location('shiori_security_app', cls.temp_path / 'app.py')
        cls.module = importlib.util.module_from_spec(spec)
        sys.modules['shiori_security_app'] = cls.module
        spec.loader.exec_module(cls.module)
        os.makedirs(cls.module.DATA_DIR, exist_ok=True)
        cls.client = cls.module.app.test_client()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.module.applog._FILE.close()
        except Exception:
            pass
        os.chdir(cls.old_cwd)
        try:
            sys.path.remove(str(cls.temp_path))
        except ValueError:
            pass
        cls.temp_dir.cleanup()

    def setUp(self):
        self.module._auth_failures.clear()

    def _storage(self):
        app = self.module
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for key in ('HISTORY_FILE', 'READ_FILE', 'BOOKMARKS_FILE', 'SETTINGS_FILE'):
            target = Path(folder.name) / Path(getattr(app, key)).name
            patch = mock.patch.object(app, key, str(target))
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.multiple(app, _blocked_files=set(), _write_errors=set(),
                                    _history_cache=None, _read_cache=None,
                                    _history_dirty=False)
        patch.start()
        self.addCleanup(patch.stop)
        return app

    def test_distribution_profile(self):
        app = self._storage()
        self.assertIsNone(app.ai.extra)
        self.assertEqual(app.ai.ENABLED,'ai_enabled')
        data = self.client.get('/api/settings').json
        self.assertFalse(data['ai_enabled'])
        self.assertNotIn('openrouter', data['ai_providers'])
        self.assertEqual(set(data['ai_providers']), set(app.ai.LOCAL_PROVIDERS) | set(app.ai.CUSTOM))

    def test_preset_contains_no_credentials(self):
        app = self._storage()
        app.save_settings(dict(ai_provider='custom1',custom1_model='base', custom1_url='https://example.org/v1'))
        routes = dict.fromkeys(app.FEATURES, '')
        routes['summary_model'] = '@custom1/org/model'
        payload = dict(routes, remember_routes='昼')
        self.assertEqual(self.client.post('/api/settings', json=dict(remember_routes=True)).status_code, 400)
        self.assertEqual(self.client.post('/api/settings', json=payload,
                         environ_base={'REMOTE_ADDR':'192.168.1.4'},headers={'Origin':'http://localhost'}).status_code,403)
        self.assertTrue(self.client.post('/api/settings', json=payload).json['success'])
        saved = app.load_settings()['route_presets']['昼']
        self.assertEqual(saved, dict(provider='custom1',revision='',temperatures={},routes=routes))

    def test_named_presets(self):
        app = self._storage()
        routes = dict.fromkeys(app.FEATURES, '')
        old = dict(routes=routes, temperatures={}, provider='ollama', revision='')
        app.save_settings(dict(route_preset=old))
        url = '/api/settings'
        def post(**kw):
            return self.client.post(url, json=kw).status_code
        for name in (' ', 'x'*41, 1, {}, 'a\nb'):
            self.assertEqual(post(**routes, remember_routes=name), 400)
        self.assertEqual(post(**routes, remember_routes='夜'), 200)
        self.assertEqual(post(delete_preset='夜'), 409)
        local = self.client.get(url).json
        self.assertEqual(local['route_presets']['自分の組み合わせ'], old)
        self.assertIn('夜', local['route_presets'])
        with app.app.test_request_context(url, environ_base={'REMOTE_ADDR':'192.168.1.4'}):
            self.assertNotIn('route_presets', app.get_settings().json)
        self.assertEqual(post(delete_preset='夜', presets_revision=local['presets_revision']), 200)
        self.assertEqual(list(app.load_settings()['route_presets']), ['自分の組み合わせ'])

    def test_mobile_preset_permissions(self):
        app = self._storage()
        url = '/api/settings'
        settings = dict(self._lan_settings(), ai_provider='ollama', ai_layout='mixed',
                        ollama_model='local', custom1_url='https://example.org/v1', custom1_model='base')
        settings[app.ai.ENABLED] = True
        remote = dict(environ_base={'REMOTE_ADDR':'192.168.1.4'}, headers=self._basic())
        routes = dict.fromkeys(app.FEATURES, app.ai.QWEN)
        routes['summary_model'] = '@custom1/demo'
        def phone(**kw):
            return self.client.post(url, json=kw, **remote).status_code
        def pc(**kw):
            revision = app.load_settings().get('presets_revision', '')
            self.assertEqual(self.client.post(url,json=dict(kw,presets_revision=revision)).status_code,200)
        def menu():
            return self.client.get(url, **remote).json['mobile_presets']
        with mock.patch.object(app, '_protect_secret', lambda v:v), mock.patch.object(app, '_unprotect_secret', lambda v:v):
            app.save_settings(settings)
            pc(**routes, remember_routes='外出', local_temperatures={app.ai.QWEN:.35})
            pc(**dict.fromkeys(app.FEATURES, ''), remember_routes='PC限定')
            self.assertEqual(menu(), [])
            self.assertEqual(phone(share_preset='外出', allow=True, presets_revision=''),403)
            self.assertEqual(phone(switch_preset='PC限定'),403)
            pc(share_preset='外出',allow=True)
            item, = menu()
            visible = self.client.get(url, **remote).json
            self.assertNotIn('route_presets', visible)
            self.assertNotIn('presets_revision', visible)
            self.assertNotIn('custom1_url', visible)
            self.assertNotIn('PC限定', str(visible))
            self.assertEqual(set(item), {'id','name','external','active'})
            self.assertEqual(item['external'], ['summary_model'])
            self.assertFalse(item['active'])
            token = item['id']
            self.assertEqual(self.client.post(url, json=dict(switch_preset=token),
                             environ_base=remote['environ_base']).status_code,401)
            self.assertEqual(phone(switch_preset=token, summary_model=''),403)
            self.assertEqual(phone(switch_preset=token, theme='light'),403)
            self.assertEqual(phone(switch_preset=token),200)
            self.assertTrue(menu()[0]['active'])
            self.assertEqual(app.load_settings()['summary_model'], '@custom1/demo')
            pc(share_preset='外出',allow=False)
            self.assertEqual(phone(switch_preset=token),403)
            pc(share_preset='外出',allow=True)
            self.assertNotEqual(token,menu()[0]['id'])
            pc(**routes,remember_routes='外出')
            self.assertEqual(menu(),[])
            pc(share_preset='外出',allow=True)
            pc(ollama_model='local-v2')
            self.assertEqual(menu(),[])
            pc(share_preset='外出',allow=True)
            token = menu()[0]['id']
            pc(**{app.ai.ENABLED:False})
            self.assertEqual(phone(switch_preset=token),403)
            pc(**{app.ai.ENABLED:True})
            pc(delete_preset='外出')
            self.assertEqual(phone(switch_preset=token),403)
            self.assertEqual(menu(),[])

    def test_feature_definitions_match_prompts_and_tabs(self):
        app = self._storage()
        self.assertEqual(set(app.FEATURES), set(app.DEFAULT_AI_HINTS))
        self.assertEqual(len(set(app.FEATURES)), len(app.AI_FEATURES))
        self.assertTrue(set(app.INHERIT.values()) <= set(app.FEATURES))
        self.assertEqual(app.TRANSLATION_FEATURES, {'title_model', 'translation_model'})
        html = self.client.get('/').get_data(as_text=True)
        for f in app.AI_FEATURES:
            self.assertIn('"id": "' + f['id'] + '"', html)

    def test_per_feature_model_on_saved_connection(self):
        app=self._storage()
        app.save_settings(dict(ai_enabled=True,ai_layout='mixed',ai_provider='custom1',
                               custom1_url='https://example.org/v1',custom1_model='base',ai_revision='revision'))
        def save(value, revision='revision'):
            return self.client.post('/api/settings',json=dict(summary_model=value,route_revision=revision,
                ai_prompt_sets={'standard':{'summary_model':'要点を先に'}}))
        for value in ('@custom1/','@custom1/sk-test','@custom1/../foo','@custom2/demo','@unknown/model'):
            self.assertEqual(save(value).status_code,400)
        self.assertEqual(save('@custom1/org/demo:free','old').status_code,409)
        self.assertTrue(save('@custom1/org/demo:free').json['success'])
        settings=app.load_settings()
        config=app.ai_config(settings,'summary_model')
        self.assertEqual((config.models,config.hint,config.endpoint),(['org/demo:free'],'要点を先に','https://example.org/v1'))
        self.assertEqual(app.ai_config(settings,'translation_model').models,['base'])
        self.assertEqual(app.ai_config(dict(settings,ai_layout='single'),'summary_model').models,['base'])
        self.assertTrue(save('@custom1').json['success'])
        self.assertEqual(app.ai_config(app.load_settings(),'summary_model').models,['base'])

    def test_catalog_keeps_keys_bound_to_their_slot(self):
        app = self._storage()
        settings = dict(ai_enabled=True, ai_provider='custom1', ai_revision='one',
                        custom1_url='https://example.org/v1', custom1_api_key='slot-one',
                        custom2_url='https://example.org/v1', custom2_api_key='slot-two')
        def get(p='custom1', url=settings['custom1_url'], key='', rev='one', ip='127.0.0.1'):
            return self.client.post('/api/ai/models', json=dict(provider=p,url=url,key=key),
                                    headers={'X-Shiori-Connections':rev}, environ_base={'REMOTE_ADDR':ip})
        with mock.patch.object(app, 'load_settings', return_value=settings), \
             mock.patch.object(app.ai, 'remote_models', return_value=([],None)) as remote:
            self.assertEqual(get(ip='192.168.1.42').status_code,403)
            self.assertEqual(get(rev='old').status_code,409)
            for url in ('http://example.org','https://example.org/v1?key=x','https://a@b/v1'):
                self.assertEqual(get(url=url).status_code,400)
            self.assertEqual(get(p='other').status_code,400)
            self.assertEqual(get(key='dpapi:invalid').status_code,400)
            settings['ai_enabled']=False
            self.assertEqual(get().status_code,403)
            remote.assert_not_called()
            settings['ai_enabled']=True
            for p,url,key,expected in [('custom1',settings['custom1_url'],'','slot-one'),
                                       ('custom2',settings['custom2_url'],'','slot-two'),
                                       ('custom1','https://other.org/v1','',''),
                                       ('custom1','https://other.org/v1','new','new')]:
                r=get(p,url,key)
                self.assertTrue(r.json['success'])
                remote.assert_called_with(p,url,expected)
                self.assertNotIn('slot-',r.get_data(as_text=True))

    def test_catalog_only_gets_models_and_filters_metadata(self):
        ai=self.module.ai
        with mock.patch.object(ai.requests.Session,'get') as get:
            response=get.return_value.__enter__.return_value
            response.status_code=200
            response.iter_content.return_value=[b'{"data":[{"id":"test/model:free","pricing":{"prompt":"0","completion":"0"},'
                b'"expiration_date":"2030-01-01"},{"id":"<bad>"},{"id":"secret"},{"id":"image","architecture":'
                b'{"output_modalities":["image"]}},{"id":"gpt-5.4-mini"},{"id":"gpt-5.4-mini"}]}']
            models,error=ai.remote_models('custom1','https://example.org/v1/chat/completions','secret')
            self.assertIsNone(error)
            self.assertEqual([m['id'] for m in models],['gpt-5.4-mini','test/model:free'])
            self.assertTrue(models[1]['free'])
            self.assertEqual(models[1]['expiry'],'2030-01-01')
            self.assertEqual(get.call_args.args[0],'https://example.org/v1/models')
            self.assertFalse(get.call_args.kwargs['allow_redirects'])
            self.assertEqual(get.call_args.kwargs['headers'],{'Authorization':'Bearer secret'})
            for body in (b'{}',b'not json',b'{"data":[],"has_more":true}'):
                response.iter_content.return_value=[body]
                self.assertTrue(ai.remote_models('custom1','https://example.org/v1','')[1])
            response.status_code=302
            self.assertTrue(ai.remote_models('custom1','https://example.org/v1','')[1])

    def test_librarian_cache_uses_pc_calendar_day(self):
        app = self.module
        cache = {'ai_provider': 'ollama', 'date': '2026-12-31', 'generated_at': '19:32', 'recommendations': []}
        with mock.patch.object(app, 'load_librarian_cache', return_value=cache), \
             mock.patch.object(app, 'datetime', wraps=app.datetime) as clock:
            for when, expected in [('2026-12-31 23:59', True), ('2027-01-01 00:00', False),
                                   ('2027-01-01 08:59', False), ('2027-01-01 09:00', False)]:
                with self.subTest(when=when):
                    clock.now.return_value = clock.fromisoformat(when)
                    result = self.client.get('/api/librarian/cache').json
                    self.assertEqual(result['success'], expected)
                    if not expected:
                        self.assertNotIn('recommendations', result)
            cache.update(date='2027-01-01', generated_at='00:01', total_articles=418)
            clock.now.return_value = clock.fromisoformat('2027-01-01 00:02')
            self.assertEqual(self.client.get('/api/librarian/cache').json, dict(cache, success=True, candidate_count=60))


    def test_rotate_and_reuse_picks(self):
        app = self._storage()
        import json
        settings = {'ai_provider':'ollama', app.ai.ENABLED:True, 'ollama_model':'demo'}
        packs = [dict(id='a', name='司書', persona='読書好き')]
        articles = [dict(link=f'https://example.org/{i}',title=f'図書館{i}',source=str(i)) for i in range(10)]
        calls = []
        def generate(cfg, prompt):
            if '記事リスト:' in prompt:
                n = prompt.count('図書館')
                calls.append(('score', n))
                result = [dict(id=i,score=10-i) for i in range(n)]
            else:
                calls.append(('dialogue', len(calls)))
                result = {'rounds':{k+str(i):{'a':f'本の話{len(calls)}回{k}{i}だね。'}
                                    for k in ('article','break') for i in range(1,6)}}
            return json.dumps(result), 'demo', None
        def run(**kwargs):
            return self.client.post('/api/librarian/recommend', json=kwargs).get_json()
        def links(data):
            return [r['link'] for r in data['recommendations']]
        with mock.patch.object(app,'load_settings',return_value=settings), \
             mock.patch.object(app,'LIBRARIAN_FILE',app.SETTINGS_FILE+'.picks'), \
             mock.patch.object(app,'shown_librarians',return_value=packs), \
             mock.patch.object(app,'get_todays_articles',return_value=articles), \
             mock.patch.object(app.ai,'generate',side_effect=generate):
            first, second, third = run(), run(), run()
            self.assertFalse(set(links(first)) & set(links(second)))
            self.assertEqual(links(first), links(third))
            self.assertTrue(first['dialogue'])
            self.assertEqual(first['dialogue'], third['dialogue'])
            self.assertEqual(calls,[('score',10),('dialogue',1),('dialogue',2)])
            self.assertNotIn('_memory', self.client.get('/api/librarian/cache').json)
            self.assertFalse(run(action='dialogue',links=links(second))['success'])
            redo = run(action='dialogue',links=links(third))
            self.assertEqual(links(redo),links(third))
            self.assertNotEqual(redo['dialogue'],third['dialogue'])
            self.assertEqual(calls[3:],[('dialogue',3)])
            with mock.patch.object(app.ai,'generate',return_value=(None,'demo','error')):
                self.assertFalse(run(action='dialogue',links=links(third))['success'])
                self.assertEqual(app.load_librarian_cache()['dialogue'],redo['dialogue'])
            articles.insert(0, dict(link='https://example.org/new', title='図書館速報',source='new'))
            new = run()
            self.assertEqual(calls[4],('score',1))
            self.assertEqual(links(new)[0],articles[0]['link'])
            self.assertEqual(new['dialogue']['rounds'][1],second['dialogue']['rounds'][0])
            packs[0]['persona']='旅好き'
            run()
            self.assertEqual(calls[6:],[('dialogue',6)])
            current = links(app.load_librarian_cache())
            articles[:0] = [dict(link=f'https://example.org/fresh{i}', title=f'速報{i}', source='news')
                            for i in range(61)]
            refreshed = run(action='dialogue', links=current)
            self.assertEqual(links(refreshed), current)
            self.assertEqual(calls[7:], [('dialogue',7)])
            articles[:] = [a for a in articles if a['link'] != current[0]]
            self.assertFalse(run(action='dialogue', links=current)['success'])
            self.assertEqual(len(calls), 8)

    def test_restore_translation_after_restart_and_shorter_retranslation(self):
        app = self._storage()
        link = 'https://example.org/article'
        app.save_history({'feed':[{'link':link}]})
        media = [dict(type='table',rows=[[[True,'Table-only',1,1]]],after=1,total=1)]
        settings = {'ai_provider':'ollama',app.ai.ENABLED:True,'ollama_model':'demo'}
        with mock.patch.object(app, 'load_settings', return_value=settings), \
             mock.patch.object(app.ai, 'generate', return_value=('{"translated_content":"訳"}','demo',None)) as ai:
            for partial in (True,False):
                payload = dict(url=link,title='Article',full_text='Example',truncated=partial,
                               media=media if partial else [])
                self.assertTrue(self.client.post('/api/translate',json=payload).json['success'])
                self.assertNotIn('Table-only',ai.call_args.args[1])
                app.flush_history()
                app._history_cache = None
                restored = app.load_history()['feed'][0]
                self.assertEqual(restored['translation_truncated'],partial)
                self.assertEqual(restored.get('translation_media',[]),payload['media'])

    def test_bad_translation_title_keeps_previous_title(self):
        app = self._storage()
        link = 'https://example.org/article'
        app.save_history({'feed':[dict(link=link, translated_title='保存済み')]})
        settings = {'ai_provider':'ollama',app.ai.ENABLED:True,'ollama_model':'demo'}
        with mock.patch.object(app,'load_settings',return_value=settings), \
             mock.patch.object(app.ai,'generate') as ai:
            for bad in ('12','["bad"]'):
                ai.return_value = ('{"translated_title":'+bad+',"translated_content":"本文訳"}','demo',None)
                result = self.client.post('/api/translate',json=dict(url=link,title='Title',full_text='Body'))
                self.assertEqual(result.status_code,200)
                self.assertEqual(result.json['translated_title'],'')
                self.assertEqual(result.json['translated_content'],'本文訳')
                self.assertEqual(app.load_history()['feed'][0]['translated_title'],'保存済み')

    def test_background_failure_redacted_and_other_writes_continue(self):
        import threading
        app = self.module
        def fail():
            raise ValueError('secret-example')
        with mock.patch.object(app.applog,'line') as log, \
             mock.patch.object(app,'flush_history',side_effect=fail), \
             mock.patch.object(app,'flush_thumb_cache') as thumbs, \
             mock.patch.object(app.polite,'flush') as polite:
            app._flush_background()
            thumbs.assert_called_once()
            polite.assert_called_once()
            thread = threading.Thread(target=fail,name='secret-example')
            thread.start()
            thread.join()
            messages = str(log.call_args_list)
            self.assertIn('history ValueError',messages)
            self.assertIn('thread ValueError',messages)
            self.assertNotIn('secret-example',messages)

    def test_article_display_limit(self):
        app = self.module
        with mock.patch.object(app, 'is_safe_url', return_value=True), \
             mock.patch.object(app, '_is_known_article', return_value=True), \
             mock.patch.object(app, '_fetch_article_content', return_value=(True, mock.Mock())), \
             mock.patch.object(app, 'prepare_article_html') as prepare:
            for html, expected in [('a'*30000, 'a'*30000), ('b'*30001, 'b'*30000),
                                   ('c'*29995+'<img src="photo">', 'c'*29995)]:
                prepare.return_value = html
                result = self.client.post('/api/article', json={'url':'https://example.org/article'}).json
                self.assertEqual(result['truncated'], len(html) > 30000)
                self.assertEqual(result['content'], expected)

    def test_image_only_librarian(self):
        app = self.module
        with tempfile.TemporaryDirectory() as root, mock.patch.object(app, 'BASE_DIR', root):
            base = Path(root)/'librarians'
            with mock.patch.object(os, 'startfile', create=True) as launch:
                url = '/api/librarians/folder'
                self.assertEqual(self.client.post(url, environ_base={'REMOTE_ADDR':'192.168.1.2'}).status_code, 403)
                launch.assert_not_called()
                self.assertEqual(self.client.post(url).status_code, 204)
                launch.assert_called_once_with(str(base))
            folder = base/'ミケ'
            folder.mkdir()
            (folder/'test.svg').touch()
            self.assertEqual(app.current_librarians(), [])
            (folder/'ミケ.GIF').touch()
            pack, = app.current_librarians()
            self.assertEqual((pack['name'], pack['image'], pack['faces']), ('ミケ', 'ミケ.GIF', {}))
            key = pack['id']
            for name in ('通常.png','喜び.webp','怒り.jpeg','悲しみ.jpg','驚き.gif'):
                (folder/name).touch()
            current, = app.librarians.load_packs(root, {key:'ねこ'})
            self.assertEqual((current['name'], current['image']), ('ねこ','通常.png'))
            self.assertEqual(set(current['faces']), {'joy','anger','sadness','surprise'})
            self.assertEqual(app.librarians.image_file(root,key,'joy'), (str(folder),'喜び.webp','image/webp'))
            self.assertNotIn('_folder', app.librarians.public_info(current))
            for jp,en in [('得意げ','proud'),('大感激','excited'),('ウインク','wink'),('きょとん','puzzled')]:
                for filename in (jp+'.png', en.upper()+'.PNG'):
                    image = folder/filename
                    image.touch()
                    self.assertEqual(app.librarians.load_packs(root)[0]['faces'][en],filename)
                    image.unlink()
            (folder/'通常.png').rename(folder/'neutral.png')
            self.assertEqual(app.librarians.load_packs(root)[0]['image'],'neutral.png')
            (folder/'pack.json').write_text('{"name":"old","image":"ミケ.GIF"}', encoding='utf8')
            (folder/'proud.png').touch()
            self.assertEqual(app.current_librarians()[0]['faces']['proud'], 'proud.png')
            (folder/'pack.json').write_text('{"image":"ミケ.GIF","faces":{"proud":"喜び.webp"}}', encoding='utf8')
            self.assertEqual(app.current_librarians()[0]['faces']['proud'], '喜び.webp')
            (folder/'pack.json').write_text('{', encoding='utf8')
            self.assertEqual(app.current_librarians(), [])

    def test_feed_discovery(self):
        app = self._storage()
        base = 'https://site.example/'
        rss = '<rss version="2.0"><channel><title>News</title><item><title>First</title></item></channel></rss>'
        atom = '<feed xmlns="http://www.w3.org/2005/Atom"><title>Culture</title><entry><title>Books</title></entry></feed>'
        pages = {}
        calls = []
        def get(url, **kwargs):
            calls.append(url)
            self.assertTrue(kwargs['stream'])
            body=pages.get(url,'')
            if isinstance(body,Exception):
                raise body
            code=200 if body else 404
            if isinstance(body,tuple):
                url,body=body
            r=app.requests.Response()
            r.status_code=code
            r.url=url
            if url==base+'links':
                r.headers['Link']='</b.xml>; rel="alternate"; type="application/atom+xml"'
            r._content=body.encode()
            r._content_consumed=True
            return r
        def probe(url=base):
            return self.client.post('/api/probe',json=dict(url=url)).get_json()
        with mock.patch.object(app,'_probe_cache',{}), mock.patch.object(app,'safe_requests_get',side_effect=get):
            pages[base]=(base+'section/home','<html><a href="directory">RSS一覧</a></html>')
            pages[base+'section/directory']='<a href="../a.xml">A</a><a href="/b.xml">B</a><a href="/a.xml#again">RSS</a>'
            pages[base+'a.xml']=rss
            pages[base+'b.xml']=atom
            result=probe()
            self.assertTrue(result['detected'])
            self.assertEqual([(x['title'],x['sample']) for x in result['feeds']],[('News','First'),('Culture','Books')])
            self.assertEqual(probe(),result)
            self.assertEqual(len(calls),4)
            self.assertFalse(probe(base+'a.xml')['detected'])
            pages[base+'other']='<html><link rel="alternate" type="application/atom+xml" href="/b.xml"></html>'
            self.assertEqual(probe(base+'other')['feeds'][0]['title'],'Culture')
            pages[base+'links']='<html><body>Home</body></html>'
            self.assertEqual(probe(base+'links')['feeds'][0]['title'],'Culture')
            pages[base+'none']='<html><head><title>Page</title></head></html>'
            pages[base+'feed']='<html><title>Not RSS</title></html>'
            pages[base+'rss']=rss
            self.assertEqual(probe(base+'none')['feeds'][0]['url'],base+'rss')
            pages[base+'broken']=app.requests.ConnectionError()
            self.assertIn('接続',probe(base+'broken')['error'])
            pages[base+'big']='x'*(3*1024*1024+1)
            self.assertIn('大きい',probe(base+'big')['error'])
            pages[base+'many']='<html>'+''.join(f'<a href="/{i}.xml">RSS</a>' for i in range(50))
            calls.clear()
            self.assertFalse(probe(base+'many')['success'])
            self.assertLessEqual(len(calls),12)
            self.assertFalse(probe('https://user:pass@site.example/')['success'])

    def test_librarian_counts_candidates_and_partial_scores(self):
        app = self._storage()
        articles = [dict(title=f'headline-{i:03}', source=str(i)) for i in range(418)]
        reply = '[{"id":0,"score":9},{"id":1,"score":7},{"id":60,"score":10}]'
        with mock.patch.object(app, 'load_settings', return_value={'ai_provider': 'ollama', 'ai_enabled': True, 'ollama_model': 'demo'}), \
             mock.patch.object(app, 'get_todays_articles', return_value=articles), \
             mock.patch.object(app.ai, 'generate', return_value=(reply, 'test', None)) as send, \
             mock.patch.object(app, 'build_recommendations', return_value=[]), \
             mock.patch.object(app, 'generate_librarian_dialogue', return_value={}), \
             mock.patch.object(app, 'save_librarian_cache') as save:
            result = self.client.post('/api/librarian/recommend', json={}).json
        self.assertEqual(result['total_articles'], 418)
        self.assertEqual(result['candidate_count'], 60)
        self.assertEqual(result['scored_count'], 2)
        self.assertEqual(save.call_args.args[0]['scored_count'], 2)
        self.assertIn('headline-059', send.call_args.args[1])
        self.assertNotIn('headline-060', send.call_args.args[1])

    def test_scrape_requires_separate_opt_in(self):
        app = self._storage()
        url = 'https://example.org/?token=private'
        from bs4 import BeautifulSoup
        soup = BeautifulSoup('<article><a href="/post?key=secret">headline</a></article>', 'html.parser')
        settings = {'ai_provider': 'ollama', 'ai_enabled': True, 'ollama_model': 'demo'}
        with mock.patch.object(app, 'load_settings', return_value=settings), \
             mock.patch.object(app, 'is_safe_url', return_value=True), \
             mock.patch.object(app, '_is_registered_feed', return_value=True), \
             mock.patch.object(app.polite, 'once', return_value=([], 'demo', soup)), \
             mock.patch.object(app.ai, 'generate', return_value=('', 'test', 'offline')) as send:
            for flags in ({}, {'ai_scrape_enabled': False}, {'ai_scrape_enabled': 'true'},
                          {'ai_enabled': False, 'ai_scrape_enabled': True}):
                settings.update(flags)
                self.assertEqual(self.client.post('/api/scrape', json={'url': url}).status_code, 200)
                send.assert_not_called()
            settings['ai_enabled'] = True
            self.client.post('/api/scrape', json={'url': url})
            send.assert_called_once()
            prompt = send.call_args.args[1]
            self.assertIn('headline', prompt)
            self.assertNotIn('private', prompt)
            self.assertNotIn('secret', prompt)

    def test_scrape_permission_saved_as_boolean(self):
        self._storage()
        for value in (True, False):
            result = self.client.post('/api/settings', json={'ai_scrape_enabled': value})
            self.assertTrue(result.json['success'])
            self.assertIs(self.client.get('/api/settings').json['ai_scrape_enabled'], value)
        self.assertEqual(self.client.post('/api/settings', json={'ai_scrape_enabled': 'false'}).status_code, 400)

    def test_concurrent_settings_reads_during_toggles(self):
        from concurrent.futures import ThreadPoolExecutor
        app = self._storage()
        app.save_settings({'ai_enabled': False})

        def read_many():
            for _ in range(80):
                self.assertIsInstance(app.load_settings().get('ai_enabled'), bool)

        with ThreadPoolExecutor(max_workers=4) as pool:
            readers = [pool.submit(read_many) for _ in range(4)]
            for n in range(30):
                result = self.client.post('/api/settings', json={'ai_enabled': bool(n % 2)})
                self.assertEqual(result.status_code, 200)
            for reader in readers:
                reader.result()
        self.assertNotIn(app.SETTINGS_FILE, app._blocked_files)
        self.assertTrue(app.load_settings()['ai_enabled'])

    def test_ai_settings_isolated_and_private(self):
        app = self._storage()
        post = lambda **data: self.client.post('/api/settings', json=data)
        self.assertFalse(self.client.get('/api/settings').json['ai_enabled'])
        self.assertEqual(post(ai_provider='unknown').status_code, 400)
        self.assertEqual(post(ollama_model='demo:cloud').status_code, 400)
        self.assertEqual(post(openrouter_api_key='wrong-provider').status_code, 400)
        key = 'sk-or-' + 'example0' * 4
        self.assertTrue(post(ai_provider='openrouter', openrouter_api_key=key,
                             openrouter_model='demo/model:free', ai_enabled=True).json['success'])
        self.assertTrue(post(ai_scrape_enabled=True).json['success'])
        self.assertTrue(post(ai_provider='ollama', ollama_model='demo:local').json['success'])
        visible = self.client.get('/api/settings')
        self.assertNotIn(key, visible.get_data(as_text=True))
        self.assertTrue(visible.json['openrouter_api_key_set'])
        self.assertFalse(visible.json['ai_scrape_enabled'])
        if sys.platform == 'win32':
            self.assertNotIn(key, Path(app.SETTINGS_FILE).read_text('utf8'))
        self.assertEqual(app.ai_config(app.load_settings()).key, '')
        post(ai_provider='openrouter')
        self.assertEqual(app.ai_config(app.load_settings()).key, key)
        with mock.patch.object(app.ai, 'generate') as send:
            res = self.client.post('/api/ai/test', headers={'X-Shiori-AI': 'ollama'})
            self.assertFalse(res.json['success'])
            post(ai_enabled=False)
            self.assertFalse(self.client.post('/api/ai/test').json['success'])
            send.assert_not_called()

    def test_custom_connection_privacy_and_routes(self):
        app = self._storage()
        post = lambda **kw: self.client.post('/api/settings', json=kw)
        conn = dict(id='custom1', url='https://example.com/v1', model='demo/model', key='test-secret')
        self.assertEqual(self.client.post('/api/settings', json={'connection':conn},
                         environ_base={'REMOTE_ADDR':'192.168.0.2'}).status_code, 403)
        with mock.patch.object(app, '_dpapi_crypt', side_effect=lambda v, protect: v[::-1]):
            self.assertTrue(post(connection=conn, ai_provider='ollama', ollama_model='demo',
                                 ai_enabled=True, ai_layout='mixed', summary_model='@custom1').json['success'])
            self.assertNotIn('test-secret', Path(app.SETTINGS_FILE).read_text(encoding='utf8'))
            visible = self.client.get('/api/settings').json
            self.assertNotIn('custom1_api_key', visible)
            self.assertTrue(visible['custom1_api_key_set'])
            self.assertEqual(app.ai_config(app.load_settings(), 'title_model').provider, 'ollama')
            config = app.ai_config(app.load_settings(), 'summary_model')
            self.assertEqual(config.key, 'test-secret')
            with mock.patch.object(app.ai.requests, 'Session') as factory:
                session = factory.return_value.__enter__.return_value
                response = session.request.return_value
                response.status_code = 200
                response.json.return_value = {'choices':[{'message':{'content':'OK'}}]}
                self.assertEqual(app.ai.generate(config,'hello')[0], 'OK')
                args, kw = session.request.call_args
                self.assertEqual(args, ('POST','https://example.com/v1/chat/completions'))
                self.assertEqual(kw['headers']['Authorization'], 'Bearer test-secret')
                self.assertFalse(kw['allow_redirects'])
            with app.app.test_request_context('/api/summarize'):
                self.assertIsNone(app.ai_config(app.load_settings(),'summary_model'))
            self.assertEqual(post(connection=conn).status_code,409)
            conn.pop('key')
            conn.update(revision=visible['ai_revision'],url='https://other.example/v1')
            self.assertTrue(post(connection=conn).json['success'])
            self.assertFalse(app.ai_config(app.load_settings(),'summary_model').key)

    def test_custom_urls_and_missing_encryption(self):
        app = self._storage()
        for url in ('http://example.com/v1','https://user@example.com/v1','https://a/v1?key=foo',
                    'https://a/../admin','http://localhost.example/v1','https://a:99999'):
            self.assertFalse(app.ai.chat_endpoint(url))
        local = 'http://127.0.0.1:1234/v1/chat/completions'
        self.assertEqual(app.ai.chat_endpoint(local),local)
        with mock.patch.object(app, '_protect_secret', return_value='plaintext'):
            self.assertEqual(self.client.post('/api/settings',json={'connection':dict(
                id='custom1',url=local,model='test',key='demo')}).status_code,503)


    def test_local_only_no_key_no_redirect_or_fallback(self):
        ai = self.module.ai
        config = ai.Config('ollama', ['demo:local'], 'never-send')
        with mock.patch.object(ai.requests, 'Session') as factory:
            session = factory.return_value.__enter__.return_value
            response = session.request.return_value
            response.status_code = 200
            response.json.side_effect = [{'model_info': {'general.architecture': 'demo'}},
                                         {'message': {'content': 'success'}}]
            self.assertEqual(ai.generate(config, 'article')[0], 'success')
            self.assertFalse(session.trust_env)
            self.assertEqual([c.args[1] for c in session.request.call_args_list],
                             [ai.LOCAL + 'show', ai.LOCAL + 'chat'])
            for call in session.request.call_args_list:
                self.assertEqual(call.kwargs['headers'], {})
                self.assertFalse(call.kwargs['allow_redirects'])
            for code, info in [(200, {'remote_host': 'cloud'}), (200, {}), (307, {})]:
                session.request.reset_mock()
                response.status_code = code
                response.json.side_effect = [info]
                self.assertIsNone(ai.generate(config, 'private article')[0])
                session.request.assert_called_once()
                self.assertNotIn('private article', str(session.request.call_args))
            session.request.side_effect = ai.requests.ConnectionError('sensitive')
            result = ai.generate(config, 'private article')
            self.assertIsNone(result[0])
            self.assertNotIn('sensitive', result[2])

    def test_local_status_is_explicit_and_local_only(self):
        app = self._storage()
        ai = app.ai
        url = '/api/ai/feature-status'
        self.client.post('/api/settings', json=dict(ai_enabled=True, **app.AI_ROUTES))
        with mock.patch.object(ai, 'generate', return_value=('こんにちは', ai.QWEN, None)) as gen, \
             mock.patch.object(ai, 'translate_plamo', return_value=(['月曜は休館です。'], None)) as mt, \
             mock.patch.object(ai, '_studio_catalog', return_value=[
                 dict(key=ai.PLAMO, loaded_instances=[]),
                 dict(key=ai.QWEN, loaded_instances=[dict(id=ai.QWEN)])]):
            self.assertEqual(self.client.get(url).json['states'], {ai.PLAMO:'ready', ai.QWEN:'loaded'})
            self.assertEqual(self.client.post(url, json={'model':'unknown'}).status_code, 400)
            self.assertEqual(self.client.post(url, json={'model':ai.QWEN},
                environ_base={'REMOTE_ADDR':'192.168.1.10'}).status_code, 403)
            mt.assert_not_called()
            gen.assert_not_called()
            for model in (ai.PLAMO, ai.QWEN):
                self.assertTrue(self.client.post(url, json={'model':model}).json['success'])
            self.assertEqual(gen.call_args.args[0], ai.Config('lmstudio',[ai.QWEN]))
            self.client.post('/api/settings', json={'ai_enabled':False})
            self.assertFalse(self.client.post(url, json={'model':ai.QWEN}).json['success'])
            gen.assert_called_once()

    def test_ai_layout_preserves_routes_and_blocks_lan_changes(self):
        app = self._storage()
        app.save_settings(dict(ai_enabled=True,ai_provider='ollama',ollama_model='demo',
                               translation_model=app.ai.PLAMO,librarian_model=app.ai.QWEN))
        client = app.app.test_client()
        self.assertEqual(client.get('/api/settings').json['ai_layout'],'mixed')
        self.assertEqual(client.post('/api/settings',json={'ai_layout':'bad'}).status_code,400)
        with app.app.test_request_context('/api/settings',method='POST',json={'ai_layout':'single'},
                                          environ_base={'REMOTE_ADDR':'192.168.1.33'}):
            self.assertEqual(app.post_settings()[1],403)
        self.assertTrue(client.post('/api/settings',json={'ai_layout':'single'}).json['success'])
        data=client.get('/api/settings').json
        self.assertFalse(any(data[k] for k in app.FEATURES))
        self.assertEqual(data['saved_routes']['dialogue_model'],app.ai.QWEN)
        with app.app.test_request_context('/'):
            self.assertEqual(app.ai_config(app.load_settings(),'title_model').provider,'ollama')
        client.post('/api/settings',json={'ai_enabled':False})
        self.assertIsNone(app.ai_config(app.load_settings(),'title_model'))
        client.post('/api/settings',json={'ai_enabled':True,'ai_layout':'mixed'})
        self.assertEqual(client.get('/api/settings').json['title_model'],app.ai.PLAMO)

    def test_progress_scoped_to_active_request(self):
        app = self._storage()
        first = {'X-Shiori-Progress':'a'*32}
        other = {'X-Shiori-Progress':'b'*32}
        client = app.app.test_client()
        def read(headers):
            return client.get('/api/ai/progress', headers=headers).json
        with app.app.test_request_context('/api/translate', method='POST', headers=first):
            app._start_progress()
            app.ai.report_progress('lines', 3, 8)
            self.assertEqual(read(first), dict(stage='lines',done=3,total=8))
            self.assertEqual(read(other), {})
            with app.app.test_request_context('/api/translate', method='POST', headers=other):
                app._start_progress()
                app.ai.report_progress('translate', 1, 4)
                self.assertEqual(read(other)['stage'], 'translate')
                self.assertEqual(read(first)['stage'], 'lines')
            self.assertEqual(read(other), {})
            app.ai.report_progress('load')
            self.assertEqual(read(first), {'stage':'load'})
            app.ai.report_progress('resume')
            self.assertEqual(read(first)['done'], 3)
        self.assertEqual(read(first), {})
        self.assertIsNone(app.ai.progress_sink.get())

    def test_roleplay_speakers_separate_and_idle_on_failure(self):
        app = self._storage()
        packs = [dict(id=n, name=n, persona=n+'の話し方', lines={'idle':[n+'の雑談']})
                 for n in ('松', '梅')]
        cfg = app.ai.Config('lmstudio', ['gemma-3-4b-it-rp-v0.1'])
        articles = [{'title':'白黒のリスを発見'}, {'title':'博物館が新種を公開'}]
        replies = [('「白黒のリス、気になるね。」（笑う）', '', None),
                   ('博物館で99匹見つかったよ。', '', None),
                   ('博物館の新種、見たいな。', '', None), (None, '', 'timeout')]
        with mock.patch.object(app.ai, 'generate', side_effect=replies) as gen:
            lines = app._roleplay_dialogue(cfg,packs,[a['title'] for a in articles],'')
        self.assertEqual(lines, {'松':['白黒のリス、気になるね。','松の雑談'],
                                 '梅':['博物館の新種、見たいな。','梅の雑談']})
        for call in gen.call_args_list:
            self.assertEqual(sum(n in call.kwargs['dialogue_system'] for n in ('松','梅')), 1)
            self.assertEqual(sum(x['title'] in call.args[1] for x in articles), 1)

    def test_roleplay_rejects_mixed_or_unrelated_lines(self):
        app = self._storage()
        for bad in ('白黒のリスは『銀河祭』の主役だ。','梅「白黒のリスだね。」',
                    '面白そうだね。','白黒のリスはDGPの仲間だね。','（白黒のリスを見る）'):
            self.assertFalse(app._roleplay_line(bad,'松','白黒のリスを発見'))
        self.assertFalse(app._roleplay_model('sharp-model'))
        self.assertTrue(app._roleplay_model('x-RP-v1'))

    def test_qwen_dialogue_keeps_speakers_and_headlines_separate(self):
        app = self._storage()
        speakers = ['speaker_a','speaker_b']
        titles = ['Headline_A','Headline_B']
        packs = [dict(id=name, name=name, persona='口調'+name,
                      lines={'idle':['こんにちは。']}) for name in speakers]
        config = app.ai.Config('lmstudio',[app.ai.QWEN])
        with mock.patch.object(app.ai, 'generate', return_value=('{"lines":[{"text":"speaker_b"}]}', '', None)) as gen:
            lines = app._qwen_dialogue(config, packs, titles, '')
            self.assertEqual(gen.call_count, 6)
            for call in gen.call_args_list:
                prompt = call.args[1]
                self.assertEqual(sum(k in prompt for k in speakers), 1)
                self.assertLessEqual(sum(t in prompt for t in titles), 1)
            self.assertEqual(lines['speaker_a'], ['こんにちは。'])

    def test_plamo_target_language(self):
        ai = self.module.ai
        with mock.patch.object(ai, '_ensure_studio', return_value=True), \
             mock.patch.object(ai, '_request', return_value={'choices':[
                {'finish_reason':'stop','message':{'content':'図書館です。'}}]}) as req:
            self.assertEqual(ai.translate_plamo(['A library.'])[0], ['図書館です。'])
            self.assertIn('target_lang=ja',req.call_args.args[2]['messages'][0]['content'])
            req.return_value['choices'][0]['message']['content'] = 'Just English.'
            self.assertIsNone(ai.translate_plamo(['English article. '*10])[0])

    def test_rp_count_and_template_fallback(self):
        app = self._storage()
        config = app.ai.Config('lmstudio',['gemma-3-4b-it-rp-v0.1'])
        pack = dict(id='a',name='司書',persona='〜だわ',lines={'idle':['雑談']})
        titles = ['白黒のリスが話題に','『夜の鉄道』の公開','『山の冒険』が完成','『本屋の猫』が発売']
        with mock.patch.object(app.ai,'generate',side_effect=[('白黒のリス、気になるね。','',None)]+[('無関係な話です。','',None)]*5) as gen:
            lines = app._roleplay_dialogue(config,[pack],titles,'')['a']
        self.assertEqual(gen.call_count,6)
        self.assertEqual(lines[0],'白黒のリス、気になるね。')
        self.assertTrue(all(x['template'] for x in lines[1:4]))
        self.assertEqual(lines[4:],['雑談'])

    def test_social_summary_input_and_duplicates(self):
        app = self._storage()
        soup = app.BeautifulSoup('<article>広告<div class="type_tweet"><span class="tweet">@user 読書会で長編小説を読みました。 https://example.org/</span></div></article>', 'html.parser')
        with mock.patch.object(app,'_fetch_article_content',return_value=(soup,None)):
            self.assertEqual(app.scrape_article_body('https://togetter.com/li/1'),'・読書会で長編小説を読みました。')
        config=app.ai.Config('lmstudio',['qwen3.5-4b'])
        with mock.patch.object(app.ai,'generate',return_value=('{"main":"読書会の概要だよ","detail":"新作を一緒に読んだ。"}','m',None)):
            result=app._local_summary(config,'読書会','新作を一緒に読んだ。','読書会の概要だよ')
            self.assertEqual(result[0],'・新作を一緒に読んだ。')
        with mock.patch.object(app.ai,'generate',return_value=('{"main":"参加者は99人。","detail":"参加者が減り、会場が変更になった。"}','m',None)):
            self.assertIsNone(app._local_summary(config,'読書会','新作を一緒に読んだ。','')[0])

    def test_prompt_scopes_and_old_summary(self):
        app=self._storage()
        ai=app.ai
        link='https://example.org/one'
        app.save_history({'feed':[dict(link=link,title='図書館の開館時間',ai_summary=dict(
            summary='old',summary_version=2,model='old'))]})
        app.save_settings(dict(ai_provider='lmstudio',lmstudio_model=ai.QWEN,ai_enabled=True,
                               ai_hints={'summary_model':'短く'}))
        def ask(refresh=False):
            return self.client.post('/api/summarize',json=dict(url=link,refresh=refresh)).json
        with mock.patch.object(ai,'generate') as generate, \
             mock.patch.object(app,'is_safe_url',return_value=True), \
             mock.patch.object(app,'scrape_article_body',return_value='午後6時から午後8時に変更。'):
            self.assertTrue(self.client.post('/api/settings',json=dict(ai_provider='openrouter',
                            openrouter_api_key='sk-or-v1-'+('x'*64),openrouter_model='demo/test')).json['success'])
            saved=self.client.get('/api/settings').json
            self.assertEqual(saved['ai_prompt_sets']['local']['summary_model'],'短く')
            self.assertNotIn('summary_model',saved['ai_hints'])
            self.assertTrue(ask()['legacy'])
            generate.assert_not_called()
            generate.return_value=('【主旨】開館時間を延長\n• 午後8時まで。','test',None)
            self.assertTrue(ask(True)['success'])
            prompt=generate.call_args.args[1]
            for token in ['【主旨】','15〜25','3〜5項目','各1〜2文','午後8時']:
                self.assertIn(token,prompt)
            for token in [link,'短く','1行40字']:
                self.assertNotIn(token,prompt)
            self.assertFalse(ask()['legacy'])
            generate.assert_called_once()
            self.assertEqual(app.ai_config(dict(app.load_settings(),ai_provider='lmstudio'),'summary_model').hint,'短く')

    def test_daily_shown_librarian_only(self):
        app = self._storage()
        packs = [dict(id=n,name=n,persona='穏やか') for n in ('one','two','three')]
        cfg = app.ai.Config('ollama',['test'])
        with mock.patch.object(app,'current_librarians',return_value=packs), \
             mock.patch.object(app,'load_settings',return_value=dict(librarian_pick='daily')), \
             mock.patch.object(app.ai,'generate',return_value=('{}','test',None)) as gen:
            app.generate_librarian_dialogue([dict(title='新しい本')],cfg)
            prompt = gen.call_args.args[1]
            self.assertEqual(sum(p['id'] in prompt for p in packs),1)
            self.assertNotIn(app.CONVERSATION_RULE,prompt)

    def test_twenty_librarians(self):
        app=self._storage()
        with tempfile.TemporaryDirectory() as root:
            for k in range(20):
                pack=Path(root)/'librarians'/f'p{k}'
                pack.mkdir(parents=True)
                (pack/'pack.json').write_text(app.json.dumps(dict(name=f'司書{k}',persona='穏やか')),encoding='utf8')
            packs=app.librarians.load_packs(root)
            self.assertEqual(len(packs),20)
        cfg=app.ai.Config('ollama',['test'])
        def answer(config,prompt):
            skeleton=app.json.loads(prompt.splitlines()[-1])
            for i,row in enumerate(skeleton['rounds'].values()):
                for j,entry in enumerate(row.values()):
                    entry['text']=('短い問い','別の視点','確認しよう')[j]+str(i)
            return app.json.dumps(skeleton),'test',None
        with mock.patch.object(app.ai,'generate',side_effect=answer) as gen:
            out=app.generate_librarian_dialogue([dict(title=str(t)) for t in range(4)],cfg,packs)
            gen.assert_called_once()
            self.assertEqual(len(out['rounds']),10)
            self.assertEqual(sum(map(len,out['rounds'])),20)
            self.assertTrue(all(len(row)==2 for row in out['rounds']))
            self.assertEqual(set(sum(out['orders'],[])),set(out['cast']))
            self.assertEqual(len(set(group[0] for group in out['orders'])),10)
        with mock.patch.object(app,'current_librarians',return_value=packs):
            self.assertEqual(len(app.shown_librarians(dict(librarian_pick='daily'))),1)
            self.assertEqual(len(app.shown_librarians(dict(librarian_hidden=out['cast'][2:]))),2)

    def test_speaker_rotation_and_voice(self):
        app=self._storage()
        for n in (3,4,5,6,20):
            count=n*(n-1)//2
            groups=app.conversation_groups(list(range(n)),count)
            self.assertEqual(len({frozenset(g) for g in groups}),count)
            self.assertTrue(all(len(set(g))==2 for g in groups))
        elder={'persona':'光の栞。じゃろう'}
        casual={'persona':'だぜ'}
        self.assertTrue(app.mismatched_speech('いただきますぞ。',elder,''))
        self.assertFalse(app.mismatched_speech('湯気に光が映ってきれいじゃな。',elder,''))
        self.assertTrue(app.mismatched_speech('本当なののかしら。',{},''))
        self.assertTrue(app.mismatched_speech('面白いんだぜ。',elder,''))
        self.assertTrue(app.mismatched_speech('情報が流出したのか。',casual,'情報流出か'))
        self.assertFalse(app.mismatched_speech('情報が流出したかもしれないのか。',casual,'情報流出か'))
        self.assertTrue(app.mismatched_speech('対象になったね。',{},'規制の対象へ'))
        self.assertTrue(app.mismatched_speech('情報が流出するなんて。',casual,'情報流出か'))
        self.assertFalse(app.mismatched_speech('流出の可能性があるんだな。',casual,'情報流出か'))

    def test_old_or_edited_voice_keeps_articles(self):
        app=self._storage()
        packs=[{'id':'a','name':'春','persona':'朗らか'}]
        settings={'ai_provider':'ollama'}
        cache=dict(date=app.datetime.now().date().isoformat(),ai_provider='ollama',
                   recommendations=[{'title':'今日の記事'}],dialogue={'cast':['a']})
        with mock.patch.object(app,'shown_librarians',return_value=packs), mock.patch.object(app,'load_settings',return_value=settings), mock.patch.object(app,'load_librarian_cache',return_value=cache):
            def read():
                result=self.client.get('/api/librarian/cache').json
                self.assertEqual(result['recommendations'],cache['recommendations'])
                return result['dialogue']
            self.assertEqual(read(),{})
            cache['voice_revision']=app.dialogue_signature(packs,settings)
            self.assertEqual(read(),cache['dialogue'])
            packs[0]['persona']='おっとり'
            self.assertEqual(read(),{})

    def test_daily_articles_one_line_per_slot(self):
        app=self._storage()
        packs=[dict(id='solo',name='春',persona='穏やか')]
        recs=[dict(title='図書館の話'+str(i)) for i in range(5)]
        def respond(config,prompt,**kwargs):
            if config.provider=='lmstudio':
                number=prompt.split('図書館の話')[-1][0]
                return app.json.dumps(dict(text='図書館の話'+number+'が気になるね。')),'test',None
            obj=app.json.loads(prompt.splitlines()[-1])
            for slot,row in obj['rounds'].items():
                self.assertEqual(list(row),['solo'])
                row['solo']['text']='気になる話だね。'+slot
            return app.json.dumps(obj),'test',None
        for cfg in [app.ai.Config('ollama',['test']),app.ai.Config('lmstudio',['qwen3.5-2b'])]:
            with mock.patch.object(app.ai,'generate',side_effect=respond):
                out=app.generate_librarian_dialogue(recs,cfg,packs)
            self.assertEqual(out['slots'][:5],list(range(5)))
            self.assertEqual(out['subjects'][:5],[r['title'] for r in recs])
            self.assertTrue(all(len(row)==1 for row in out['rounds']))

    def test_three_speakers_keep_order(self):
        app = self._storage()
        packs = [dict(id=n,name=n,persona='穏やか') for n in ('a','b','c')]
        cfg = app.ai.Config('ollama',['test'])
        raw = '{"rounds":{"article1":{"a":"返事は？","c":"別の話題"},"article2":{"c":"地図も見たいな。","b":"まずは駅からの距離ね。","a":"新しい図書館、どこだろう？"}}}'
        with mock.patch.object(app.ai,'generate',return_value=(raw,'test',None)):
            out = app.generate_librarian_dialogue([dict(title='欠けた話題'),dict(title='新しい図書館')],cfg,packs)
            self.assertEqual(out['slots'],[1])
            self.assertEqual([x['text'] for x in out['rounds'][0]],['まずは駅からの距離ね。','地図も見たいな。'])

    def test_five_articles_repair_only_missing(self):
        app=self._storage()
        packs=[dict(id=n,name=n,persona='穏やか') for n in ('春','秋')]
        cfg=app.ai.Config('ollama',['test'])
        calls=[]
        def respond(config,prompt):
            self.assertIn('40字程度', prompt)
            self.assertNotRegex(prompt, '20字ほど|20〜30字|40文字?以内')
            rows=app.json.loads(prompt.splitlines()[-1])['rounds']
            calls.append(list(rows))
            if len(calls)==1:
                del rows['article3']
            for key,row in rows.items():
                row['春']['text']='どこで読めるかな？'+key
                row['秋']['text']='探してみよう。'+key
            return app.json.dumps(dict(rounds=rows)),'test',None
        recs=[dict(title=n) for n in ('同じ','書店','同じ','古書','新刊')]
        with mock.patch.object(app.ai,'generate',side_effect=respond):
            out=app.generate_librarian_dialogue(recs,cfg,packs)
        self.assertEqual(calls[1:],[['article3']])
        self.assertEqual(out['slots'],[0,1,2,3,4,-1,-1,-1,-1])
        self.assertEqual(out['subjects'][:5],[r['title'] for r in recs])
        with mock.patch.object(app.ai,'generate',return_value=(None,'test','rate limit')) as gen:
            self.assertIsNone(app.generate_librarian_dialogue(recs,cfg,packs))
            gen.assert_called_once()

    def test_local_headline_roles(self):
        app = self._storage()
        title = '星空庁、星見社の星図アプリが無許可での配信に当たると同社側に指摘'
        roles = app.headline_roles(title)
        self.assertEqual(roles,('星空庁','星見社','指摘'))
        for line in ('星見社 側が正式に指摘したんだな？','星見社が星空庁に指摘したの？'):
            self.assertTrue(app.reversed_roles(line,roles))
        for line in ('星空庁が星見社に指摘したの？','星見社は指摘されたね。','星見社側が指摘を受けたの？'):
            self.assertFalse(app.reversed_roles(line,roles))
        self.assertTrue(app.reversed_roles('会社が提訴したの？',app.headline_roles('政府が会社を提訴')))
        for title2 in ('会社が政府に提訴された','政府が会社に警告された','政府が会社を提訴か','「政府が会社を提訴」と発言'):
            self.assertIsNone(app.headline_roles(title2))
        cfg = app.ai.Config('lmstudio',[app.LOCAL_DEFAULT])
        lines = ['星図アプリの無許可って？','星見社 側が正式に指摘したんだな？','星見社はどう対応するんだろう？']
        with mock.patch.object(app.ai,'generate',side_effect=[(app.json.dumps(dict(text=t)),'',None) for t in lines]) as gen:
            out = app._conversation(cfg,[dict(id=n,name=n) for n in ('春','秋')],[title],'')
        self.assertEqual([x['text'] for x in out['rounds'][0]],[lines[0],lines[2]])
        self.assertIn('指摘する側＝星空庁',gen.call_args_list[1].args[1])

    def test_local_speech_calendar_and_endings(self):
        app = self._storage()
        today = app.datetime(2026,12,24).date()
        for line in ('嫌になるだぜ。','楽しいだぜ！','2026 年 12 月って、まだ先だわ。','12月はまだ先'):
            self.assertTrue(app.local_speech_issue(line,today),line)
        for line in ('楽しみだぜ','そうだぜ','気になるんだぜ','12月28日はまだ先','来年の12月はまだ先','2027年12月ってまだ先'):
            self.assertIsNone(app.local_speech_issue(line,today),line)
        hint = app.local_speech_hint({},today,'2026-12-10 08:00')
        self.assertIn('2026年12月24日',hint)
        self.assertIn('2026-12-10',hint)
        cfg = app.ai.Config('lmstudio',[app.LOCAL_DEFAULT])
        lines = ['猫の家って広いの？','猫の家が気になるだぜ。','猫の家で遊べるのかな？']
        with mock.patch.object(app.ai,'generate',side_effect=[(app.json.dumps(dict(text=t)),'',None) for t in lines]) as gen:
            out = app._conversation(cfg,[dict(id=n,name=n) for n in ('春','秋')],['猫の家'],'')
        self.assertEqual([x['text'] for x in out['rounds'][0]],[lines[0],lines[2]])
        self.assertIn('疑問形に言い換え',gen.call_args_list[-1].args[1])

    def test_article_tone_and_quiet_replies(self):
        app = self._storage()
        for title,tone in [('番組の卒業発表に寂しがる声','farewell'),('卒業式で合唱',''),
                           ('訃報　受賞した俳優が死去','loss'),('豪雨で避難指示','care'),
                           ('死亡フラグを回避するゲーム',''),('大会で優勝を目指す',''),
                           ('死去の報道を否定','care'),('ゲーム内で大事故',''),('事故物件で発見',''),
                           ('大会で優勝した選手','award'),('新製品を発売','launch'),
                           ('子猫にほっこり','fun'),('【悲報】新しい時計','')]:
            self.assertEqual(app.article_tone(title),tone,title)
        self.assertIn('未確認',app.headline_cue('個人情報が流出か'))
        cfg=app.ai.Config('custom1',['test'])
        pack=dict(id='A',name='司書',persona='',faces={'joy':'a','sadness':'b','excited':'c'})
        def answer(text,face='excited'):
            row={'A':dict(text=text,face=face)}
            return app.json.dumps({'rounds':{'article1':row}}),'test',None
        for title,bad in [('番組の卒業発表','誰が寂しがるのでしょうか？'),('訃報','おーっほっほ！'),('地震発生','楽しみですね！')]:
            with mock.patch.object(app.ai,'generate',side_effect=[answer(bad),answer('知らせを聞くと、寂しいですね。')]) as gen:
                result=app._conversation(cfg,[pack],[title],'')
            self.assertIn('配慮',gen.call_args_list[0].args[1])
            self.assertEqual(result['rounds'][0],[dict(text='知らせを聞くと、寂しいですね。',face='sadness')])
        with mock.patch.object(app.ai,'generate',return_value=answer('見事な優勝ですね。','joy')):
            self.assertEqual(app._conversation(cfg,[pack],['大会で優勝'],'')['rounds'][0][0]['face'],'joy')
        prompt,schema=app.local_turn_prompt(pack,'','避難指示が出た','',True)
        self.assertIn('配慮',prompt)
        self.assertEqual(schema['properties']['face']['enum'],['idle','sadness'])
        cfg=app.ai.Config('lmstudio',['qwen3.5-9b'])
        with mock.patch.object(app.ai,'generate',return_value=None) as gen:
            gen.return_value=(app.json.dumps(dict(text='地震の被害が心配ですね。',face='excited')),'test',None)
            result=app._conversation(cfg,[dict(pack,faces={'excited':'c'})],['地震発生、被害を確認'],'')
            self.assertEqual(result['rounds'][0][0]['face'],'idle')
            self.assertEqual(gen.call_count,1)
        with app.app.test_request_context('/'):
            recs=app.librarian_response(dict(recommendations=[{'title':'訃報'},{'title':'新製品'}])).json['recommendations']
            self.assertTrue(recs[0]['quiet'])
            self.assertNotIn('quiet',recs[1])

    def test_local_proofreading_custom_voices(self):
        app = self._storage()
        self.assertEqual(app.declared_ending(dict(persona='語尾は必ず「ぽよ」。')), 'ぽよ')
        for persona in ('','元気な口調。例「行くぽよ」','語尾は「ぽよ」を使わない。','語尾は「ぽよ」「ぴよ」。'):
            self.assertEqual(app.declared_ending(dict(persona=persona)), '')
        self.assertEqual(app.clean_local_line('『時計』の着용レビューか？ぽよ','','ぽよ'),
                         '『時計』の着用レビューかぽよ？')
        self.assertEqual(app.clean_local_line('どう動かうるの？','',''),'どう動くの？')
        self.assertEqual(app.clean_local_line('本当か？です','','です'),'本当か？です')
        for line in ('『着용レビュー』','「どう動かうる」って？','正解か？ぽよ'):
            self.assertEqual(app.clean_local_line(line,'',''),line)
        self.assertEqual(app.clean_local_line('着용レビュー','着용レビュー',''),'着용レビュー')
        for line in ('기차の話','AとB rather than C','THATも気になる','でも…but本当？'):
            self.assertTrue(app.local_line_issue(line,'','',[]))
            self.assertIsNone(app.local_line_issue(line,line,'',[]))
        for line in ('USBとBluetoothで遊ぶ？','Butterflyという名前'):
            self.assertIsNone(app.local_line_issue(line,'','',['ぴよ']))
        self.assertTrue(app.local_line_issue('面白そうにゃん！','','',['にゃん']))
        self.assertIsNone(app.local_line_issue('面白そうにゃん！','','にゃん',['にゃん']))
        self.assertIsNone(app.local_line_issue('そうは思わん。','','',['わん']))
        self.assertTrue(app.local_line_issue('変わるのかしらわん！','','わん',[]))
        self.assertTrue(app.local_line_issue('気持ち次第かしら？','','わん',[],'離婚したのかしら'))
        self.assertIsNone(app.local_line_issue('気持ち次第かしら？','','',[],'離婚したのかしら'))
        self.assertIsNone(app.local_line_issue('変わるのかしらわん！','','かしらわん',[]))
        self.assertIsNone(app.local_line_issue('楽しみです。','','',['です']))
        self.assertIsNone(app.local_line_issue('新作はねこにゃん！','ねこにゃん','',['にゃん']))
        self.assertTrue(app.local_line_issue('試すぴよ！','','ぽよ',['ぴよ']))
        self.assertTrue(app.local_line_issue('試す？ぽよ','','ぽよ',[]))
        self.assertTrue(app.local_echo('空飛ぶ図書館なの','空飛ぶ図書館ですか'))
        self.assertTrue(app.local_echo('家族とコミュニケーションって個室を作らなかった理由がそれだったの','個室を作らなかった理由がそれだったの'))
        self.assertFalse(app.local_echo('個室を作らなかった理由がそれだったの','それだったの'))
        self.assertTrue(app.local_echo('背中の動きにも追従するって本当にそれだけ柔軟に動くの','パネルって本当にそれだけ柔軟に動くの'))
        self.assertTrue(app.local_echo('踏ん張るって尻で体を支えるってことか','踏ん張るってのは尻で体を支えるってことかでもどんな動きなの'))
        self.assertFalse(app.local_echo('個室を作らなかった理由がそれだったの','家族の時間を大切にしたかったのかな'))
        self.assertFalse(app.local_echo('空飛ぶ図書館なの','空飛ぶ図書館の開館日を知りたい'))

    def test_local_retry_only_bad_reply_for_new_packs(self):
        app = self._storage()
        packs = [dict(id=n,name=n,persona='語尾は必ず「'+e+'」。')
                 for n,e in [('風','ぽよ'),('森','ぴよ')]]
        for model in ('qwen4-test','custom-rp'):
            cfg = app.ai.Config('lmstudio',[model])
            for bad in ('これはbut面白いぴよ。','とても楽しみぽよ。','空飛ぶ図書館ぴよ！','注目だなぜ。','楽しみぽよ！'):
                packs[1]['persona'] = '' if bad=='楽しみぽよ！' else '語尾は必ず「ぴよ」。'
                lines = ['空飛ぶ図書館ぽよ？',bad,'本をどう運ぶぴよ？' if packs[1]['persona'] else '本はどう運ぶの？']
                answers = [(app.json.dumps(dict(text=t)) if model.startswith('qwen') else t,model,None)
                           for t in lines]
                with mock.patch.object(app,'conversation_groups',return_value=[packs]), \
                     mock.patch.object(app.ai,'generate',side_effect=answers) as gen:
                    out=app._conversation(cfg,packs,['空飛ぶ図書館'],'')
                self.assertEqual(gen.call_count,3)
                self.assertIn(lines[0],gen.call_args_list[1].args[1])
                self.assertIn('空飛ぶ図書館？',gen.call_args_list[-1].args[1])
                self.assertEqual([x['text'] for x in out['rounds'][0]],[lines[0],lines[-1]])

    def test_local_conversation(self):
        app = self._storage()
        packs = [dict(id=n,name=n,persona='丁寧') for n in ('春','秋')]
        for model in ['qwen3.5-2b','gemma-3-4b-it-rp-v0.1']:
            cfg = app.ai.Config('lmstudio',[model])
            texts = ['図書館の場所が気になるね。','そうね、地図で確かめたいわ。','博物館はどうかな？']
            answers = [(app.json.dumps(dict(text=t)) if model.startswith('qwen') else t,model,None)
                       for t in texts]+[(None,model,'timeout')]
            with mock.patch.object(app.ai,'generate',side_effect=answers) as gen:
                out = app.generate_librarian_dialogue([dict(title='図書館の場所'),dict(title='博物館の企画')],cfg,packs)
                self.assertEqual(out['rounds'],[[dict(text=t) for t in texts[:2]]])
                reply=gen.call_args_list[1]
                self.assertIn('40字程度',reply.kwargs.get('dialogue_system',reply.args[1]))
                self.assertIn(texts[0],reply.args[1])
                self.assertNotIn(texts[0],gen.call_args_list[2].args[1])

    def test_librarian_frames(self):
        app=self._storage()
        folder=Path(app.SETTINGS_FILE).parent
        pack=folder/'librarians'/'alice'
        pack.mkdir(parents=True)
        (pack/'pack.json').write_text('{}',encoding='utf8')
        app.Image.new('RGB',(1000,4000)).save(pack/'test.png')
        original=(pack/'test.png').read_bytes()
        def change(frame):
            return self.client.post('/api/settings',json={'librarian_frames':{'alice':frame}}).status_code
        frame=dict(mode='free',zoom=1.75,x=.7,y=.13)
        with mock.patch.object(app,'BASE_DIR',str(folder)):
            def facing(value):
                return self.client.post('/api/settings',json={'librarian_facing':{'alice':value}}).status_code
            self.assertEqual(facing('bad'),400)
            self.assertEqual(facing('left'),200)
            self.assertEqual(self.client.get('/api/librarians').json['librarians'][0]['facing'],'left')
            self.assertEqual(facing('fixed'),200)
            self.assertEqual(self.client.get('/api/librarians').json['librarians'][0]['facing'],'fixed')
            self.assertEqual(change(frame),200)
            phone=dict(frame,zoom=2.2,x=.1)
            self.assertEqual(self.client.post('/api/settings',json={'librarian_mobile_frames':{'alice':phone}}).status_code,200)
            self.assertEqual(self.client.post('/api/settings',json={'librarian_mobile_frames':{'alice':dict(phone,x=4)}}).status_code,400)
            for bad in (dict(x=-1),dict(y=2),dict(zoom=0),dict(zoom=4),dict(zoom=True),dict(mode='bad'),dict(extra=1)):
                self.assertEqual(change(dict(frame,**bad)),400)
            for path in ('/api/librarians','/api/librarians?all=1'):
                self.assertEqual(self.client.get(path).json['librarians'][0]['frame'],frame)
                self.assertEqual(self.client.get(path).json['librarians'][0]['mobile_frame'],phone)
            res=self.client.get('/librarian-img/alice?preview=1024')
            with app.Image.open(io.BytesIO(res.data)) as preview:
                self.assertEqual(preview.size,(256,1024))
            self.assertEqual((pack/'test.png').read_bytes(),original)
            for dims,expected in [((4096,4096),(1024,1024)),((4000,1000),(1024,256))]:
                app.Image.new('RGB',dims).save(pack/'test.png')
                res=self.client.get('/librarian-img/alice?preview=1024')
                with app.Image.open(io.BytesIO(res.data)) as preview:
                    self.assertEqual(preview.size,expected)
            self.assertEqual(change(dict(frame,mode='full')),200)
            self.assertIsNone(self.client.get('/api/librarians').json['librarians'][0]['frame'])
            self.assertEqual(self.client.get('/api/librarians').json['librarians'][0]['mobile_frame'],phone)

    def test_portrait_short_edge(self):
        app=self._storage()
        folder=Path(app.SETTINGS_FILE).parent
        with mock.patch.object(app.librarians,'image_file',return_value=(str(folder),'custom.png','image/png')):
            for size,expected in [((1000,4000),(112,448)),((4000,1000),(448,112)),
                                  ((24,18),(24,18)),((100,3000),(34,1024))]:
                photo=folder/'custom.png'
                app.Image.new('RGBA',size).save(photo)
                before=photo.read_bytes()
                with self.client.get('/librarian-img/custom?preview=112&fit=cover') as res:
                    with app.Image.open(io.BytesIO(res.data)) as im:
                        self.assertEqual(im.size,expected)
                self.assertEqual(photo.read_bytes(),before)

    def test_librarian_layout(self):
        self._storage()
        for data in [dict(librarian_layout='D'),dict(librarian_compact='false')]:
            self.assertEqual(self.client.post('/api/settings',json=data).status_code,400)
        for mode in ('A','B','C','auto'):
            data=dict(librarian_layout=mode,librarian_compact=mode=='B')
            self.assertEqual(self.client.post('/api/settings',json=data).status_code,200)
            prefs=self.client.get('/api/librarians?all=1').get_json()
            self.assertEqual((prefs['layout'],prefs['compact']),(mode,mode=='B'))

    def test_librarian_colors_and_preview(self):
        app = self._storage()
        def change(color):
            return self.client.post('/api/settings',json=dict(librarian_colors={'a':color})).status_code
        with mock.patch.object(app.librarians,'load_packs',side_effect=lambda *a:[dict(id='a',color='#abc')]):
            self.assertEqual(change('#345678'),200)
            self.assertEqual(change('url(x)'),400)
            self.assertEqual(app.current_librarians()[0]['color'],'#345678')
            self.assertEqual(change(''),200)
            self.assertEqual(app.current_librarians()[0]['color'],'#abc')
        folder = Path(app.SETTINGS_FILE).parent
        app.Image.new('RGBA',(800,400)).save(folder/'test.png')
        with mock.patch.object(app.librarians,'image_file',return_value=(str(folder),'test.png','image/png')):
            r = self.client.get('/librarian-img/a?preview=180')
            with app.Image.open(io.BytesIO(r.data)) as image:
                self.assertEqual(image.size,(180,90))

    def test_prompt_constraints_and_preview(self):
        app=self._storage()
        packs=[dict(id='a',name='春',persona='明るい'),dict(id='b',name='秋',persona='静か')]
        cfg=app.ai.Config('ollama',['test'])
        raw='{"rounds":{"article1":{"a":"俺は楽しみだ。","b":"本当？"},"break1":{"a":"秋、読んだ？","b":"うん"},"break2":{"a":"新しい図書館、楽しみだね。","b":{"text":"私立図書館もあるのね。"}},"break3":{"a":"図書館いいね。","b":"図書館いいね！"}}}'
        with mock.patch.object(app.ai,'generate',return_value=(raw,'test',None)) as gen:
            out=app.generate_librarian_dialogue([{'title':'図書館'}],cfg,packs)
            self.assertEqual(out,{'cast':['a','b'],'orders':[['a','b']],'subjects':[''],'slots':[-1],'rounds':[[{'text':'新しい図書館、楽しみだね。'},{'text':'私立図書館もあるのね。'}]]})
            self.assertEqual(gen.call_count,2)
            self.assertIn(app.CONVERSATION_RULE,gen.call_args.args[1])
            self.assertIn(app.VOICE_RULE,gen.call_args.args[1])
        info=app.prompt_info()
        for label in ('dialogue','rp','qwen'):
            self.assertIn(app.VOICE_RULE,info[label])
        for label in ('title','translation','summary','librarian','dialogue'):
            self.assertIn('〈編集欄〉',info[label])
        self.assertIn('target_lang=ja',info['plamo'][0]['content'])
        for body in [dict(ai_prompt_sets={'local':{'summary_model':'a'*801}}),
                     dict(ai_prompt_sets={'bad':{}}),dict(ai_prompt_sets={'standard':{'bad':'text'}})]:
            self.assertEqual(self.client.post('/api/settings',json=body).status_code,400)
        for body in [dict(ai_prompt_sets={}),dict(librarian_prompt='new')]:
            self.assertEqual(self.client.post('/api/settings',json=body,
                             environ_base={'REMOTE_ADDR':'192.168.1.42'}).status_code,403)

    def test_summary_cache_refresh_and_failure(self):
        app = self._storage()
        item = {'link':'https://example.org/story','title':'news'}
        app.save_history({'feed':[item]})
        self.client.post('/api/settings', json={'ai_provider':'ollama','ollama_model':'demo','ai_enabled':True})
        def ask(refresh=False):
            return self.client.post('/api/summarize', json={'url':item['link'],'refresh':refresh})
        with mock.patch.object(app, 'is_safe_url',return_value=True), mock.patch.object(app, 'scrape_article_body',return_value='body') as scrape, mock.patch.object(app.ai,'generate') as generate:
            generate.return_value = ('first\n（39字）','demo',None)
            self.assertTrue(ask().json['stored'])
            app.flush_history()
            app._history_cache = None
            self.assertTrue(ask().json['cached'])
            generate.assert_called_once()
            scrape.assert_called_once()
            generate.return_value = (None,None,'oops')
            self.assertFalse(ask(True).json['success'])
            self.assertEqual(ask().json['summary'],'first')
            generate.return_value = ('second','demo',None)
            self.assertEqual(ask(True).json['summary'],'second')
            self.assertEqual(ask().json['summary'],'second')
            self.client.post('/api/settings',json={'save_ai_summary':False})
            self.assertFalse(ask().json['stored'])
            with app._summary_locks[hash(item['link']) % len(app._summary_locks)]:
                self.assertEqual(ask().status_code,409)

    def test_hint_preview_local_only(self):
        app = self._storage()
        ai = app.ai
        url = '/api/ai/try-hint'
        data = dict(role='summary_model', model=ai.QWEN, hint='短く')
        self.client.post('/api/settings',json={'ai_enabled':True})
        with mock.patch.object(ai,'installed_models',return_value=([{'key':ai.QWEN}],None)), mock.patch.object(ai,'generate',return_value=('例','demo',None)) as gen:
            self.assertEqual(self.client.post(url,json=data,environ_base={'REMOTE_ADDR':'192.168.1.4'}).status_code,403)
            self.assertFalse(self.client.post(url,json=dict(data,model='unknown')).json['success'])
            gen.assert_not_called()
            self.assertTrue(self.client.post(url,json=data).json['success'])
            config,prompt = gen.call_args.args
            self.assertEqual(config.provider,'lmstudio')
            self.assertIn('短く',prompt)

    def test_five_roles_and_installed_models(self):
        app = self._storage()
        ai = app.ai
        key = ai.QWEN + '@q8_0'
        catalog = [dict(key=k, type='llm', format='gguf', size_bytes=100, loaded_instances=[])
                   for k in [key, ai.QWEN+'@q4_k_m',ai.HY_MT,'qwen3.5-4b']]
        with mock.patch.object(ai, '_studio_catalog', return_value=catalog):
            result = self.client.get('/api/ai/installed').json
            self.assertTrue(result['success'])
            self.assertIn(ai.QWEN, [m['key'] for m in result['models']])
            self.assertEqual(self.client.get('/api/ai/installed', environ_base={'REMOTE_ADDR':'192.168.1.4'}).status_code, 403)
            roles = dict(translation_model=ai.PLAMO, title_model=ai.HY_MT, summary_model=key,
                         librarian_model=ai.QWEN, dialogue_model='qwen3.5-4b')
            self.assertTrue(self.client.post('/api/settings', json=dict(roles, ai_enabled=True,
                local_temperatures={key:0.6})).json['success'])
            for role, model in roles.items():
                config=app.ai_config(app.load_settings(),role)
                self.assertEqual(config.models,[model])
                self.assertEqual(config.temperature,0.6 if role=='summary_model' else 0.2)
            for bad in [{'summary_model':ai.PLAMO},{'dialogue_model':ai.HY_MT},{'title_model':'unknown'},
                        {'local_temperatures':{key:-1}}]:
                self.assertEqual(self.client.post('/api/settings', json=bad).status_code,400)

    @mock.patch('ai_backends.installed_models', return_value=([],None))
    def test_feature_routes(self, _catalog):
        app = self._storage()
        ai = app.ai
        settings = dict(ai_provider='ollama', ollama_model='default', ai_enabled=True,
                        translation_model=ai.PLAMO, librarian_model=ai.QWEN)
        self.assertTrue(self.client.post('/api/settings', json=settings).json['success'])
        saved = app.load_settings()
        self.assertEqual(app.ai_config(saved).models, ['default'])
        for role, model in app.AI_ROUTES.items():
            self.assertEqual(app.ai_config(saved, role), ai.Config('lmstudio', [model]))
            self.assertIsNone(app.ai_config(dict(saved, ai_enabled=False), role))
            self.assertEqual(self.client.post('/api/settings', json={role:'invalid'}).status_code, 400)
            self.assertEqual(self.client.post('/api/settings', json={role:''},
                environ_base={'REMOTE_ADDR':'192.168.1.22'}).status_code, 403)
        with mock.patch.object(ai, 'generate') as generate, mock.patch.object(ai, 'translate_plamo', return_value=(None,'offline')):
            result = self.client.post('/api/translate', json={'url':'https://example.org','title':'News'})
            self.assertFalse(result.json['success'])
            self.client.post('/api/settings', json={'translation_model':''})
            result = self.client.post('/api/translate', json={'url':'https://example.org','title':'News'},
                                      headers={'X-Shiori-Model':ai.PLAMO})
            self.assertFalse(result.json['success'])
            generate.assert_not_called()

    def test_plamo_raw_translation_and_chunks(self):
        app = self._storage()
        self.client.post('/api/settings', json=dict(ai_enabled=True, translation_model=app.ai.PLAMO))
        article = {'url':'https://example.org','title':'News','full_text':'A story. ' * 400}
        with mock.patch.object(app.ai, 'translate_plamo', side_effect=lambda parts: (parts, None)) as translate:
            r = self.client.post('/api/translate', json=article).json
            self.assertTrue(r['success'])
            self.assertEqual(r['model'], app.ai.PLAMO)
            parts = translate.call_args.args[0]
            self.assertEqual(parts[0], 'News')
            self.assertLessEqual(max(map(len, parts)), 1600)
            self.assertEqual(r['translated_content'].count('A story.'), 400)

    def test_lmstudio_legacy_qwen_stays_on_q4(self):
        ai = self.module.ai
        key = ai.QWEN
        q4 = key + '@q4_k_m'
        q8 = key + '@q8_0'
        def model(k):
            return dict(key=k, type='llm', format='gguf', size_bytes=10, loaded_instances=[dict(id=k)])
        self.assertTrue(ai.valid_model('lmstudio', q4))
        self.assertFalse(ai.valid_model('openrouter', q4))
        self.assertIsNone(ai._studio_entry([model(q8)], key))
        with mock.patch.object(ai, '_studio_catalog', return_value=[model(q8), model(q4)]), \
             mock.patch.object(ai, '_request', return_value={'output':[{'type':'message','content':'ok'}]}) as send:
            self.assertEqual(ai.studio_status([key])[key], 'loaded')
            self.assertEqual(ai.generate(ai.Config('lmstudio',[key]), 'test'), ('ok', key, None))
            self.assertEqual(send.call_args.args[2]['model'], q4)

    def test_lmstudio_requires_loaded_local_gguf(self):
        app = self._storage()
        ai = app.ai
        self.client.post('/api/settings', json={'ai_provider': 'lmstudio', 'lmstudio_model': 'demo',
                                                'ai_enabled': True})
        config = app.ai_config(app.load_settings())
        self.assertEqual(config.key, '')
        entry = dict(type='llm', format='gguf', size_bytes=100, loaded_instances=[dict(id='demo')],
                     capabilities={'reasoning': {'allowed_options': ['on', 'off']}})
        with mock.patch.object(ai.requests, 'Session') as factory:
            session = factory.return_value.__enter__.return_value
            response = session.request.return_value
            response.status_code = 200
            for invalid in (dict(entry, loaded_instances=[]), dict(entry, type='embedding'),
                            dict(entry, remote_host='cloud'), dict(entry, format='remote')):
                session.request.reset_mock()
                response.json.return_value = {'models': [invalid]}
                self.assertIsNone(ai.generate(config, 'article')[0])
                session.request.assert_called_once()
                self.assertEqual(session.request.call_args.args, ('GET', ai.STUDIO + '/api/v1/models'))
            response.json.side_effect = [{'models': [entry]}, {'output': [{'type': 'message', 'content': 'OK'}]}]
            self.assertEqual(ai.generate(config, 'sample')[0], 'OK')
            self.assertEqual(session.request.call_args.args, ('POST', ai.STUDIO + '/api/v1/chat'))
            body = session.request.call_args.kwargs['json']
            self.assertEqual(body['reasoning'], 'off')
            self.assertFalse(body['store'])
            self.assertFalse(body['integrations'])
            self.assertFalse(session.request.call_args.kwargs['allow_redirects'])
            self.assertFalse(session.request.call_args.kwargs['headers'])
            self.assertFalse(session.trust_env)

    def test_router_request_and_errors(self):
        ai = self.module.ai
        config = ai.Config('openrouter', ['demo/model:free'], 'sk-or-test')
        with mock.patch.object(ai.requests, 'Session') as factory:
            session = factory.return_value.__enter__.return_value
            response = session.request.return_value
            response.status_code = 200
            response.json.return_value = {'choices': [{'message': {'content': 'ok'}}]}
            self.assertEqual(ai.generate(config, 'hello')[0], 'ok')
            call = session.request.call_args
            self.assertEqual(call.args[1], ai.ROUTER)
            self.assertEqual(call.kwargs['headers']['Authorization'], 'Bearer sk-or-test')
            self.assertFalse(call.kwargs['allow_redirects'])
            self.assertFalse(call.kwargs['json']['provider']['allow_fallbacks'])
            for code in (302, 401, 402, 429, 503):
                response.status_code = code
                result = ai.generate(config, 'private article')
                self.assertIsNone(result[0])
                self.assertNotIn(config.key, result[2])
                self.assertNotIn('private article', result[2])

    def test_provider_connection_flow(self):
        app = self._storage()
        with mock.patch.object(app.ai.requests, 'Session') as factory:
            req = factory.return_value.__enter__.return_value.request
            req.return_value.status_code = 200
            req.return_value.json.side_effect = [
                {'models': [{'name': 'demo:latest'}, {'name': 'demo:cloud'},
                            {'name': 'alias', 'remote_host': 'cloud'}]},
                {'model_info': {'general.architecture': 'demo'}},
                {'message': {'content': 'OK'}},
                {'choices': [{'message': {'content': 'OK'}}]},
            ]
            self.assertEqual(self.client.get('/api/ai/local-models').json['models'], ['demo:latest'])
            for provider, extra in [('ollama', dict(ollama_model='demo:latest')),
                                    ('openrouter', dict(openrouter_api_key='sk-or-0123456789abcdef',
                                                        openrouter_model='demo/model'))]:
                self.client.post('/api/settings', json=dict(ai_provider=provider, ai_enabled=True, **extra))
                result = self.client.post('/api/ai/test', headers={'X-Shiori-AI': provider})
                self.assertTrue(result.json['success'])
                self.assertEqual(req.call_args.kwargs['json']['messages'][0]['content'], 'Reply with just OK.')

    def test_character_references_in_feed_text(self):
        clean = self.module.clean_html
        self.assertEqual(clean('記事 [&#8230;] &#x2026; &hellip; &amp;#8230;'), '記事 […] … … …')
        self.assertEqual(clean('&lt;b&gt;本文&lt;/b&gt;&nbsp;&amp; 続き'), '本文 & 続き')
        self.assertEqual(clean('A & B?x=1&copy=2'), 'A & B?x=1&copy=2')

    def test_previous_version_history_text(self):
        app = self._storage()
        path = Path(app.HISTORY_FILE)
        raw = b'{"feed":[{"link":"https://example.org/?a=1&b=2","full_summary":"NASA [&#8230;]"}]}'
        path.write_bytes(raw)
        item = app.load_history()['feed'][0]
        self.assertEqual(item['full_summary'], 'NASA […]')
        self.assertEqual(item['link'], 'https://example.org/?a=1&b=2')
        app.flush_history()
        self.assertEqual(path.read_bytes(), raw)

    def test_read_all_committed_before_success(self):
        a = self._storage()
        urls = [f'https://example.org/{i}' for i in range(10181)]
        many = '/api/read/mark_many'
        self.assertEqual(self.client.post(many,json={'urls':urls+urls[:2]}).json['count'],len(urls))
        a._read_cache = None
        self.assertEqual(a.load_read(),urls)
        with mock.patch.object(a.os,'replace',side_effect=PermissionError()):
            self.assertEqual(self.client.post(many,json={'urls':['more']}).status_code,503)
            self.assertEqual(self.client.post('/api/read/mark',json={'url':'one'}).status_code,503)
        self.assertEqual(a.load_read(),urls)
        self.assertTrue(self.client.post('/api/read/mark',json={'url':'one'}).json['success'])
        a._read_cache = None
        self.assertEqual(a.load_read(),urls+['one'])

    def test_unsubscribed_and_future_picks(self):
        a = self._storage()
        url = 'https://example.org/rss'
        now = a.datetime.now().strftime('%Y-%m-%d %H:%M')
        item = dict(link=url+'/a', title='news', date=now)
        a.merge_and_trim(url,[item,dict(item,link=url+'/b',date='2099-12-29 00:01')])
        cache = dict(date=now[:10],recommendations=[item])
        with mock.patch.object(a,'_registered_feed_urls',return_value={url}) as registered, \
             mock.patch.object(a,'load_librarian_cache',return_value=cache):
            self.assertEqual(a.get_todays_articles(),[item])
            registered.return_value = set()
            self.assertFalse(a.get_todays_articles())
            self.assertFalse(self.client.get('/api/librarian/cache').json['success'])
            self.assertEqual(len(a.load_history()[url]),2)

    def test_feed_correction_and_no_permalink(self):
        a = self._storage()
        url = 'https://example.org/feed'
        def fetch(items):
            feed=a.feedparser.parse('<rss version="2.0"><channel><title>Site</title>'+items+'</channel></rss>')
            with mock.patch.object(a,'is_safe_url',return_value=True), \
                 mock.patch.object(a,'_is_registered_feed',return_value=True), \
                 mock.patch.object(a.polite,'once',return_value=(feed,None)):
                return self.client.post('/api/fetch',json={'url':url}).json
        items=''.join(f'<item><title>news{i}</title><guid isPermaLink="false">{i}</guid></item>' for i in (1,2))
        rows=fetch(items)['articles']
        self.assertEqual(len({x['link'] for x in rows}),2)
        self.assertTrue(all(x['link'].startswith('urn:shiori:') for x in rows))
        self.assertEqual(fetch(items)['articles'],rows)
        rows[0].update(translated_title='訳',ai_summary={'summary':'前の要約'},translated_content='本文')
        a.save_history({url:rows})
        self.assertIn('ai_summary',fetch(items)['articles'][0])
        result=fetch(items.replace('news1','corrected'))['articles']
        self.assertEqual(len(result),2)
        self.assertEqual(result[0]['title'],'corrected')
        self.assertFalse({'translated_title','translated_content','ai_summary'} & result[0].keys())
        self.assertFalse(fetch('<item>')['success'])

    def test_invalid_title_batch_never_saved(self):
        a=self._storage()
        item={'link':'https://example.org/news','title':'News'}
        a.save_history({'source':[item]})
        with mock.patch.object(a,'load_settings',return_value={a.ai.ENABLED:True,'ai_provider':'ollama','ollama_model':'demo'}), \
             mock.patch.object(a.ai,'generate') as generate:
            def run(raw):
                generate.return_value=(raw,'demo',None)
                return self.client.post('/api/translate_titles',json={'articles':[dict(title='News',url=item['link'])]}).json
            for data in ('[]','[{"id":0,"translated_title":["a"]}]','[{"id":0,"translated_title":" "}]','[{"id":1,"translated_title":"a"}]'):
                self.assertFalse(run(data)['success'])
                self.assertNotIn('translated_title',item)
            self.assertTrue(run('[{"id":0,"translated_title":"ニュース"}]')['success'])
            self.assertEqual(item['translated_title'],'ニュース')

    def test_two_screens(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        app = self._storage()
        folder = Path(app.HISTORY_FILE).parent
        def race(url, bodies, headers=None):
            barrier = threading.Barrier(2, timeout=5)
            def send(body):
                client = app.app.test_client()
                barrier.wait()
                return client.post(url, json=body, headers=headers)
            with ThreadPoolExecutor(2) as pool:
                return list(pool.map(send, bodies))

        with (mock.patch.object(app, 'FEEDS_FILE', str(folder/'feeds.json')),
              mock.patch.object(app, 'FEEDS_BACKUP_FILE', str(folder/'feeds.json.bak')),
              mock.patch.object(app, 'BOOKMARKS_BACKUP_FILE', str(folder/'bookmarks.json.bak')),
              mock.patch.object(app, 'create_article_archive', return_value=None) as archive,
              mock.patch.object(app.fav_thumbs, 'on_add') as add,
              mock.patch.object(app.fav_thumbs, 'on_remove') as remove):
            configs = [dict(categories=[dict(name=n, feeds=[])]) for n in ('pc', 'phone')]
            headers = {'If-Match': self.client.get('/api/feeds').headers['ETag']}
            replies = race('/api/feeds/save', configs, headers)
            codes = [r.status_code for r in replies]
            self.assertEqual(sorted(codes), [200, 409])
            self.assertEqual(self.client.post('/api/feeds/save', json=configs[0]).status_code, 409)
            self.assertEqual(app.load_feeds(), configs[codes.index(200)])
            article = dict(link='https://example.org/old')
            self.assertEqual(self.client.post('/api/bookmarks/toggle', json=article).status_code, 409)
            for state in (True, False):
                results = race('/api/bookmarks/set', [dict(article=article, bookmarked=state)] * 2)
                self.assertEqual(sorted(r.json['changed'] for r in results), [False, True])
                self.assertEqual(len(app.load_bookmarks()), int(state))
                if state:
                    app.merge_and_trim('feed', [dict(article, ai_summary='keep')])
                    new = [dict(link=str(i), date='2026') for i in range(101)]
                    kept = app.merge_and_trim('feed', new)
                    self.assertEqual(len(kept), 101)
                    self.assertEqual(kept[-1]['ai_summary'], 'keep')
            for fn in (archive, add, remove):
                fn.assert_called_once()
            Path(app.BOOKMARKS_FILE).write_bytes(b'{')
            self.assertEqual(len(app.merge_and_trim('feed', [dict(link='extra')])), 102)

    def test_protect_feed_files(self):
        app = self._storage()
        folder = Path(app.HISTORY_FILE).parent
        main, backup = folder/'feeds.json', folder/'feeds.json.bak'
        with (mock.patch.object(app, 'FEEDS_FILE', str(main)),
              mock.patch.object(app, 'FEEDS_BACKUP_FILE', str(backup))):
            main.write_bytes(b'{"categories":[null]}')
            for raw in (b'{"categories":[{"name":"safe","feeds":[]}]}', b'{'):
                backup.write_bytes(raw)
                response = self.client.get('/api/feeds')
                self.assertEqual(response.headers['X-Shiori-Read-Only'], '1')
                self.assertEqual(len(response.json['categories']), int(len(raw)>1))
                self.assertIn('feeds.json', self.client.get('/api/history/status').json['blocked'])
                result = self.client.post('/api/feeds/save', json={'categories': []},
                                          headers={'If-Match': response.headers['ETag']})
                self.assertEqual(result.status_code, 503)
                self.assertEqual(main.read_bytes(), b'{"categories":[null]}')
                self.assertEqual(backup.read_bytes(), raw)

    def test_damaged_history_survives_updates(self):
        app = self._storage()
        path = Path(app.HISTORY_FILE)
        for raw in (b'{', b'[]', b'{"feed":[{}]}', b'\xff'):
            app._blocked_files.clear()
            app._history_cache = None
            path.write_bytes(raw)
            app.merge_and_trim('feed', [{'link': 'new'}])
            app.flush_history()
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(self.client.get('/api/history/status').json['blocked'], [path.name])

    def test_permission_error_blocks_history(self):
        app = self._storage()
        with mock.patch.object(app, 'open', create=True, side_effect=PermissionError):
            app.load_history()
        app.save_history({})
        app.flush_history()
        self.assertFalse(Path(app.HISTORY_FILE).exists())
        self.assertIn(app.HISTORY_FILE, app._blocked_files)

    def test_retry_after_failed_replace(self):
        app = self._storage()
        path = Path(app.HISTORY_FILE)
        path.write_bytes(b'{}')
        app.merge_and_trim('feed', [{'link': 'new'}])
        with mock.patch.object(app.os, 'replace', side_effect=PermissionError):
            app.flush_history()
        self.assertEqual(path.read_bytes(), b'{}')
        self.assertTrue(app._history_dirty)
        self.assertEqual(self.client.get('/api/history/status').json['failed'], [path.name])
        app.flush_history()
        app._history_cache = None
        self.assertEqual(app.load_history()['feed'], [{'link': 'new'}])
        self.assertFalse(app._history_dirty or app._write_errors)

    def test_other_unreadable_files_preserved(self):
        app = self._storage()
        paths = [Path(p) for p in (app.READ_FILE, app.SETTINGS_FILE, app.BOOKMARKS_FILE)]
        for path in paths:
            path.write_bytes(b'{')
        self.client.post('/api/read/mark', json={'url': 'test'})
        self.assertEqual(self.client.post('/api/settings', json={'theme': 'light'}).status_code, 503)
        self.assertEqual(self.client.post('/api/bookmarks/set', json={'article': {'link': 'https://example.org/'}, 'bookmarked': True}).status_code, 503)
        for path in paths:
            self.assertEqual(path.read_bytes(), b'{')
            self.assertIn(str(path), app._blocked_files)

    def test_register_refresh_bookmark_and_reload(self):
        app = self._storage()
        folder = Path(app.HISTORY_FILE).parent
        url = 'https://example.org/feed'
        link = 'https://example.org/article'
        cfg = {'categories': [{'name': 'Example', 'feeds': [{'url': url, 'name': 'Site'}]}]}
        feed = app.feedparser.parse(f'<rss version="2.0"><channel><title>Site</title><item><title>Item</title><link>{link}</link></item></channel></rss>')
        with (mock.patch.object(app, 'FEEDS_FILE', str(folder/'feeds.json')),
              mock.patch.object(app, 'FEEDS_BACKUP_FILE', str(folder/'feeds.json.bak')),
              mock.patch.object(app, 'BOOKMARKS_BACKUP_FILE', str(folder/'bookmarks.json.bak')),
              mock.patch.object(app, 'is_safe_url', return_value=True),
              mock.patch.object(app.polite, 'once', return_value=(feed, None)),
              mock.patch.object(app, 'create_article_archive', return_value=None),
              mock.patch.object(app.fav_thumbs, 'on_add')):
            self.assertTrue(self.client.post('/api/feeds/save', json=cfg, headers={'If-Match': self.client.get('/api/feeds').headers['ETag']}).json['success'])
            for _ in range(2):
                result = self.client.post('/api/fetch', json={'url': url}).json
                self.assertTrue(result['success'], result)
                self.assertEqual(len(result['articles']), 1)
            self.assertEqual(self.client.post('/api/bookmarks/set', json={'article': {'link': link}, 'bookmarked': True}).status_code, 200)
            self.client.post('/api/read/mark', json={'url': link})
            app.flush_history()
            app._history_cache = app._read_cache = None
            self.assertEqual(self.client.get('/api/feeds').json, cfg)
            self.assertEqual(self.client.get('/api/bookmarks').json[0]['link'], link)
            self.assertEqual(self.client.get('/api/read').json, [link])
            self.assertEqual(app.load_history()[url][0]['link'], link)

    def _basic(self, username='shiori', password='correct-password'):
        token = base64.b64encode(f'{username}:{password}'.encode()).decode()
        return {'Authorization': 'Basic ' + token}

    def _lan_settings(self):
        return {
            'lan_enabled': True,
            'wifi_username': 'shiori',
            'wifi_password': 'correct-password',
        }

    def test_connection_cards(self):
        app = self.module
        with mock.patch.object(app, 'load_settings', return_value=self._lan_settings()), \
             mock.patch.object(app, '_LAN_LISTENING', True), \
             mock.patch.object(app, '_home_ip', return_value='192.168.1.7'), \
             mock.patch.object(app, '_tailscale_ip', return_value='100.100.1.2') as vpn:
            r = self.client.get('/api/wifi_ip')
            self.assertIn('no-store', r.headers['Cache-Control'])
            self.assertEqual([a['url'] for a in r.json['addresses']], ['http://192.168.1.7:5959','http://100.100.1.2:5959'])
            self.assertTrue(all(a['qr'].startswith('data:image/png;base64,') for a in r.json['addresses']))
            vpn.return_value = None
            self.assertEqual(len(self.client.get('/api/wifi_ip').json['addresses']),1)
            vpn.return_value = ''
            self.assertEqual(self.client.get('/api/wifi_ip').json['addresses'][1]['qr'],'')
            with mock.patch.object(app, '_LAN_LISTENING', False):
                self.assertEqual(self.client.get('/api/wifi_ip').json['addresses'],[])
            remote = {'REMOTE_ADDR':'192.168.1.2'}
            self.assertEqual(self.client.get('/api/wifi_ip',headers=self._basic(),environ_base=remote).status_code,403)
            for path in ['/static/shiori.png','/static/shiori.webmanifest']:
                with self.client.get(path,environ_base=remote) as image:
                    self.assertEqual(image.status_code,200)
            for path in ['/','/api/settings','/static/fonts/fonts.css']:
                self.assertEqual(self.client.get(path,environ_base=remote).status_code,401)

    def test_tailscale_address(self):
        app = self.module
        with mock.patch.object(app.os.path,'isfile',return_value=True), mock.patch.object(app.subprocess,'check_output') as status:
            for state,online,ip,expected in [('Stopped',False,'100.70.0.1',''), ('Running',False,'100.70.0.1',''),
                                             ('Running',True,'192.168.1.8',''), ('Running',True,'100.70.0.1','100.70.0.1')]:
                status.return_value = app.json.dumps(dict(BackendState=state,Self=dict(Online=online),TailscaleIPs=['::1',ip]))
                self.assertEqual(app._tailscale_ip(),expected)
            status.side_effect = OSError()
            self.assertEqual(app._tailscale_ip(),'')

    def test_html_csp_and_request_limit(self):
        response = self.client.get('/', headers={'Host': 'localhost'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get('Content-Security-Policy'), "img-src 'self' data: blob:")
        self.assertEqual(self.module.app.config['MAX_CONTENT_LENGTH'], 16 * 1024 * 1024)

    def test_image_signatures_allow_raster_and_ico_only(self):
        self.assertEqual(self.module._raster_content_type(b'\x00\x00\x01\x00more'), 'image/x-icon')
        self.assertEqual(self.module._raster_content_type(b'\x89PNG\r\n\x1a\nmore'), 'image/png')
        self.assertEqual(self.module._raster_content_type(b'<html>not an image</html>'), '')
        self.assertNotIn('image/svg+xml', self.module._IMG_ALLOWED_TYPES)

    def test_download_rejects_spoofed_image_content_type(self):
        class FakeResponse:
            status_code = 200
            headers = {'Content-Type': 'image/jpeg'}
            def iter_content(self, chunk_size=None):
                yield b'\xff\xd8\xff<html>not an image</html>'
            def close(self):
                pass

        with mock.patch.object(self.module, 'is_safe_url', return_value=True), \
             mock.patch.object(self.module.polite, 'backoff_left', return_value=0), \
             mock.patch.object(self.module.polite, 'note_response', return_value=False), \
             mock.patch.object(self.module, 'safe_requests_get', return_value=FakeResponse()):
            with self.assertRaises(self.module._ImgFetchError):
                self.module._download_image('https://example.test/fake.jpg')

    def test_imgproxy_has_nosniff_and_separate_article_cache(self):
        png = b'\x89PNG\r\n\x1a\nminimal'
        with mock.patch.object(self.module, 'is_safe_url', return_value=True), \
             mock.patch.object(self.module, '_download_image', return_value=(png, 'image/png')), \
             mock.patch.object(self.module, '_shrink_image', side_effect=RuntimeError('no resize')):
            response = self.client.get('/api/imgproxy?kind=article&w=1600&url=https%3A%2F%2Fimg.test%2Fa.png',
                                       headers={'Host': 'localhost'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertIn(self.module.ARTICLE_IMG_CACHE_DIR,
                      self.module._img_cache_path('https://img.test/a.png', 1600, 'article'))
        self.assertIn(self.module.IMG_CACHE_DIR,
                      self.module._img_cache_path('https://img.test/a.png', 400, 'thumb'))

    def test_favicon_failure_is_cached(self):
        origin = 'https://favicon-failure.test'
        self.module._favicon_failures = {}
        with mock.patch.object(self.module, '_is_registered_feed', return_value=True), \
             mock.patch.object(self.module, '_feed_origin', return_value=origin), \
             mock.patch.object(self.module.polite, 'robots_allows', return_value=True), \
             mock.patch.object(self.module, '_download_image', side_effect=self.module._ImgFetchError(404)) as download:
            first = self.client.get('/api/favicon?url=https%3A%2F%2Ffeed.test%2Frss', headers={'Host': 'localhost'})
            second = self.client.get('/api/favicon?url=https%3A%2F%2Ffeed.test%2Frss', headers={'Host': 'localhost'})
        self.assertEqual((first.status_code, second.status_code), (404, 404))
        self.assertEqual(download.call_count, 1)
        self.assertEqual(second.headers.get('X-Content-Type-Options'), 'nosniff')

    def test_blank_icon_falls_back_to_initial(self):
        from PIL import Image
        def icon(color):
            buf = io.BytesIO()
            Image.new('RGBA', (16, 16), color).save(buf, 'ICO')
            return buf.getvalue()
        self.assertTrue(self.module._is_blank_icon(icon((0, 0, 0, 0))))
        self.assertFalse(self.module._is_blank_icon(icon((0, 0, 0, 255))))
        self.assertFalse(self.module._is_blank_icon(b'broken'))

    def test_ico_with_huge_picture_inside_is_not_decoded(self):
        import struct, zlib
        def chunk(kind, data):
            return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
        # 名札は16x16、中身は 12000x12000 の透明な PNG（実データは小さい）
        side = 12000
        png = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', side, side, 8, 6, 0, 0, 0))
               + chunk(b'IDAT', zlib.compress(b'\0' * 1000)) + chunk(b'IEND', b''))
        ico = struct.pack('<HHH', 0, 1, 1) + struct.pack('<BBBBHHII', 16, 16, 0, 0, 1, 32, len(png), 22) + png
        self.assertEqual(self.module._ico_max_pixels(ico), side * side)
        with mock.patch.object(self.module.Image, 'open', side_effect=AssertionError('開いてはいけない')) as opened:
            self.assertFalse(self.module._is_blank_icon(ico))
            with self.assertRaises(self.module._ImgFetchError) as caught:
                self.module._verify_raster_image(ico)
        opened.assert_not_called()
        self.assertEqual(caught.exception.status, 413)

    def test_favicon_supports_ico(self):
        origin = 'https://favicon-ico.test'
        ico = b'\x00\x00\x01\x00ico-data'
        self.module._favicon_failures = {}
        with mock.patch.object(self.module, '_is_registered_feed', return_value=True), \
             mock.patch.object(self.module, '_feed_origin', return_value=origin), \
             mock.patch.object(self.module.polite, 'robots_allows', return_value=True), \
             mock.patch.object(self.module, '_download_image', return_value=(ico, 'image/x-icon')):
            response = self.client.get('/api/favicon?url=https%3A%2F%2Ffeed-ico.test%2Frss', headers={'Host': 'localhost'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'image/x-icon')
        self.assertEqual(response.headers.get('X-Content-Type-Options'), 'nosniff')

    def test_new_short_password_is_rejected(self):
        with mock.patch.object(self.module, 'load_settings', return_value={}), \
             mock.patch.object(self.module, '_load_raw_settings_secrets', return_value={}), \
             mock.patch.object(self.module, 'save_settings') as save:
            response = self.client.post('/api/settings', json={'wifi_password': 'short'}, headers={'Host': 'localhost'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('8文字以上', response.get_json()['error'])
        save.assert_not_called()

    def test_existing_short_password_does_not_block_unrelated_save(self):
        old = {'wifi_password': 'old'}
        with mock.patch.object(self.module, 'load_settings', return_value=dict(old)), \
             mock.patch.object(self.module, '_load_raw_settings_secrets', return_value={'wifi_password': 'dpapi:kept'}), \
             mock.patch.object(self.module, 'save_settings') as save:
            response = self.client.post('/api/settings', json={'theme': 'light'}, headers={'Host': 'localhost'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(save.call_args.args[0]['wifi_password'], 'dpapi:kept')

    def test_lan_auth_backoff_no_credentials_and_success_reset(self):
        remote = {'REMOTE_ADDR': '192.168.1.50'}
        with mock.patch.object(self.module, 'load_settings', side_effect=self._lan_settings):
            no_auth = self.client.get('/api/feeds', headers={'Host': 'shiori.local'}, environ_base=remote)
            self.assertEqual(no_auth.status_code, 401)
            self.assertNotIn('192.168.1.50', self.module._auth_failures)
            for _ in range(4):
                response = self.client.get('/api/feeds', headers={'Host': 'shiori.local', **self._basic(password='wrong')}, environ_base=remote)
                self.assertEqual(response.status_code, 401)
            blocked = self.client.get('/api/feeds', headers={'Host': 'shiori.local', **self._basic(password='wrong')}, environ_base=remote)
            self.assertEqual(blocked.status_code, 429)
            self.assertGreaterEqual(int(blocked.headers['Retry-After']), 1)
            # 待ち時間の間は、正しいパスワードでも通さない
            early = self.client.get('/api/feeds', headers={'Host': 'shiori.local', **self._basic()}, environ_base=remote)
            self.assertEqual(early.status_code, 429)
            self.module._auth_failures['192.168.1.50']['blocked_until'] = 0
            success = self.client.get('/api/feeds', headers={'Host': 'shiori.local', **self._basic()}, environ_base=remote)
            self.assertEqual(success.status_code, 200)
            self.assertNotIn('192.168.1.50', self.module._auth_failures)

    def test_lan_auth_table_is_bounded(self):
        now = self.module.time.time()
        self.module._auth_failures.update({f'10.0.{i // 256}.{i % 256}': {'count': 1, 'blocked_until': 0, 'updated': now - i}
                                           for i in range(self.module._AUTH_BACKOFF_MAX_ENTRIES)})
        with mock.patch.object(self.module, 'load_settings', side_effect=self._lan_settings):
            self.client.get('/api/feeds', headers={'Host': 'shiori.local', **self._basic(password='wrong')},
                            environ_base={'REMOTE_ADDR': '192.168.1.99'})
        self.assertLessEqual(len(self.module._auth_failures), self.module._AUTH_BACKOFF_MAX_ENTRIES)

    def test_page_loads_nothing_from_outside(self):
        # 画面を開いただけで外へつながらない（フォントも同梱）
        import re
        page = self.client.get('/', headers={'Host': 'localhost'}).get_data(as_text=True)
        self.assertEqual(re.findall(r'<(?:link|script)[^>]+(?:href|src)="https?:[^"]*"', page), [])
        css = self.client.get('/static/fonts/fonts.css', headers={'Host': 'localhost'})
        self.assertEqual(css.status_code, 200)
        files = re.findall(r'url\(([^)]+)\)', css.get_data(as_text=True))
        self.assertGreater(len(files), 200)
        for f in files:
            response = self.client.get('/static/fonts/' + f, headers={'Host': 'localhost'})
            self.assertEqual(response.status_code, 200, f)
            response.close()

    def test_foreign_host_is_rejected(self):
        response = self.client.get('/', headers={'Host': 'evil.example'})
        self.assertEqual(response.status_code, 403)

    def test_cross_site_is_rejected(self):
        response = self.client.get('/', headers={'Host': 'localhost', 'Sec-Fetch-Site': 'cross-site'})
        self.assertEqual(response.status_code, 403)

    def test_foreign_origin_is_rejected(self):
        response = self.client.post('/api/settings', json={}, headers={'Host': 'localhost', 'Origin': 'https://evil.example'})
        self.assertEqual(response.status_code, 403)

    def test_null_origin_is_rejected(self):
        response = self.client.post('/api/settings', json={}, headers={'Host': 'localhost', 'Origin': 'null'})
        self.assertEqual(response.status_code, 403)

    def test_same_origin_get_and_post_work(self):
        get_response = self.client.get('/', headers={'Host': 'localhost', 'Sec-Fetch-Site': 'same-origin'})
        with mock.patch.object(self.module, 'load_settings', return_value={}), \
             mock.patch.object(self.module, '_load_raw_settings_secrets', return_value={}), \
             mock.patch.object(self.module, 'save_settings'):
            post_response = self.client.post('/api/settings', json={'theme': 'light'},
                                             headers={'Host': 'localhost', 'Origin': 'http://localhost',
                                                      'Sec-Fetch-Site': 'same-origin'})
        self.assertEqual(get_response.status_code, 200)
        self.assertEqual(post_response.status_code, 200)

    def test_private_addresses_are_rejected_before_and_at_connect(self):
        cases = (
            ('http://127.0.0.1/', '127.0.0.1'),
            ('http://192.168.1.2/', '192.168.1.2'),
            ('http://100.64.0.1/', '100.64.0.1'),
            ('http://[fec0::1]/', 'fec0::1'),
            ('http://[::ffff:127.0.0.1]/', '::ffff:127.0.0.1'),
        )
        for url, host in cases:
            with self.subTest(url=url):
                self.assertFalse(self.module.is_safe_url(url))
                self.assertEqual(self.module.safe_net.resolve_public(host, 80), [])

    def test_certificate_error_is_not_retried_unverified(self):
        session = mock.Mock()
        session.get.side_effect = self.module.requests.exceptions.SSLError('bad certificate')
        with mock.patch.object(self.module, '_count_daily_fetch', return_value=True), \
             mock.patch.object(self.module, 'is_safe_url', return_value=True), \
             mock.patch.object(self.module.polite, 'session', return_value=session):
            with self.assertRaises(self.module.requests.exceptions.SSLError):
                self.module.safe_requests_get('https://certificate.test/feed')
        self.assertEqual(session.get.call_count, 1)
        self.assertIsNot(session.get.call_args.kwargs.get('verify'), False)

    def test_article_sanitizer_preserves_picture_candidate_for_render_proxy(self):
        soup = self.module.BeautifulSoup(
            '<picture><source srcset="/large.jpg 2x"><img src="/small.jpg"></picture>', 'html.parser')
        html = self.module.sanitize_article_html(soup, 'https://public.example/article')
        self.assertIn('https://public.example/large.jpg', html)
        self.assertIn('https://public.example/small.jpg', html)

    def test_logged_urls_drop_userinfo_query_and_fragment(self):
        value = 'https://user:secret@example.com/path?token=hidden#part'
        for cleaner in (self.module._log_url, self.module.polite._log_url, self.module.fav_thumbs._log_url):
            cleaned = cleaner(value)
            self.assertEqual(cleaned, 'https://example.com/path')
            self.assertNotIn('secret', cleaned)
            self.assertNotIn('hidden', cleaned)

    def test_template_has_no_raw_external_image_fallback_or_google_favicon(self):
        template = (self.source_dir / 'templates' / 'index.html').read_text(encoding='utf-8')
        self.assertNotIn('google.com/s2', template)
        self.assertNotIn('img.src = raw', template)
        self.assertNotIn('src="${escHtml(a.thumbnail)}"', template)
        self.assertNotIn('src="${escHtml(b.src)}"', template)
        self.assertIn("'/api/favicon?url='", template)
        self.assertIn('function proxyArticleHTML', template)
        self.assertIn("kind=article&w=1600", template)
        self.assertIn("querySelectorAll('picture')", template)


class QuietResult(unittest.TestResult):
    pass


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SecurityTests)
    result = QuietResult()
    with redirect_stdout(io.StringIO()):
        suite.run(result)
    if result.wasSuccessful():
        print(f'TESTS: {result.testsRun} passed')
    else:
        for test, traceback in result.failures + result.errors:
            last = traceback.strip().splitlines()[-1] if traceback else 'failed'
            print(f'{test.id()}: {last}')
        raise SystemExit(1)
