import json

import pytest

from netmon import config, llm
from netmon.llm import LLMClient, LLMError


class FakeResp:
    def __init__(self, payload=None, status=200, lines=None, text=''):
        self._payload = payload
        self.status_code = status
        self.text = text
        self._lines = lines or []

    def json(self):
        return self._payload

    def iter_lines(self, decode_unicode=True):
        for line in self._lines:
            yield line

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f'HTTP {self.status_code}')


def test_provider_resolution_defaults(monkeypatch):
    monkeypatch.setattr(config, 'LLM_PROVIDER', 'auto')
    monkeypatch.setattr(config, 'LLM_MODEL', '')
    monkeypatch.setattr(config, 'LLM_API_KEY', '')
    monkeypatch.setattr(config, 'LLM_BASE_URL', '')
    for name in ('OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_API_KEY'):
        monkeypatch.delenv(name, raising=False)
    c = LLMClient()
    assert c.provider == 'ollama'
    assert c.base_url == config.OLLAMA_URL.rstrip('/')
    assert c.model == config.OLLAMA_MODEL


def test_provider_auto_detection(monkeypatch):
    monkeypatch.setattr(config, 'LLM_PROVIDER', 'auto')
    monkeypatch.setattr(config, 'LLM_API_KEY', 'sk-test')
    monkeypatch.setattr(config, 'LLM_MODEL', 'claude-3-5-haiku-latest')
    monkeypatch.setattr(config, 'LLM_BASE_URL', '')
    assert LLMClient().provider == 'anthropic'
    monkeypatch.setattr(config, 'LLM_MODEL', 'gemini-1.5-flash')
    assert LLMClient().provider == 'gemini'
    monkeypatch.setattr(config, 'LLM_MODEL', 'gpt-4o-mini')
    assert LLMClient().provider == 'openai'
    c = LLMClient(provider='openai')
    assert c.base_url == 'https://api.openai.com/v1'


def test_ollama_chat_and_status(monkeypatch):
    calls = []

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResp({'message': {'content': 'hello from ollama'}})

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResp({'models': [{'name': 'qwen2.5:3b'}, {'name': 'llama3:8b'}]})

    monkeypatch.setattr(llm.requests, 'post', fake_post)
    monkeypatch.setattr(llm.requests, 'get', fake_get)
    c = LLMClient(provider='ollama', model='qwen2.5:3b', base_url='http://localhost:11434')
    assert c.available() is True
    assert c.list_models() == ['qwen2.5:3b', 'llama3:8b']
    st = c.status()
    assert st['provider'] == 'ollama' and st['available'] is True and st['models']
    out = c.chat([{'role': 'user', 'content': 'hi'}], temperature=0.1, max_tokens=50)
    assert out == 'hello from ollama'
    assert calls[-1][0].endswith('/api/chat')
    assert calls[-1][1]['json']['stream'] is False
    assert c.stats['calls'] == 1 and c.stats['ok'] == 1


def test_ollama_stream(monkeypatch):
    lines = [
        json.dumps({'message': {'content': 'Hel'}}),
        '',
        json.dumps({'message': {'content': 'lo'}}),
        json.dumps({'done': True}),
    ]
    monkeypatch.setattr(llm.requests, 'post', lambda *a, **k: FakeResp(lines=lines))
    c = LLMClient(provider='ollama', model='m', base_url='http://localhost:11434')
    chunks = list(c.chat([{'role': 'user', 'content': 'hi'}], stream=True))
    assert ''.join(chunks) == 'Hello'
    assert c.stats['streams'] == 1


def test_openai_chat_and_stream(monkeypatch):
    monkeypatch.setattr(llm.requests, 'post', lambda *a, **k: FakeResp({
        'choices': [{'message': {'content': 'openai reply'}}],
    }))
    c = LLMClient(provider='openai', model='gpt-4o-mini', base_url='http://api.test/v1', api_key='k')
    assert c.chat([{'role': 'user', 'content': 'hi'}]) == 'openai reply'

    lines = [
        'data: ' + json.dumps({'choices': [{'delta': {'content': 'A'}}]}),
        'data: ' + json.dumps({'choices': [{'delta': {'content': 'B'}}]}),
        'data: [DONE]',
    ]
    monkeypatch.setattr(llm.requests, 'post', lambda *a, **k: FakeResp(lines=lines))
    assert ''.join(c.stream_chat([{'role': 'user', 'content': 'hi'}])) == 'AB'


def test_anthropic_chat_and_stream(monkeypatch):
    seen = {}

    def fake_post(url, **kwargs):
        seen['url'] = url
        seen['headers'] = kwargs['headers']
        seen['json'] = kwargs['json']
        return FakeResp({'content': [{'type': 'text', 'text': 'claude reply'}]})

    monkeypatch.setattr(llm.requests, 'post', fake_post)
    c = LLMClient(provider='anthropic', model='claude-3-5-haiku-latest', api_key='ak')
    out = c.chat([{'role': 'system', 'content': 'sys'}, {'role': 'user', 'content': 'hi'}])
    assert out == 'claude reply'
    assert seen['url'].endswith('/v1/messages')
    assert seen['headers']['x-api-key'] == 'ak'
    assert seen['json']['system'] == 'sys'
    assert seen['json']['messages'] == [{'role': 'user', 'content': 'hi'}]

    lines = [
        'data: ' + json.dumps({'type': 'content_block_delta', 'delta': {'text': 'Hi '}}),
        'data: ' + json.dumps({'type': 'content_block_delta', 'delta': {'text': 'there'}}),
    ]
    monkeypatch.setattr(llm.requests, 'post', lambda *a, **k: FakeResp(lines=lines))
    assert ''.join(c.stream_chat([{'role': 'user', 'content': 'hi'}])) == 'Hi there'


def test_gemini_chat_and_stream(monkeypatch):
    seen = {}

    def fake_post(url, **kwargs):
        seen['url'] = url
        seen['json'] = kwargs['json']
        return FakeResp({'candidates': [{'content': {'parts': [{'text': 'gemini reply'}]}}]})

    monkeypatch.setattr(llm.requests, 'post', fake_post)
    c = LLMClient(provider='gemini', model='gemini-1.5-flash', api_key='gk')
    out = c.chat([{'role': 'system', 'content': 'be nice'}, {'role': 'user', 'content': 'hi'}])
    assert out == 'gemini reply'
    assert 'key=gk' in seen['url'] and 'generateContent' in seen['url']
    assert seen['json']['system_instruction']['parts'][0]['text'] == 'be nice'

    lines = ['data: ' + json.dumps({'candidates': [{'content': {'parts': [{'text': 'G'}]}}]})]
    monkeypatch.setattr(llm.requests, 'post', lambda *a, **k: FakeResp(lines=lines))
    assert ''.join(c.stream_chat([{'role': 'user', 'content': 'hi'}])) == 'G'


def test_http_errors_become_llm_error(monkeypatch):
    monkeypatch.setattr(llm.requests, 'post', lambda *a, **k: FakeResp({}, status=500, text='boom'))
    c = LLMClient(provider='openai', model='m', base_url='http://api.test/v1', api_key='k')
    with pytest.raises(LLMError, match='HTTP 500'):
        c.chat([{'role': 'user', 'content': 'hi'}])
    assert c.stats['errors'] == 1


def test_missing_key_status(monkeypatch):
    monkeypatch.setattr(config, 'LLM_API_KEY', '')
    monkeypatch.delenv('OPENAI_API_KEY', raising=False)
    c = LLMClient(provider='openai', model='gpt-4o-mini', api_key='')
    st = c.status()
    assert st['available'] is False and 'API key' in st['error']
    assert c.available() is False
