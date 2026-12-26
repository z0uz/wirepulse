"""Provider-agnostic LLM client.

Supported providers:
  * ``ollama``     - local Ollama server (default, no API key)
  * ``openai``     - any OpenAI-compatible /chat/completions endpoint
                     (OpenAI, Azure OpenAI, Groq, OpenRouter, LM Studio, vLLM, llama.cpp server, ...)
  * ``anthropic``  - Anthropic Messages API
  * ``gemini``     - Google Gemini generateContent API

Configure with environment variables (or the ``llm:`` section of netmon.yaml):
``NETMON_LLM_PROVIDER`` (auto|ollama|openai|anthropic|gemini), ``NETMON_LLM_MODEL``,
``NETMON_LLM_BASE_URL``, ``NETMON_LLM_API_KEY``, ``NETMON_LLM_TIMEOUT``, ``NETMON_LLM_MAX_TOKENS``.
"""
import json
import logging
import os
import threading

import requests

from netmon import config

log = logging.getLogger('netmon.llm')

PROVIDERS = ('ollama', 'openai', 'anthropic', 'gemini')
DEFAULT_MODELS = {
    'ollama': None,  # config.OLLAMA_MODEL
    'openai': 'gpt-4o-mini',
    'anthropic': 'claude-3-5-haiku-latest',
    'gemini': 'gemini-1.5-flash',
}
DEFAULT_BASE_URLS = {
    'ollama': None,  # config.OLLAMA_URL
    'openai': 'https://api.openai.com/v1',
    'anthropic': 'https://api.anthropic.com',
    'gemini': 'https://generativelanguage.googleapis.com/v1beta',
}
API_KEY_ENV = {
    'openai': ('OPENAI_API_KEY',),
    'anthropic': ('ANTHROPIC_API_KEY',),
    'gemini': ('GEMINI_API_KEY', 'GOOGLE_API_KEY'),
}
try:
    LLM_MAX_CONCURRENCY = max(1, int(os.environ.get('NETMON_LLM_MAX_CONCURRENCY', '2')))
except ValueError:
    LLM_MAX_CONCURRENCY = 2
LLM_SEM = threading.BoundedSemaphore(LLM_MAX_CONCURRENCY)


class LLMError(Exception):
    """Raised when a provider call fails (network error, HTTP error, malformed response)."""


def _env_key(provider):
    for name in API_KEY_ENV.get(provider, ()):
        value = os.environ.get(name)
        if value:
            return value
    return ''


class LLMClient:
    def __init__(self, provider=None, model=None, base_url=None, api_key=None, timeout=None, max_tokens=None):
        self.requested_provider = (provider or config.LLM_PROVIDER or 'auto').lower()
        self.provider = self._resolve_provider()
        self.model = self._resolve_model(model)
        self.base_url = self._resolve_base_url(base_url)
        self.api_key = api_key if api_key is not None else self._resolve_api_key()
        self.timeout = int(timeout if timeout is not None else config.LLM_TIMEOUT)
        self.max_tokens = int(max_tokens if max_tokens is not None else config.LLM_MAX_TOKENS)
        self.stats = {'calls': 0, 'ok': 0, 'errors': 0, 'streams': 0}

    # ------------------------------------------------------------------ config resolution
    def _resolve_provider(self):
        provider = self.requested_provider
        if provider != 'auto':
            return provider if provider in PROVIDERS else 'ollama'
        model_hint = (config.LLM_MODEL or '').lower()
        if config.LLM_API_KEY:
            if 'claude' in model_hint:
                return 'anthropic'
            if 'gemini' in model_hint:
                return 'gemini'
            return 'openai'
        base = (config.LLM_BASE_URL or '').lower()
        if base and '11434' not in base:
            return 'openai'
        if not base:
            for prov in ('anthropic', 'gemini', 'openai'):
                if _env_key(prov):
                    return prov
        return 'ollama'

    def _resolve_model(self, model):
        if model:
            return model
        if config.LLM_MODEL:
            return config.LLM_MODEL
        if self.provider == 'ollama':
            return config.OLLAMA_MODEL
        return DEFAULT_MODELS.get(self.provider, 'gpt-4o-mini')

    def _resolve_base_url(self, base_url):
        raw = base_url or config.LLM_BASE_URL
        if not raw:
            if self.provider == 'ollama':
                raw = config.OLLAMA_URL
            else:
                raw = DEFAULT_BASE_URLS.get(self.provider, '')
        return str(raw).rstrip('/')

    def _resolve_api_key(self):
        return config.LLM_API_KEY or _env_key(self.provider)

    # ------------------------------------------------------------------ introspection
    def list_models(self):
        """List model names available on the provider (Ollama / OpenAI-compatible only)."""
        try:
            if self.provider == 'ollama':
                r = requests.get(f'{self.base_url}/api/tags', timeout=2)
                if r.status_code == 200:
                    return [m.get('name', '') for m in r.json().get('models', []) if m.get('name')]
            elif self.provider == 'openai' and self.api_key:
                r = requests.get(f'{self.base_url}/models', timeout=5,
                                 headers={'Authorization': f'Bearer {self.api_key}'})
                if r.status_code == 200:
                    return [m.get('id', '') for m in r.json().get('data', []) if m.get('id')]
        except Exception:
            pass
        return []

    def available(self):
        """Cheap availability check. For Ollama this pings /api/tags; for cloud APIs it checks the key."""
        if self.provider == 'ollama':
            try:
                r = requests.get(f'{self.base_url}/api/tags', timeout=2)
                return r.status_code == 200
            except Exception:
                return False
        return bool(self.api_key)

    def verify_connection(self):
        """Actively verify provider reachability & API key validity. Returns (ok, error_msg, models)."""
        if self.provider == 'ollama':
            try:
                r = requests.get(f'{self.base_url}/api/tags', timeout=4)
                if r.status_code == 200:
                    models = [m.get('name', '') for m in r.json().get('models', []) if m.get('name')]
                    return True, '', models
                return False, f'Ollama returned HTTP {r.status_code}', []
            except Exception as exc:
                return False, f'Cannot reach Ollama at {self.base_url}: {exc}', []
        if not self.api_key:
            return False, f'No API key configured for {self.provider}', []
        try:
            if self.provider == 'openai':
                r = requests.get(f'{self.base_url}/models', timeout=6,
                                 headers={'Authorization': f'Bearer {self.api_key}'})
                if r.status_code == 200:
                    models = [m.get('id', '') for m in r.json().get('data', []) if m.get('id')]
                    return True, '', models
                if r.status_code in (401, 403):
                    return False, f'Invalid API key (HTTP {r.status_code})', []
                if r.status_code == 404:
                    return True, '', []
                return False, f'Provider returned HTTP {r.status_code}', []
            if self.provider == 'gemini':
                r = requests.get(f'{self.base_url}/models', params={'key': self.api_key}, timeout=6)
                if r.status_code == 200:
                    models = [m.get('name', '').replace('models/', '') for m in r.json().get('models', []) if m.get('name')]
                    return True, '', models
                if r.status_code in (400, 401, 403):
                    return False, f'Invalid Gemini API key (HTTP {r.status_code})', []
                return False, f'Gemini returned HTTP {r.status_code}', []
            if self.provider == 'anthropic':
                r = requests.get(f'{self.base_url}/v1/models', timeout=6,
                                 headers={'x-api-key': self.api_key, 'anthropic-version': '2023-06-01'})
                if r.status_code == 200:
                    models = [m.get('id', '') for m in r.json().get('data', []) if m.get('id')]
                    return True, '', models
                if r.status_code in (401, 403):
                    return False, f'Invalid Anthropic API key (HTTP {r.status_code})', []
                if r.status_code == 404:
                    return True, '', []
                return False, f'Anthropic returned HTTP {r.status_code}', []
        except Exception as exc:
            return False, f'Connection failed ({self.base_url}): {exc}', []
        return True, '', []

    def status(self):
        models = self.list_models() if self.provider in ('ollama', 'openai') else []
        avail = self.available() if self.provider == 'ollama' else bool(self.api_key)
        error = ''
        if self.provider == 'ollama' and not avail:
            error = f'Ollama is not reachable at {self.base_url}'
        elif self.provider != 'ollama' and not self.api_key:
            error = f'No API key configured for {self.provider} (set NETMON_LLM_API_KEY)'
        return {
            'provider': self.provider,
            'requested_provider': self.requested_provider,
            'model': self.model,
            'base_url': self.base_url,
            'configured': avail,
            'available': avail,
            'models': models,
            'error': error,
            'stats': dict(self.stats),
            'max_concurrency': LLM_MAX_CONCURRENCY,
        }

    # ------------------------------------------------------------------ chat API
    def chat(self, messages, stream=False, temperature=0.3, max_tokens=None):
        """Send a chat completion request. With ``stream=True`` returns a generator of text chunks."""
        if stream:
            return self.stream_chat(messages, temperature=temperature, max_tokens=max_tokens)
        self.stats['calls'] += 1
        try:
            with LLM_SEM:
                if self.provider == 'ollama':
                    text = self._ollama(messages, temperature, max_tokens)
                elif self.provider == 'openai':
                    text = self._openai(messages, temperature, max_tokens)
                elif self.provider == 'anthropic':
                    text = self._anthropic(messages, temperature, max_tokens)
                elif self.provider == 'gemini':
                    text = self._gemini(messages, temperature, max_tokens)
                else:  # pragma: no cover - guarded by _resolve_provider
                    raise LLMError(f'unknown provider {self.provider!r}')
        except LLMError:
            self.stats['errors'] += 1
            raise
        except Exception as exc:
            self.stats['errors'] += 1
            raise LLMError(str(exc)) from exc
        self.stats['ok'] += 1
        return text

    def stream_chat(self, messages, temperature=0.3, max_tokens=None):
        """Yield text deltas from a streaming completion."""
        self.stats['calls'] += 1
        self.stats['streams'] += 1
        try:
            with LLM_SEM:
                if self.provider == 'ollama':
                    yield from self._ollama_stream(messages, temperature, max_tokens)
                elif self.provider == 'openai':
                    yield from self._openai_stream(messages, temperature, max_tokens)
                elif self.provider == 'anthropic':
                    yield from self._anthropic_stream(messages, temperature, max_tokens)
                elif self.provider == 'gemini':
                    yield from self._gemini_stream(messages, temperature, max_tokens)
                else:  # pragma: no cover
                    raise LLMError(f'unknown provider {self.provider!r}')
        except LLMError:
            self.stats['errors'] += 1
            raise
        except Exception as exc:
            self.stats['errors'] += 1
            raise LLMError(str(exc)) from exc
        self.stats['ok'] += 1

    # ------------------------------------------------------------------ Ollama
    def _ollama(self, messages, temperature, max_tokens):
        r = requests.post(f'{self.base_url}/api/chat', json={
            'model': self.model, 'messages': messages, 'stream': False,
            'options': {'temperature': temperature, 'num_predict': max_tokens or self.max_tokens},
        }, timeout=self.timeout)
        self._check(r)
        data = r.json()
        return (data.get('message') or {}).get('content') or data.get('response') or ''

    def _ollama_stream(self, messages, temperature, max_tokens):
        r = requests.post(f'{self.base_url}/api/chat', json={
            'model': self.model, 'messages': messages, 'stream': True,
            'options': {'temperature': temperature, 'num_predict': max_tokens or self.max_tokens},
        }, timeout=self.timeout, stream=True)
        self._check(r)
        for line in r.iter_lines(decode_unicode=True):
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if obj.get('error'):
                raise LLMError(str(obj['error']))
            chunk = (obj.get('message') or {}).get('content') or obj.get('response') or ''
            if chunk:
                yield chunk
            if obj.get('done'):
                break

    # ------------------------------------------------------------------ OpenAI-compatible
    def _openai_headers(self):
        headers = {'Content-Type': 'application/json'}
        if self.api_key:
            headers['Authorization'] = f'Bearer {self.api_key}'
        return headers

    def _openai(self, messages, temperature, max_tokens):
        r = requests.post(f'{self.base_url}/chat/completions', headers=self._openai_headers(), json={
            'model': self.model, 'messages': messages, 'temperature': temperature,
            'max_tokens': max_tokens or self.max_tokens, 'stream': False,
        }, timeout=self.timeout)
        self._check(r)
        choices = r.json().get('choices') or []
        if not choices:
            return ''
        msg = choices[0].get('message') or {}
        return msg.get('content') or msg.get('reasoning_content') or msg.get('reasoning') or ''

    def _openai_stream(self, messages, temperature, max_tokens):
        r = requests.post(f'{self.base_url}/chat/completions', headers=self._openai_headers(), json={
            'model': self.model, 'messages': messages, 'temperature': temperature,
            'max_tokens': max_tokens or self.max_tokens, 'stream': True,
        }, timeout=self.timeout, stream=True)
        self._check(r)
        r.encoding = 'utf-8'
        saw_content = False
        reasoning_buf = []
        for line in r.iter_lines(decode_unicode=True):
            if not line:
                continue
            if isinstance(line, bytes):
                line = line.decode('utf-8', errors='replace')
            line = line.strip()
            if not line.startswith('data:'):
                continue
            payload = line[5:].strip()
            if payload == '[DONE]':
                break
            try:
                obj = json.loads(payload)
            except ValueError:
                continue
            if obj.get('error'):
                raise LLMError(str(obj['error']))
            choices = obj.get('choices') or []
            if choices:
                delta = choices[0].get('delta') or {}
                text = delta.get('content')
                if text:
                    saw_content = True
                    yield text
                elif not saw_content:
                    r_chunk = delta.get('reasoning_content') or delta.get('reasoning')
                    if r_chunk:
                        reasoning_buf.append(r_chunk)
        if not saw_content and reasoning_buf:
            yield ''.join(reasoning_buf)

    # ------------------------------------------------------------------ message helpers
    @staticmethod
    def _merge_messages(messages, target_role='assistant'):
        """Collapse consecutive same-role messages (Anthropic/Gemini require alternation)."""
        out = []
        for m in messages:
            if not isinstance(m, dict) or m.get('role') == 'system':
                continue
            role = target_role if m.get('role') == 'assistant' else 'user'
            content = str(m.get('content', ''))
            if out and out[-1]['role'] == role:
                out[-1]['content'] += '\n\n' + content
            else:
                out.append({'role': role, 'content': content})
        return out

    # ------------------------------------------------------------------ Anthropic
    def _anthropic_payload(self, messages, temperature, max_tokens, stream):
        system_parts = [str(m.get('content', '')) for m in messages if isinstance(m, dict) and m.get('role') == 'system']
        convo = self._merge_messages(messages, target_role='assistant')
        if not convo:
            convo = [{'role': 'user', 'content': ''}]
        payload = {'model': self.model, 'max_tokens': max_tokens or self.max_tokens,
                   'temperature': temperature, 'messages': convo, 'stream': stream}
        if system_parts:
            payload['system'] = '\n\n'.join(system_parts)
        return payload

    def _anthropic_headers(self):
        return {'x-api-key': self.api_key, 'anthropic-version': '2023-06-01', 'content-type': 'application/json'}

    def _anthropic(self, messages, temperature, max_tokens):
        r = requests.post(f'{self.base_url}/v1/messages', headers=self._anthropic_headers(),
                          json=self._anthropic_payload(messages, temperature, max_tokens, False),
                          timeout=self.timeout)
        self._check(r)
        blocks = r.json().get('content') or []
        return ''.join(b.get('text', '') for b in blocks if b.get('type') == 'text')

    def _anthropic_stream(self, messages, temperature, max_tokens):
        r = requests.post(f'{self.base_url}/v1/messages', headers=self._anthropic_headers(),
                          json=self._anthropic_payload(messages, temperature, max_tokens, True),
                          timeout=self.timeout, stream=True)
        self._check(r)
        for line in r.iter_lines(decode_unicode=True):
            if not line:
                continue
            if isinstance(line, bytes):
                line = line.decode('utf-8', errors='replace')
            line = line.strip()
            if not line.startswith('data:'):
                continue
            try:
                obj = json.loads(line[5:].strip())
            except ValueError:
                continue
            if obj.get('type') == 'content_block_delta':
                text = (obj.get('delta') or {}).get('text')
                if text:
                    yield text
            elif obj.get('type') == 'error':
                raise LLMError(str((obj.get('error') or {}).get('message') or obj))

    # ------------------------------------------------------------------ Gemini
    def _gemini_payload(self, messages, temperature, max_tokens):
        system_parts = [str(m.get('content', '')) for m in messages if isinstance(m, dict) and m.get('role') == 'system']
        contents = [{'role': 'model' if m['role'] == 'assistant' else 'user',
                     'parts': [{'text': m['content']}]}
                    for m in self._merge_messages(messages, target_role='model')]
        payload = {'contents': contents or [{'role': 'user', 'parts': [{'text': ''}]}],
                   'generationConfig': {'temperature': temperature,
                                        'maxOutputTokens': max_tokens or self.max_tokens}}
        if system_parts:
            payload['system_instruction'] = {'parts': [{'text': '\n\n'.join(system_parts)}]}
        return payload

    def _gemini(self, messages, temperature, max_tokens):
        url = f'{self.base_url}/models/{self.model}:generateContent?key={self.api_key}'
        r = requests.post(url, json=self._gemini_payload(messages, temperature, max_tokens), timeout=self.timeout)
        self._check(r)
        cands = r.json().get('candidates') or []
        if not cands:
            return ''
        parts = ((cands[0].get('content') or {}).get('parts') or [])
        return ''.join(p.get('text', '') for p in parts)

    def _gemini_stream(self, messages, temperature, max_tokens):
        url = f'{self.base_url}/models/{self.model}:streamGenerateContent?alt=sse&key={self.api_key}'
        r = requests.post(url, json=self._gemini_payload(messages, temperature, max_tokens),
                          timeout=self.timeout, stream=True)
        self._check(r)
        for line in r.iter_lines(decode_unicode=True):
            if not line:
                continue
            if isinstance(line, bytes):
                line = line.decode('utf-8', errors='replace')
            line = line.strip()
            if not line.startswith('data:'):
                continue
            try:
                obj = json.loads(line[5:].strip())
            except ValueError:
                continue
            for cand in obj.get('candidates') or []:
                for part in ((cand.get('content') or {}).get('parts') or []):
                    if part.get('text'):
                        yield part['text']

    @staticmethod
    def _check(response):
        if response.status_code >= 400:
            body = ''
            try:
                body = response.text[:300]
            except Exception:
                pass
            raise LLMError(f'HTTP {response.status_code}: {body}')
