# AI Analyst Setup

NetMon v3 ships a multi-provider AI analyst. It powers:

- **Background traffic summaries** (Overview / AI tab, refreshed every `NETMON_AI_INTERVAL` seconds)
- **Streaming AI chat** grounded in live capture context (alerts, top domains, stats)
- **PCAP report assessment** (PCAP Lab → AI Assessment)
- **Incident report assessments** (Reports tab / `/api/incident?ai=1`)

Only metadata and redacted findings are sent to the model — never raw packet payloads or
credential values.

## Providers

| Provider | Default model | Default base URL | API key |
|---|---|---|---|
| `ollama` (local, default) | `qwen2.5-coder:3b` | `http://localhost:11434` | none |
| `openai` (any OpenAI-compatible API) | `gpt-4o-mini` | `https://api.openai.com/v1` | `NETMON_LLM_API_KEY` or `OPENAI_API_KEY` |
| `anthropic` | `claude-3-5-haiku-latest` | `https://api.anthropic.com` | `NETMON_LLM_API_KEY` or `ANTHROPIC_API_KEY` |
| `gemini` | `gemini-1.5-flash` | `https://generativelanguage.googleapis.com/v1beta` | `NETMON_LLM_API_KEY` or `GEMINI_API_KEY` / `GOOGLE_API_KEY` |

Configure via environment variables or the `llm:` section of `netmon.yaml` (see
[`netmon.example.yaml`](netmon.example.yaml)):

| Setting | Environment variable | Description |
|---|---|---|
| `provider` | `NETMON_LLM_PROVIDER` | `auto` (default), `ollama`, `openai`, `anthropic`, `gemini` |
| `model` | `NETMON_LLM_MODEL` | Model name; empty = provider default |
| `base_url` | `NETMON_LLM_BASE_URL` | Override endpoint (self-hosted, proxy, Azure, Groq, OpenRouter, LM Studio, vLLM, …) |
| `api_key` | `NETMON_LLM_API_KEY` | API key (falls back to the provider-specific env vars above) |
| `timeout` | `NETMON_LLM_TIMEOUT` | Request timeout in seconds (default 120) |
| `max_tokens` | `NETMON_LLM_MAX_TOKENS` | Max response tokens (default 800) |

With `provider: auto`:

1. If `NETMON_LLM_API_KEY` is set: a model containing `claude` → `anthropic`, `gemini` → `gemini`,
   anything else → `openai`.
2. Else if `NETMON_LLM_BASE_URL` is set and is not an Ollama port → `openai`.
3. Else if `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` or `GOOGLE_API_KEY` is set →
   that provider.
4. Otherwise → `ollama` (using `OLLAMA_URL` / `OLLAMA_MODEL`).

## Local Ollama (recommended for privacy)

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama serve &
ollama pull qwen2.5-coder:3b      # default; any installed model works
sudo python3 advanced_packet_monitor.py -i eth0
```

The default model is `qwen2.5-coder:3b`; change it with `OLLAMA_MODEL=llama3.2:3b` or
`NETMON_LLM_MODEL=...`. On machines with limited RAM try a smaller model such as
`qwen2.5:0.5b` or `tinyllama`.

## OpenAI-compatible endpoints

Works with OpenAI, Azure OpenAI, Groq, OpenRouter, Together, LM Studio, vLLM, llama.cpp server, etc.

```bash
export NETMON_LLM_PROVIDER=openai
export NETMON_LLM_BASE_URL=https://api.openai.com/v1     # or http://localhost:1234/v1 for LM Studio
export NETMON_LLM_MODEL=gpt-4o-mini
export NETMON_LLM_API_KEY=sk-...
```

## Anthropic

```bash
export NETMON_LLM_PROVIDER=anthropic
export NETMON_LLM_MODEL=claude-3-5-haiku-latest
export NETMON_LLM_API_KEY=sk-ant-...
```

## Google Gemini

```bash
export NETMON_LLM_PROVIDER=gemini
export NETMON_LLM_MODEL=gemini-1.5-flash
export NETMON_LLM_API_KEY=AIza...
```

## Verifying

- Dashboard → **AI Analyst** tab shows provider, model, availability and call statistics, and lets
  you chat with the capture.
- API: `curl -u admin:PASS http://localhost:9000/api/ai/status`
- Test chat:

  ```bash
  curl -u admin:PASS -H 'Content-Type: application/json' \
    -d '{"messages":[{"role":"user","content":"What are the top risks right now?"}]}' \
    http://localhost:9000/api/chat
  ```

- `POST /api/chat` returns `503` with an error message when the provider is unreachable or the API
  key is missing.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `available: false` with Ollama | Is `ollama serve` running? Check `curl http://localhost:11434/api/tags`. If Ollama runs elsewhere set `OLLAMA_URL` / `NETMON_LLM_BASE_URL`. |
| Timeouts on a large model | Use a smaller model (`qwen2.5:0.5b`, `llama3.2:3b`), raise `NETMON_LLM_TIMEOUT`, or use a faster provider. |
| `401`/`403` from a cloud provider | Check the API key and `NETMON_LLM_MODEL` / `NETMON_LLM_BASE_URL`. |
| Dashboard says AI unavailable | Open **Settings** to see the effective provider/model/base URL and error, or `GET /api/ai/status`. |
| Old `OLLAMA_FIX.md` notes | Kept in [OLLAMA_FIX.md](OLLAMA_FIX.md) for historical context; v3 handles timeouts and errors as described above. |
