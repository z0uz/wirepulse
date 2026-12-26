# Ollama Troubleshooting

Older versions of NetMon timed out after 15 seconds with:

```
AI analysis error: HTTPConnectionPool(host='localhost', port=11434): Read timed out. (read timeout=15)
```

This is fixed in the current release:

- **Timeout** is now `NETMON_LLM_TIMEOUT` (default **120 seconds**), configurable per deployment.
- **Prompts are compact** (metadata summary, `NETMON_LLM_MAX_TOKENS` default 800) so small local
  models respond faster.
- **Errors are reported cleanly** — `/api/chat` returns `503` with the provider error instead of
  hanging, and `GET /api/ai/status` shows `available`, `error` and call statistics.
- **Model fallback**: the default is `qwen2.5-coder:3b`; set `OLLAMA_MODEL` (or
  `NETMON_LLM_MODEL`) to any model you have pulled.

## If the model is still slow

Large models such as `qwen3-coder:480b-cloud` are not suitable for real-time summaries. Pull a
smaller model:

```bash
ollama pull qwen2.5-coder:3b     # default recommendation
ollama pull llama3.2:3b          # alternative
ollama pull qwen2.5:0.5b         # fastest, for low-RAM machines
```

Then set `OLLAMA_MODEL` (or `llm.model` in `netmon.yaml`) and restart NetMon.

## Check Ollama is reachable

```bash
curl -s http://localhost:11434/api/tags
```

If Ollama runs on another host or port, set `OLLAMA_URL=http://host:11434` or
`NETMON_LLM_BASE_URL=http://host:11434`.

For full AI setup (Ollama, OpenAI-compatible, Anthropic, Gemini) see [AI_SETUP.md](AI_SETUP.md).
