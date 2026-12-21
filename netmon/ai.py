"""AI traffic analysis built on the provider-agnostic LLM client (see netmon/llm.py)."""
import json
from datetime import datetime

from netmon import config
from netmon.llm import LLMClient, LLMError


class AIAnalyzer:
    def __init__(self, ollama_url=config.OLLAMA_URL, client=None):
        self.ollama_url = ollama_url
        self._client = client
        self.model = config.LLM_MODEL or config.OLLAMA_MODEL
        self.last_analysis_time = None
        self.analysis_interval = config.AI_INTERVAL

    # ------------------------------------------------------------------ client plumbing
    @property
    def client(self):
        if self._client is None:
            self._client = LLMClient()
        return self._client

    @client.setter
    def client(self, value):
        self._client = value

    @property
    def stats(self):
        return self.client.stats

    def list_models(self):
        """Return model names available on the configured provider (empty if unreachable)."""
        models = self.client.list_models()
        if models and self.client.provider == 'ollama' and self.client.model not in models:
            # Prefer an installed qwen model, otherwise fall back to the first available model
            qwen = next((m for m in models if 'qwen' in m.lower()), None)
            self.client.model = qwen or models[0]
            self.model = self.client.model
        return models

    def check_ollama(self):
        """Backwards-compatible availability check (works for every provider)."""
        return self.client.available()

    def status(self):
        return self.client.status()

    def chat(self, messages, stream=False, **kwargs):
        return self.client.chat(messages, stream=stream, **kwargs)

    def stream_chat(self, messages, **kwargs):
        return self.client.stream_chat(messages, **kwargs)

    def should_analyze(self):
        """Check if it's time to run analysis"""
        if self.last_analysis_time is None:
            return True
        return (datetime.now() - self.last_analysis_time).total_seconds() >= self.analysis_interval

    # ------------------------------------------------------------------ traffic analysis
    def _unavailable(self):
        status = self.client.status()
        if self.client.provider == 'ollama':
            msg = f"⚠️ Ollama not running at {self.client.base_url}. Start with: ollama serve"
        else:
            msg = f"⚠️ AI provider '{self.client.provider}' is not configured: {status.get('error') or 'missing API key'}"
        return {'summary': msg, 'threats': [], 'insights': [], 'provider': self.client.provider,
                'model': self.client.model}

    def analyze_traffic(self, data):
        """Analyze network traffic using the configured LLM provider."""
        if not self.check_ollama():
            return self._unavailable()

        recent_alerts = list(data['alerts'])[-10:]
        alert_details = [f"- {a.get('type') or a.get('title')}: {a.get('message')} "
                         f"(Severity: {a.get('severity')})" for a in recent_alerts]
        stats = data.get('stats', {})
        prompt = f"""Network Security Analysis:

Stats: {stats.get('total_packets', 0)} packets, {len(data.get('devices', {}))} devices, {len(data.get('alerts', []))} alerts
Protocols: TCP={stats.get('tcp', 0)}, UDP={stats.get('udp', 0)}, DNS={stats.get('dns', 0)}, HTTPS={stats.get('https', 0)}

Alerts: {chr(10).join(alert_details[:3]) if alert_details else 'None'}

Provide brief analysis (max 150 words):
SUMMARY: [2 sentences on network status]
THREATS: [explain any security concerns]
RECOMMENDATIONS: [1-2 specific actions]
"""
        try:
            analysis_text = self.client.chat([{'role': 'user', 'content': prompt}], temperature=0.5, max_tokens=260)
        except LLMError as exc:
            msg = str(exc)
            if 'timeout' in msg.lower():
                return {'summary': '⏱️ AI analysis timed out. Try a faster model or increase NETMON_LLM_TIMEOUT.',
                        'threats': [], 'insights': [], 'provider': self.client.provider, 'model': self.client.model}
            return {'summary': f'⚠️ AI error: {msg[:120]}', 'threats': [], 'insights': [],
                    'provider': self.client.provider, 'model': self.client.model}

        threats, insights = [], []
        summary_text = analysis_text
        if 'SUMMARY:' in analysis_text:
            start = analysis_text.find('SUMMARY:') + 8
            end = analysis_text.find('THREATS:', start)
            if end == -1:
                end = analysis_text.find('RECOMMENDATIONS:', start)
            if end != -1:
                summary_text = analysis_text[start:end].strip()
        if 'THREATS:' in analysis_text:
            start = analysis_text.find('THREATS:') + 8
            end = analysis_text.find('RECOMMENDATIONS:', start)
            if end == -1:
                end = len(analysis_text)
            threats_text = analysis_text[start:end].strip()
            if threats_text and 'none detected' not in threats_text.lower():
                threats = [t.strip() for t in threats_text.split('\n') if len(t.strip()) > 10][:5]
        if 'RECOMMENDATIONS:' in analysis_text:
            start = analysis_text.find('RECOMMENDATIONS:') + 16
            rec_text = analysis_text[start:].strip()
            if rec_text:
                insights = [r.strip() for r in rec_text.split('\n') if len(r.strip()) > 10][:5]
        return {
            'summary': summary_text[:400],
            'threats': threats,
            'insights': insights,
            'model': self.client.model,
            'provider': self.client.provider,
        }

    def analyze_pcap_summary(self, summary):
        """Threat assessment of an offline PCAP report summary (credential values are never sent)."""
        if not self.check_ollama():
            if self.client.provider == 'ollama':
                return {'error': f'Ollama is not reachable at {self.client.base_url} (start it with: ollama serve)'}
            return {'error': f"AI provider '{self.client.provider}' is not configured (set NETMON_LLM_API_KEY)"}
        prompt = ("You are a network security analyst. Below is a JSON summary of a packet capture produced by an "
                  "automated analyzer (credential values are redacted). Write a concise incident-style assessment:\n"
                  "SUMMARY: what this traffic is (2-3 sentences)\n"
                  "FINDINGS: bullet list of security-relevant observations, most severe first, citing IPs/domains\n"
                  "VERDICT: benign / suspicious / malicious, with confidence\n"
                  "NEXT STEPS: 2-4 concrete actions\n\n" + json.dumps(summary, default=str)[:12000])
        try:
            text = self.client.chat([{'role': 'user', 'content': prompt}], temperature=0.2, max_tokens=700)
            return {'analysis': text.strip(), 'model': self.client.model, 'provider': self.client.provider,
                    'generated': datetime.now().isoformat(timespec='seconds')}
        except LLMError as exc:
            return {'error': f'AI request failed: {exc}'}

    def assess_incident(self, context):
        """Narrative assessment for an incident report context dict."""
        if not self.check_ollama():
            return None
        prompt = (
            "You are an incident responder. Based on the JSON network security summary below, write a concise "
            "incident assessment in Markdown with: Executive Summary (3-4 sentences), Key Findings (bullets "
            "referencing IPs, rules and MITRE techniques), Risk Rating (low/medium/high/critical with reasoning), "
            "and Recommended Next Steps (numbered, concrete). Do not invent data that is not present.\n\n"
            + json.dumps(context, default=str)[:14000])
        try:
            return self.client.chat([{'role': 'user', 'content': prompt}], temperature=0.2, max_tokens=900).strip()
        except LLMError:
            return None


ai_analyzer = AIAnalyzer()
