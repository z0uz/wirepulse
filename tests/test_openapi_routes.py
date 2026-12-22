"""Ensure docs/openapi.yaml stays in sync with the Flask route table."""
import re

import yaml

from netmon.web import app


def test_openapi_documents_all_routes_and_methods():
    spec = yaml.safe_load(open('docs/openapi.yaml', encoding='utf-8'))
    paths = spec.get('paths', {})
    routes = {}
    for rule in app.url_map.iter_rules():
        if rule.endpoint == 'static':
            continue
        path = re.sub(r'<(?:[^:>]+:)?([^>]+)>', r'{\1}', rule.rule)
        methods = {m.lower() for m in rule.methods} - {'head', 'options'}
        routes.setdefault(path, set()).update(methods)
    missing = []
    for path, methods in sorted(routes.items()):
        if path not in paths:
            missing.append((path, sorted(methods)))
            continue
        documented = {m.lower() for m in paths[path]
                      if isinstance(m, str) and m.lower() in ('get', 'post', 'put', 'patch', 'delete')}
        for method in sorted(methods - documented):
            missing.append((path, [method]))
    assert not missing, missing
