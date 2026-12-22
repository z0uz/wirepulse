#!/usr/bin/env python3
"""Fail if the Flask route table has paths/methods not documented in docs/openapi.yaml."""
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from netmon.web import app  # noqa: E402


def main():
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
    if missing:
        for path, methods in missing:
            print(f'missing in OpenAPI: {path} {methods}')
        sys.exit(1)
    print(f'OpenAPI covers all {len(routes)} Flask routes')


if __name__ == '__main__':
    main()
