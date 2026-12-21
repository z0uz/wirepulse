# Custom rules

Drop YAML files (`*.yml` / `*.yaml` / `*.json`) here to add detection rules. This folder is
mounted into the Docker container at `/data/rules` (`NETMON_CUSTOM_RULES_DIR`), which is the
default custom rule directory for non-Docker installs as well (`$NETMON_DATA_DIR/rules`).

- Copy [`examples/custom-rule.yml`](../examples/custom-rule.yml) here as a template and set
  `enabled: true`.
- A custom rule with the same `id` as a built-in rule (`NETMON-001` … `NETMON-018`) overrides it;
  set `enabled: false` to disable a built-in rule.
- Rules can also be managed from the dashboard (**Detections → Rule editor**) or with
  `POST /api/rules`, then reloaded with `POST /api/rules/reload`.

See [`docs/RULES.md`](../docs/RULES.md) for the schema, operators, event types and built-in rules.
