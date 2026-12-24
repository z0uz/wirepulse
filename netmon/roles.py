"""Permission catalog, system roles, and route-to-permission mapping.

Authorization is default-deny: every non-public Flask endpoint has an explicit
required permission for each HTTP method. Roles and scoped API tokens resolve to
a set of permission strings through this module.
"""

PERMISSIONS = {
    'dashboard:view': 'View the dashboard shell',
    'session:read': 'Read own session information',
    'telemetry:read': 'Read sanitized telemetry and overview data',
    'raw:read': 'Read raw/decrypted packets, payloads, streams, keylogs and evidence',
    'workbench:use': 'Upload and use PCAP workbench sessions',
    'keylog:read': 'View TLS keylog status',
    'keylog:manage': 'Upload or remove TLS keylog material',
    'alerts:read': 'Read alerts and suppressions',
    'alerts:write': 'Update alerts and manage suppressions',
    'cases:read': 'Read incident cases',
    'cases:write': 'Create and update incident cases',
    'cases:export': 'Export incident cases/STIX',
    'audit:read': 'Read audit-log entries',
    'audit:verify': 'Verify audit-log chain/anchor',
    'audit:export': 'Export audit/hygiene reports',
    'rules:read': 'Read detection rules',
    'rules:write': 'Create, import, reload or validate detection rules',
    'detections:manage': 'Reset baselines and manage detection state',
    'ai:read': 'Read AI analyst status/analysis',
    'ai:use': 'Use AI chat/filter/explanation/investigation',
    'ai:configure': 'Change AI provider settings/toggle',
    'pcap:read': 'Read PCAP analysis jobs, previews and reports',
    'pcap:manage': 'Upload/delete PCAP analysis jobs and reports',
    'recorder:read': 'List flight-recorder snapshots',
    'recorder:capture': 'Create flight-recorder snapshots',
    'recorder:delete': 'Delete flight-recorder snapshots',
    'response:read': 'Read active containment blocks',
    'response:execute': 'Block/unblock hosts through response adapters',
    'fleet:read': 'Read fleet sensor status',
    'fleet:manage': 'Register/remove fleet sensors',
    'ingest:write': 'Ingest EVE/Zeek telemetry',
    'tokens:read': 'List API token metadata',
    'tokens:write': 'Create/revoke API tokens',
    'config:read': 'Read sanitized non-secret configuration',
    'metrics:read': 'Read Prometheus metrics',
    'notifications:test': 'Send test notifications',
    'threat_intel:read': 'Read threat-intel feed status',
    'threat_intel:manage': 'Refresh/manage threat-intel feeds',
    'reports:export': 'Generate/export incident and compliance reports',
    'capture:manage': 'Pause/resume/configure capture',
    'carver:lookup': 'Perform external hash lookup for carved artifacts',
}

ALL_PERMISSIONS = frozenset(PERMISSIONS)

# Read-only sanitized baseline used by viewer and as a foundation for other roles.
_VIEWER = frozenset({
    'dashboard:view', 'session:read', 'telemetry:read', 'alerts:read',
    'rules:read', 'ai:read', 'config:read', 'metrics:read',
    'threat_intel:read', 'fleet:read', 'response:read', 'recorder:read',
})

_ANALYST = _VIEWER | frozenset({
    'raw:read', 'workbench:use', 'keylog:read',
    'alerts:write', 'cases:read', 'cases:write', 'cases:export',
    'pcap:read', 'pcap:manage', 'recorder:capture', 'ai:use',
    'reports:export', 'carver:lookup',
})

_RESPONDER = _ANALYST | frozenset({'response:execute'})

_SECURITY_ADMIN = ALL_PERMISSIONS - {'tokens:write'}

_AUDITOR = _VIEWER | frozenset({
    'audit:read', 'audit:verify', 'audit:export', 'cases:read',
    'cases:export', 'tokens:read',
})

_INTEGRATION = frozenset({
    'session:read', 'telemetry:read', 'alerts:read', 'rules:read',
    'config:read', 'ingest:write', 'fleet:read',
})

SYSTEM_ROLES = {
    'owner': ALL_PERMISSIONS,
    'admin': ALL_PERMISSIONS,
    'security_admin': _SECURITY_ADMIN,
    'analyst': _ANALYST,
    'responder': _RESPONDER,
    'viewer': _VIEWER,
    'auditor': _AUDITOR,
    'integration': _INTEGRATION,
}
VALID_ROLES = tuple(SYSTEM_ROLES)

ROLE_LABELS = {
    'owner': 'owner · full control',
    'admin': 'admin · full control',
    'security_admin': 'security_admin · security operations (no token issuing)',
    'analyst': 'analyst · investigate, raw packets, cases, AI use',
    'responder': 'responder · analyst + containment execution',
    'viewer': 'viewer · sanitized read-only',
    'auditor': 'auditor · audit/compliance read/verify/export',
    'integration': 'integration · ingest + read-only telemetry',
}


def normalize_role(role):
    """Return a valid system role or raise ValueError."""
    text = str(role or '').strip().lower()
    if text not in SYSTEM_ROLES:
        raise ValueError(f'role must be one of {", ".join(VALID_ROLES)}')
    return text


def permissions_for_role(role):
    """Return the full permission set for a system role (fail closed to empty)."""
    text = str(role or '').strip().lower()
    return frozenset(SYSTEM_ROLES.get(text, ()))


def normalize_scopes(scopes):
    """Validate explicit token scopes and return a sorted list (or None if omitted)."""
    if scopes is None:
        return None
    if isinstance(scopes, str):
        items = [part.strip() for part in scopes.split(',') if part.strip()]
    elif isinstance(scopes, (list, tuple, set)):
        items = [str(part).strip() for part in scopes if str(part).strip()]
    else:
        raise ValueError('scopes must be a list of permission names')
    unknown = sorted(set(items) - set(PERMISSIONS))
    if unknown:
        raise ValueError(f'unknown permission scope(s): {", ".join(unknown)}')
    if not items:
        raise ValueError('scopes must contain at least one permission')
    return sorted(set(items))


def resolve_permissions(role, scopes=None):
    """Resolve role permissions, optionally narrowed by explicit token scopes."""
    allowed = permissions_for_role(role)
    if scopes is None:
        return allowed
    try:
        scope_list = normalize_scopes(scopes)
    except ValueError:
        return frozenset()
    if scope_list is None:
        return allowed
    return frozenset(scope_list) & allowed


def role_matrix():
    """Serializable role/permission matrix for config/UI and tests."""
    return {
        role: {
            'label': ROLE_LABELS.get(role, role),
            'permissions': sorted(perms),
        }
        for role, perms in SYSTEM_ROLES.items()
    }


# Endpoint -> permission map. A dict value maps HTTP method -> permission(s);
# a plain string applies to all methods. Tuple/list values require all listed
# permissions. Public routes are listed separately.
ENDPOINT_PERMISSIONS = {
    'index': 'dashboard:view',
    'api_session': 'session:read',
    'prometheus_metrics': 'metrics:read',
    'api_config': 'config:read',
    'api_tokens': {'GET': 'tokens:read', 'POST': 'tokens:write'},
    'api_token_delete': 'tokens:write',
    'get_ai_analysis': 'ai:read',
    'api_ai_status': 'ai:read',
    'api_ai_toggle': 'ai:configure',
    'api_ai_config': 'ai:configure',
    'api_chat': 'ai:use',
    'api_ai_filter': 'ai:use',
    'api_ai_explain_packet': 'ai:use',
    'api_ai_investigate': ('ai:use', 'cases:write'),
    'api_incident': {'GET': 'telemetry:read', 'POST': 'reports:export'},
    'get_packet_details': 'raw:read',
    'decode_packet': 'raw:read',
    'packet_tree': 'raw:read',
    'packet_detail_page': 'raw:read',
    'api_filter_fields': 'telemetry:read',
    'api_filter_validate': 'telemetry:read',
    'api_coloring_rules': 'telemetry:read',
    'api_tls_keylog': {'GET': 'keylog:read', 'POST': 'keylog:manage', 'DELETE': 'keylog:manage'},
    'api_diagnostics_expert': 'telemetry:read',
    'api_diagnostics_objects': 'telemetry:read',
    'api_diagnostics_object_download': 'raw:read',
    'api_diagnostics_hierarchy': 'telemetry:read',
    'api_diagnostics_io_graph': {'GET': 'telemetry:read', 'POST': 'telemetry:read'},
    'api_diagnostics_flow_diagram': 'telemetry:read',
    'api_workbench_sessions': 'workbench:use',
    'api_workbench_open': 'workbench:use',
    'api_workbench_packets': 'workbench:use',
    'api_workbench_packet_tree': 'workbench:use',
    'api_workbench_expert': 'workbench:use',
    'api_workbench_delete': 'workbench:use',
    'api_workbench_diff': 'workbench:use',
    'api_timeline': 'telemetry:read',
    'api_processes': 'raw:read',
    'get_full_stats': 'telemetry:read',
    'api_alerts': 'alerts:read',
    'api_alert': {'GET': 'alerts:read', 'PATCH': 'alerts:write'},
    'api_alert_suppress': 'alerts:write',
    'api_suppressions': {'GET': 'alerts:read', 'POST': 'alerts:write'},
    'api_suppression_delete': 'alerts:write',
    'api_rules': 'rules:read',
    'api_rules_save': 'rules:write',
    'api_rule': 'rules:read',
    'api_rules_reload': 'rules:write',
    'api_rules_validate': 'rules:write',
    'api_rules_import': 'rules:write',
    'api_cases': {'GET': 'cases:read', 'POST': 'cases:write'},
    'api_case_detail': {'GET': 'cases:read', 'PATCH': 'cases:write'},
    'api_case_export': 'cases:export',
    'api_audit_log': 'audit:read',
    'api_audit_log_verify': 'audit:verify',
    'audit_report': 'audit:export',
    'api_notify_test': 'notifications:test',
    'api_history': 'telemetry:read',
    'history': 'telemetry:read',
    'api_topology': 'telemetry:read',
    'enrich_lookup': 'telemetry:read',
    'api_threat_intel_status': 'threat_intel:read',
    'api_threat_intel_refresh': 'threat_intel:manage',
    'api_respond_blocks': 'response:read',
    'api_respond_block': 'response:execute',
    'api_respond_unblock': 'response:execute',
    'api_ingest_eve': 'ingest:write',
    'api_baselines': 'telemetry:read',
    'api_baselines_reset': 'detections:manage',
    'api_fleet_sensors': 'fleet:read',
    'api_fleet_register': 'fleet:manage',
    'api_fleet_remove': 'fleet:manage',
    'api_storage_status': 'telemetry:read',
    'api_ebpf_status': 'telemetry:read',
    'api_recorder_snapshots': 'recorder:read',
    'api_recorder_capture': 'recorder:capture',
    'api_recorder_download': 'raw:read',
    'api_recorder_delete': 'recorder:delete',
    'api_capture_status': 'telemetry:read',
    'api_capture_engine': 'telemetry:read',
    'api_capture_pause': 'capture:manage',
    'api_capture_resume': 'capture:manage',
    'api_capture_profiles': 'telemetry:read',
    'api_capture_profile_set': 'capture:manage',
    'api_carver_objects': 'telemetry:read',
    'api_carver_lookup': 'carver:lookup',
    'api_eta_report': 'telemetry:read',
    'api_mitre_matrix': 'telemetry:read',
    'pcap_analyze': 'pcap:manage',
    'pcap_jobs': 'pcap:read',
    'pcap_job': 'pcap:read',
    'pcap_preview': 'pcap:read',
    'pcap_report': {'GET': 'pcap:read', 'DELETE': 'pcap:manage'},
    'pcap_ai': ('ai:use', 'pcap:read'),
    'export_pcap': 'raw:read',
    'export_report': {'GET': 'pcap:read', 'POST': 'pcap:manage'},
    'api_packets_search': 'raw:read',
    'api_stream': 'raw:read',
    'follow_stream': 'raw:read',
    'api_packet_stream_alias': 'raw:read',
    'sse_events': 'telemetry:read',
    'logout': 'session:read',
}

PUBLIC_ENDPOINTS = frozenset({
    'login', 'healthz', 'auth_oidc_login', 'auth_oidc_callback', 'api_fleet_heartbeat',
})


def required_permissions(endpoint, method):
    """Return the required permission set for endpoint/method.

    Returns ``None`` for public endpoints and an empty set for unknown
    endpoints/methods (which callers must treat as deny).
    """
    if not endpoint or endpoint in PUBLIC_ENDPOINTS:
        return None
    spec = ENDPOINT_PERMISSIONS.get(endpoint)
    if spec is None:
        return frozenset()
    if isinstance(spec, str):
        spec = {'*': spec}
    if not isinstance(spec, dict):
        values = spec if isinstance(spec, (list, tuple, set)) else (spec,)
        return frozenset(str(v) for v in values)
    value = spec.get(method.upper(), spec.get('*'))
    if value is None:
        return frozenset()
    if isinstance(value, str):
        return frozenset({value})
    return frozenset(str(v) for v in value)
