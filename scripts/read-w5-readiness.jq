# Preserve only fixed diagnostic labels from a local Worker Tail connection.
# Do not persist or send the unfiltered stream.
def message:
  if type == "object" then .
  elif type == "string" then try fromjson catch null
  else null end;

.logs[]?.message[]?
| message
| select(type == "object" and .event == "workspace_scope_receipt_readiness_v1")
| select(.stage | IN("received", "dispatch", "result"))
| select(.probe | IN("not_dispatched", "fresh", "cached"))
| select(.category | IN(
  "worker_entered", "transport_invoked", "worker_returned_without_result", "worker_failed_before_result",
  "route_not_matched", "runtime_off", "tenant_unresolved", "tenant_read_failed",
  "platform_root_rejected", "db_binding_aliased", "db_binding_unavailable",
  "seal_config_rejected", "client_id_config_rejected", "authority_credential_missing", "authority_credential_rejected",
  "authority_service_unavailable",
  "client_missing", "client_rejected", "client_read_failed", "receipt_schema_rejected", "receipt_schema_read_failed",
  "seal_import_rejected", "seal_import_failed", "probe_setup_failed",
  "probe_timeout", "probe_transport_failed", "probe_redirect_rejected", "probe_unauthorized",
  "probe_forbidden", "probe_not_found", "probe_rate_limited", "probe_upstream_error",
  "probe_status_rejected", "probe_protocol_rejected", "probe_verified"
))
| {stage, category, probe}
