// Only fixed labels are emitted; never serialize the request, environment,
// response, errors, credentials, identifiers or timer values.
export type W5ReadinessCategory =
  | "worker_returned_without_result" | "worker_failed_before_result"
  | "route_not_matched" | "runtime_off" | "tenant_unresolved" | "tenant_read_failed"
  | "platform_root_rejected" | "db_binding_aliased" | "db_binding_unavailable"
  | "seal_config_rejected" | "client_id_config_rejected"
  | "authority_credential_missing" | "authority_credential_rejected" | "authority_service_unavailable"
  | "client_missing" | "client_rejected" | "client_read_failed"
  | "receipt_schema_rejected" | "receipt_schema_read_failed"
  | "seal_import_rejected" | "seal_import_failed" | "probe_setup_failed"
  | "probe_timeout" | "probe_transport_failed" | "probe_redirect_rejected"
  | "probe_unauthorized" | "probe_forbidden" | "probe_not_found" | "probe_rate_limited"
  | "probe_upstream_error" | "probe_status_rejected" | "probe_protocol_rejected" | "probe_verified";

export type W5ReadinessProbe = "not_dispatched" | "fresh" | "cached";
export interface W5ReadinessTrace {
  dispatched(): void;
  finish(category: W5ReadinessCategory, probe?: W5ReadinessProbe): void;
}

const event = "workspace_scope_receipt_readiness_v1";
const windowMs = 15_000;
const perWindow = 2;

export function createW5ReadinessObserver(
  emit: (line: string) => void = (line) => console.info(line),
  now: () => number = Date.now,
) {
  let windowStart: number | undefined;
  let count = 0;
  function log(
    stage: "received" | "dispatch" | "result",
    category: "worker_entered" | "transport_invoked" | W5ReadinessCategory,
    probe: W5ReadinessProbe,
  ) {
    try { emit(JSON.stringify({ event, stage, category, probe })); }
    catch { /* An observability failure cannot change the public response. */ }
  }
  return (request: Request, mode: unknown): W5ReadinessTrace | undefined => {
    if (mode !== "prepared" || request.method !== "GET") return;
    const url = new URL(request.url);
    if (url.origin !== "https://o.maplayer.top" || url.pathname !== "/t/ck/scope-receipt/status") return;
    const time = now();
    if (windowStart === undefined || time < windowStart || time - windowStart >= windowMs) {
      windowStart = time;
      count = 0;
    }
    if (count >= perWindow) return;
    count++;
    log("received", "worker_entered", "not_dispatched");
    let dispatched = false;
    let finished = false;
    return {
      dispatched() {
        if (dispatched || finished) return;
        dispatched = true;
        log("dispatch", "transport_invoked", "fresh");
      },
      finish(category, probe = dispatched ? "fresh" : "not_dispatched") {
        if (finished) return;
        finished = true;
        log("result", category, probe);
      },
    };
  };
}

export const observeW5Readiness = createW5ReadinessObserver();
