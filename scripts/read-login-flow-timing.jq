# Project an approved local Wrangler tail stream. Never persist the raw stream.
def entry:
  if type == "object" then .
  elif type == "string" then try fromjson catch null
  else null end;
def duration: if type == "number" and . >= 0 then . else null end;
def stageNames:
  ["platform_wait", "platform_d1", "policy_wait", "policy_d1", "session_kv_read", "session_kv_write",
   "session_d1_read", "challenge_d1_read", "challenge_d1_write", "other_d1_write"];

. as $invocation
| .logs[]? as $log
| $log.message[]? | entry
| select(type == "object" and .event == "auth_login_timing_v1")
| select(.route | IN("issuer_authorize", "browser_authorize", "challenge_info"))
| select(.phase | IN("received", "finished"))
| {
    at_ms: (($log.timestamp // $invocation.eventTimestamp) | duration),
    route, phase, first_fetch: (.first_fetch == true)
  }
  + (if .phase == "finished" then {
    result: (.result | if IN("ok", "redirect", "throttled", "rejected", "server_error", "exception", "other") then . else null end),
    handler_ms: (.handler_ms | duration),
    stages: (.stages as $stages | stageNames | map(. as $name | {
      key: $name,
      value: { ms: ($stages[$name].ms | duration), calls: ($stages[$name].calls | duration) }
    }) | from_entries)
  } else {} end)
