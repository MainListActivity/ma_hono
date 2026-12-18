# Accept only real invocation envelopes for the approved replacement expression.
# Keep the scheduled timestamp and result, plus backlog age only when measured.
def message:
  if type == "object" then .
  elif type == "string" then try fromjson catch null
  else null end;

select(.event.cron? == "2,7,12,17,22,27,32,37,42,47,52,57 * * * *")
| .event.scheduledTime as $slot
| select($slot | type == "number")
| .logs[]?.message[]?
| message
| select(type == "object" and .event == "workspace_scope_receipt_cleanup" and .scheduledTime == $slot)
| if .result == "ok" then
    select(has("oldestExpiredAgeMs") and (.oldestExpiredAgeMs | . == null or (type == "number" and . >= 0)))
    | {scheduledTime, result, oldestExpiredAgeMs}
  else
    select(.result | IN("unavailable", "binding_unavailable")) | {scheduledTime, result}
  end
