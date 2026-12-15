import { useState, type FormEvent, type ReactNode } from "react";
import { FieldLabel, fieldWrapStyle, iconSpanStyle, inputStyle, primaryButtonStyle } from "./AuthShell";
import { MailIcon } from "./icons";
import type { tenantLoginCopy } from "../../pages/tenant-login-copy";

export function AccountEmailForm({ title, copy, requestEmail, sessionOnly = false, footer }: {
  title: string;
  copy: Pick<typeof tenantLoginCopy.zh, "emailAccepted" | "emailAddress" | "networkError" | "sendEmail" | "sending">;
  requestEmail: (email: string) => Promise<string | null>;
  sessionOnly?: boolean;
  footer?: ReactNode;
}) {
  const [email, setEmail] = useState("");
  const [status, setStatus] = useState<"idle" | "busy" | "done">("idle");
  const [error, setError] = useState<string | null>(null);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (status !== "idle") return;
    setError(null);
    setStatus("busy");
    try {
      const message = await requestEmail(email.trim());
      if (message === null) {
        setEmail("");
        setStatus("done");
        return;
      }
      setError(message);
    } catch {
      setError(copy.networkError);
    }
    setStatus("idle");
  };
  return (
    <form onSubmit={submit}>
      <h2>{title}</h2>
      {status === "done" ? <p role="status">{copy.emailAccepted}</p> : <>
        {error && <p role="alert">{error}</p>}
        {!sessionOnly && <>
          <FieldLabel htmlFor="account-email">{copy.emailAddress}</FieldLabel>
          <div style={{ ...fieldWrapStyle, marginBottom: "16px" }}>
            <span style={iconSpanStyle}><MailIcon /></span>
            <input id="account-email" type="email" required autoComplete="email" style={inputStyle}
              value={email} onChange={event => setEmail(event.target.value)} />
          </div>
        </>}
        <button type="submit" style={primaryButtonStyle(status === "busy")} disabled={status === "busy"}>
          {status === "busy" ? copy.sending : copy.sendEmail}
        </button>
      </>}
      {footer}
    </form>
  );
}
