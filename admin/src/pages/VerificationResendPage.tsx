import { useEffect, useState } from "react";
import { useParams, useSearchParams } from "react-router";
import { localeFromUiLocales } from "../../../src/lib/ui-locale";
import { accountVerificationResend } from "../api/client";
import { AccountEmailForm } from "../components/auth/AccountEmailForm";
import { AuthShell } from "../components/auth/AuthShell";
import { tenantLoginCopy } from "./tenant-login-copy";

const messages = {
  zh: {
    email_service_unavailable: "邮件服务暂未开启。",
    sign_in_required: "请返回原应用重新登录后再试。",
    email_already_verified: "当前账号的邮箱已验证。",
    email_resend_ineligible: "当前账号无法重发验证邮件，请联系支持。",
    rate_limited: "请求过于频繁，请稍后再试。",
    loading: "正在检查邮件服务…",
    accepted: "已提交验证邮件请求，请查收当前账号的邮箱。"
  },
  en: {
    email_service_unavailable: "Email service is not available yet.",
    sign_in_required: "Return to the original app and sign in again.",
    email_already_verified: "Your email address is already verified.",
    email_resend_ineligible: "A verification email can’t be requested for this account. Contact support.",
    rate_limited: "Too many requests. Try again later.",
    loading: "Checking email service…",
    accepted: "Request received. Check the inbox for your account."
  }
};

export default function VerificationResendPage() {
  const { tenant = "" } = useParams();
  const [search] = useSearchParams();
  const language = localeFromUiLocales(search.get("ui_locales")) ?? "zh";
  const copy = tenantLoginCopy[language];
  const localized = messages[language];
  const [availability, setAvailability] = useState<{ tenant: string; error: string | null }>();

  useEffect(() => {
    let active = true;
    accountVerificationResend(tenant, "GET").then(error => {
      if (active) setAvailability({ tenant, error });
    }).catch(() => {
      if (active) setAvailability({ tenant, error: "request_failed" });
    });
    return () => { active = false; };
  }, [tenant]);

  const errorMessage = (code: string) =>
    Object.prototype.hasOwnProperty.call(localized, code) ? localized[code as keyof typeof localized] : copy.networkError;
  const status = availability?.tenant === tenant ? availability : undefined;
  return (
    <AuthShell>
      <main lang={language} style={{ width: "100%", maxWidth: "420px", margin: "auto", padding: "32px" }}>
        {status?.error === null ? <AccountEmailForm key={tenant} title={copy.resendVerification}
          copy={{ ...copy, emailAccepted: localized.accepted }} sessionOnly
          requestEmail={async () => {
            const error = await accountVerificationResend(tenant, "POST");
            return error === null ? null : errorMessage(error);
          }} /> : <>
          <h1>{copy.resendVerification}</h1>
          {status?.error ? <p role="alert">{errorMessage(status.error)}</p> : <p role="status">{localized.loading}</p>}
        </>}
      </main>
    </AuthShell>
  );
}
