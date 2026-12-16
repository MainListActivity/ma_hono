import { useEffect, useState } from "react";
import { useParams, useSearchParams } from "react-router";
import { localeFromUiLocales } from "../../../src/lib/ui-locale";
import { accountVerificationResend } from "../api/client";
import { AccountEmailForm } from "../components/auth/AccountEmailForm";
import { AuthShell } from "../components/auth/AuthShell";
import { tenantLoginCopy } from "./tenant-login-copy";

const messages = {
  zh: {
    email_service_unavailable: "当前未开放重发验证邮件。需要继续验证时，请联系原应用的管理员或支持。",
    temporarily_unavailable: "暂时无法确认重发请求。请先查收邮箱，稍后再试；仍未收到时请联系支持。",
    sign_in_required: "请返回原应用重新登录后再试。",
    email_already_verified: "当前账号的邮箱已验证。",
    email_resend_ineligible: "当前账号无法重发验证邮件，请联系支持。",
    rate_limited: "请求过于频繁，请稍后再试。",
    loading: "正在检查邮件服务…",
    accepted: "已受理重发请求，尚未确认送达。请查收当前账号的收件箱和垃圾邮件。"
  },
  en: {
    email_service_unavailable: "Resending verification emails is not enabled. Contact the original app’s administrator or support if you need verification.",
    temporarily_unavailable: "We couldn’t confirm your request. Check your inbox and try again later; contact support if you still receive nothing.",
    sign_in_required: "Return to the original app and sign in again.",
    email_already_verified: "Your email address is already verified.",
    email_resend_ineligible: "A verification email can’t be requested for this account. Contact support.",
    rate_limited: "Too many requests. Try again later.",
    loading: "Checking email service…",
    accepted: "Request received, but delivery is not confirmed. Check your inbox and spam folder."
  }
};

export default function VerificationResendPage() {
  const { tenant = "" } = useParams();
  const [search] = useSearchParams();
  const language = localeFromUiLocales(search.get("ui_locales"))
    ?? localeFromUiLocales(globalThis.navigator?.languages?.join(" ") || globalThis.navigator?.language) ?? "zh";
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
            const error = await accountVerificationResend(tenant, "POST", language);
            return error === null ? null : errorMessage(error);
          }} /> : <>
          <h1>{copy.resendVerification}</h1>
          {status?.error ? <p role="alert">{errorMessage(status.error)}</p> : <p role="status">{localized.loading}</p>}
        </>}
      </main>
    </AuthShell>
  );
}
