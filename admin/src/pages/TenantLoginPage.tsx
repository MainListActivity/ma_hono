import { browserSupportsWebAuthn, startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { createContext, useContext, useEffect, useRef, useState } from "react";
import {
  type ChallengeInfo,
  requestPasswordReset,
  consumeMagicLink,
  consumeTestKitLink,
  finishPasskeyEnrollment,
  finishPasskeyLogin,
  getChallengeInfo,
  loginWithPassword,
  mfaEnrollFinish,
  mfaEnrollStart,
  mfaPasskeyFinish,
  mfaPasskeyStart,
  mfaSwitchToTotp,
  mfaTotpVerify,
  registerUser,
  requestMagicLink,
  startPasskeyEnrollment,
  startPasskeyLogin
} from "../api/client";
import {
  FieldLabel,
  fieldWrapStyle,
  iconSpanStyle,
  inputStyle,
  primaryButtonStyle
} from "../components/auth/AuthShell";
import {
  LockIcon,
  MailIcon,
  PasskeyButtonIcon,
  PasskeyIcon,
  UserIcon
} from "../components/auth/icons";
import { localeFromUiLocales, type UiLocale } from "../../../src/lib/ui-locale";
import { tenantBrandCopy, tenantLoginCopy } from "./tenant-login-copy";
import { isEmbedded, useEmbedReporter } from "../embed";
import { AccountEmailForm } from "../components/auth/AccountEmailForm";

const LoginCopyContext = createContext(tenantLoginCopy.zh);

type MfaState = "pending_totp" | "pending_passkey_step_up" | "pending_enrollment";

// ─── Shared visual behaviour ──────────────────────────────────────────────────

function focusInput(e: React.FocusEvent<HTMLInputElement>) {
  e.target.style.borderColor = "var(--accent-green)";
  e.target.style.boxShadow = "0 0 0 3px rgba(47,122,76,0.14)";
  e.target.style.background = "#fff";
}
function blurInput(e: React.FocusEvent<HTMLInputElement>) {
  e.target.style.borderColor = "var(--border)";
  e.target.style.boxShadow = "none";
  e.target.style.background = "var(--bg-input)";
}
function hoverPrimary(e: React.MouseEvent<HTMLButtonElement>) {
  if (!e.currentTarget.disabled) e.currentTarget.style.background = "var(--accent-green-deep)";
}
function unhoverPrimary(e: React.MouseEvent<HTMLButtonElement>) {
  if (!e.currentTarget.disabled) e.currentTarget.style.background = "var(--accent-green)";
}

const pwToggleStyle: React.CSSProperties = {
  position: "absolute", right: "8px", top: "50%", transform: "translateY(-50%)",
  border: 0, background: "transparent", color: "var(--text-secondary)",
  fontSize: "12px", fontWeight: 600, cursor: "pointer", padding: "6px 8px", borderRadius: "7px"
};

const linkStyle: React.CSSProperties = {
  fontSize: "12px", fontWeight: 600, color: "var(--accent-green)", textDecoration: "none",
  background: "none", border: "none", cursor: "pointer", padding: 0
};

function authErrorMessage(code: string | undefined, messages: Record<string, string>, fallback: string): string {
  return (code && messages[code]) ?? fallback;
}

// Errors from @simplewebauthn/browser carry the DOMException name. Cancelling the prompt is the common case.
function passkeyCeremonyErrorMessage(err: unknown, fallback: string, canceled: string): string {
  if (err instanceof Error && err.name === "NotAllowedError") return canceled;
  return fallback;
}

function ErrorBanner({ message }: { message: string }) {
  return (
    // role=alert：错误是提交后动态出现的，屏幕阅读器需要即时播报（WCAG 4.1.3 状态消息）
    <div role="alert" style={{
      marginBottom: "18px", padding: "10px 12px", borderRadius: "10px",
      border: "1px solid rgba(204,107,58,0.35)", background: "rgba(204,107,58,0.07)"
    }}>
      <span style={{ fontSize: "12.5px", color: "var(--accent-orange)", fontWeight: 600 }}>✕ {message}</span>
    </div>
  );
}

function Eyebrow({ children }: { children: React.ReactNode }) {
  return (
    <div style={{ fontSize: "11px", fontWeight: 700, letterSpacing: "0.18em", textTransform: "uppercase", color: "var(--accent-orange)", marginBottom: "16px" }}>
      {children}
    </div>
  );
}

// ─── Method tabs ───────────────────────────────────────────────────────────────

function MethodTabs({
  methods,
  active,
  onSelect
}: {
  methods: string[];
  active: string | null;
  onSelect: (m: string) => void;
}) {
  const copy = useContext(LoginCopyContext);
  return (
    <div style={{ display: "flex", gap: "4px", padding: "4px", background: "#ece7db", borderRadius: "11px", marginBottom: "26px" }}>
      {methods.map(method => {
        const isActive = active === method;
        return (
          <button
            key={method}
            type="button"
            onClick={() => onSelect(method)}
            style={{
              flex: 1, textAlign: "center", padding: "9px 8px", border: 0, borderRadius: "8px",
              fontFamily: "inherit", fontSize: "13px", fontWeight: 600, cursor: "pointer",
              transition: "all .15s",
              background: isActive ? "#ffffff" : "transparent",
              color: isActive ? "var(--text-primary)" : "var(--text-secondary)",
              boxShadow: isActive ? "0 1px 3px rgba(34,30,23,.14)" : "none"
            }}
          >
            {copy.methodLabels[method] ?? method}
          </button>
        );
      })}
    </div>
  );
}

// ─── Sub-forms ─────────────────────────────────────────────────────────────────

function RegisterForm({
  language,
  tenantSlug,
  loginChallenge,
  onBackToSignIn,
  transactionalEmailAvailable
}: {
  language: UiLocale;
  tenantSlug: string;
  loginChallenge: string;
  onBackToSignIn: () => void;
  transactionalEmailAvailable: boolean;
}) {
  const copy = useContext(LoginCopyContext);
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!transactionalEmailAvailable && password !== confirmPassword) {
      setError(copy.passwordMismatch);
      return;
    }
    if (!transactionalEmailAvailable && password.length < 8) {
      setError(copy.passwordTooShort);
      return;
    }
    setLoading(true);
    try {
      const res = await registerUser(tenantSlug, {
        login_challenge: loginChallenge,
        email,
        ...(username.trim() ? { username: username.trim() } : {}),
        ...(transactionalEmailAvailable ? {} : { password })
      }, transactionalEmailAvailable ? language : undefined);
      if (!res.ok) {
        const body = await res.json().catch(() => ({})) as { error?: string };
        setError(authErrorMessage(body.error, copy.registerErrors, copy.registrationFailed));
        return;
      }
      const body = await res.json().catch(() => ({})) as { accepted?: boolean; redirect_uri?: string };
      if (body.accepted === true) {
        setEmail(""); setPassword(""); setConfirmPassword(""); setUsername("");
        setAccepted(true);
        return;
      }
      if (body.redirect_uri) { window.location.href = body.redirect_uri; return; }
    } catch {
      setError(copy.networkError);
    } finally {
      setLoading(false);
    }
  };

  if (accepted) return (
    <section>
      <p role="status">{copy.emailAccepted}</p>
      <button type="button" onClick={onBackToSignIn} style={linkStyle}>{copy.backToSignIn}</button>
    </section>
  );

  return (
    <form onSubmit={handleSubmit}>
      {error && <ErrorBanner message={error} />}
      <FieldLabel htmlFor="tlf-email">{copy.emailAddress}</FieldLabel>
      <div style={{ ...fieldWrapStyle, marginBottom: "16px" }}>
        <span style={iconSpanStyle}><MailIcon /></span>
        <input id="tlf-email" type="email" value={email} onChange={e => setEmail(e.target.value)} required autoComplete="email"
          placeholder="alice@example.com" style={inputStyle} onFocus={focusInput} onBlur={blurInput} />
      </div>
      <FieldLabel htmlFor="tlf-username-opt">{copy.optionalUsername}</FieldLabel>
      <div style={{ ...fieldWrapStyle, marginBottom: "16px" }}>
        <span style={iconSpanStyle}><UserIcon /></span>
        <input id="tlf-username-opt" type="text" value={username} onChange={e => setUsername(e.target.value)} autoComplete="username"
          style={inputStyle} onFocus={focusInput} onBlur={blurInput} />
      </div>
      {transactionalEmailAvailable ? <p>{copy.choosePasswordFromEmail}</p> : <>
      <FieldLabel htmlFor="tlf-password-reg">{copy.password}</FieldLabel>
      <div style={{ ...fieldWrapStyle, marginBottom: "16px" }}>
        <span style={iconSpanStyle}><LockIcon /></span>
        <input id="tlf-password-reg" type="password" value={password} onChange={e => setPassword(e.target.value)} required autoComplete="new-password"
          placeholder="••••••••••" style={inputStyle} onFocus={focusInput} onBlur={blurInput} />
      </div>
      <FieldLabel htmlFor="tlf-password-confirm">{copy.confirmPassword}</FieldLabel>
      <div style={{ ...fieldWrapStyle, marginBottom: "24px" }}>
        <span style={iconSpanStyle}><LockIcon /></span>
        <input id="tlf-password-confirm" type="password" value={confirmPassword} onChange={e => setConfirmPassword(e.target.value)} required autoComplete="new-password"
          placeholder="••••••••••" style={inputStyle} onFocus={focusInput} onBlur={blurInput} />
      </div>
      </>}
      <button type="submit" disabled={loading} style={primaryButtonStyle(loading)} onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}>
        {loading ? copy.creatingAccount : copy.createAccount}
      </button>
      <div style={{ textAlign: "center", marginTop: "16px" }}>
        <button type="button" onClick={onBackToSignIn} style={{ ...linkStyle, color: "var(--text-muted)" }}>
          {copy.backToSignIn}
        </button>
      </div>
    </form>
  );
}

function PasswordForm({
  language,
  tenantSlug,
  loginChallenge,
  allowRegistration,
  transactionalEmailAvailable,
  onMfaRequired,
  onPasskeyOffer
}: {
  language: UiLocale;
  tenantSlug: string;
  loginChallenge: string;
  allowRegistration: boolean;
  transactionalEmailAvailable: boolean;
  onMfaRequired: (ctx: { mfaState: MfaState; loginChallenge: string; hasTotpFallback: boolean }) => void;
  onPasskeyOffer: (redirectUri: string) => void;
}) {
  const copy = useContext(LoginCopyContext);
  const [showReset, setShowReset] = useState(false);
  const [showRegister, setShowRegister] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await loginWithPassword(tenantSlug, loginChallenge, username, password);
      if (!res.ok) {
        const body = await res.json().catch(() => ({})) as { error?: string };
        setError(authErrorMessage(body.error, copy.loginErrors, copy.signInFailed));
        return;
      }
      const body = await res.json().catch(() => ({})) as {
        redirect_uri?: string;
        mfa_state?: string;
        login_challenge?: string;
        has_totp_fallback?: boolean;
        passkey_enrollment_offer?: boolean;
      };
      if (body.mfa_state && body.login_challenge) {
        onMfaRequired({
          mfaState: body.mfa_state as MfaState,
          loginChallenge: body.login_challenge,
          hasTotpFallback: body.has_totp_fallback ?? false
        });
        return;
      }
      // The session cookie is already set. Offer passkey registration before redirecting.
      if (body.redirect_uri && body.passkey_enrollment_offer && browserSupportsWebAuthn()) {
        onPasskeyOffer(body.redirect_uri);
        return;
      }
      if (body.redirect_uri) window.location.href = body.redirect_uri;
    } catch {
      setError(copy.networkError);
    } finally {
      setLoading(false);
    }
  };

  if (transactionalEmailAvailable && showReset) {
    return <AccountEmailForm title={copy.resetPassword} copy={copy}
      requestEmail={async email => { await requestPasswordReset(tenantSlug, email, language); return null; }}
      footer={<button type="button" onClick={() => setShowReset(false)} style={linkStyle}>{copy.backToSignIn}</button>} />;
  }
  if (showRegister) {
    return (
      <RegisterForm
        language={language}
        transactionalEmailAvailable={transactionalEmailAvailable}
        tenantSlug={tenantSlug}
        loginChallenge={loginChallenge}
        onBackToSignIn={() => setShowRegister(false)}
      />
    );
  }

  return (
    <form onSubmit={handleSubmit}>
      {error && <ErrorBanner message={error} />}
      <FieldLabel htmlFor="tlf-username">{copy.usernameOrEmail}</FieldLabel>
      <div style={{ ...fieldWrapStyle, marginBottom: "18px" }}>
        <span style={iconSpanStyle}><UserIcon /></span>
        <input
          id="tlf-username"
          type="text" value={username} onChange={e => setUsername(e.target.value)} required autoComplete="username"
          placeholder="alice@example.com" style={inputStyle} onFocus={focusInput} onBlur={blurInput}
        />
      </div>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "7px" }}>
        <label htmlFor="tlf-password-login" style={{ fontSize: "12px", fontWeight: 600, color: "var(--text-secondary)" }}>{copy.password}</label>
        {transactionalEmailAvailable && (
          <button type="button" onClick={() => setShowReset(true)} style={linkStyle}>{copy.forgotPassword}</button>
        )}
      </div>
      <div style={{ ...fieldWrapStyle, marginBottom: transactionalEmailAvailable ? "24px" : "8px" }}>
        <span style={iconSpanStyle}><LockIcon /></span>
        <input
          id="tlf-password-login"
          aria-describedby={transactionalEmailAvailable ? undefined : "tlf-reset-help"}
          type={showPw ? "text" : "password"} value={password} onChange={e => setPassword(e.target.value)} required autoComplete="current-password"
          placeholder="••••••••••" style={{ ...inputStyle, paddingRight: "64px" }} onFocus={focusInput} onBlur={blurInput}
        />
        <button type="button" onClick={() => setShowPw(s => !s)} style={pwToggleStyle}>{showPw ? copy.hide : copy.show}</button>
      </div>
      {!transactionalEmailAvailable && (
        <p id="tlf-reset-help" style={{ margin: "0 0 16px", fontSize: "12.5px", lineHeight: 1.5, color: "var(--text-secondary)" }}>
          {copy.passwordResetUnavailable}
        </p>
      )}
      <button type="submit" disabled={loading} style={primaryButtonStyle(loading)} onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}>
        {loading ? copy.signingIn : copy.signIn}
      </button>
      {allowRegistration && (
        <div style={{ textAlign: "center", marginTop: "16px", fontSize: "12.5px", color: "var(--text-muted)" }}>
          {copy.noAccount}{" "}
          <button type="button" onClick={() => setShowRegister(true)} style={linkStyle}>{copy.register}</button>
        </div>
      )}
    </form>
  );
}

function MagicLinkForm({
  tenantSlug,
  loginChallenge
}: {
  tenantSlug: string;
  loginChallenge: string;
}) {
  const copy = useContext(LoginCopyContext);
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [sent, setSent] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const result = await requestMagicLink(tenantSlug, loginChallenge, email);
      if (result === "sent") setSent(true);
      else if (result === "disabled") setError(copy.magicLinkDisabled);
      else if (result === "temporarily_unavailable") setError(copy.signInTemporarilyUnavailable);
      else if (result === "too_many_requests") setError(copy.tooManyAttempts);
      else setError(copy.magicLinkFailed);
    } catch {
      setError(copy.networkError);
    } finally {
      setLoading(false);
    }
  };

  if (sent) {
    return (
      <div style={{ textAlign: "center", padding: "16px 0" }}>
        <div style={{ display: "grid", placeItems: "center", width: "64px", height: "64px", borderRadius: "18px", background: "#e7f0e4", margin: "0 auto 18px" }}>
          <MailIcon size={28} color="var(--accent-green)" />
        </div>
        <h3 className="font-serif" style={{ margin: "0 0 8px", fontWeight: 600, fontSize: "19px", color: "var(--text-primary)" }}>{copy.checkEmail}</h3>
        <p style={{ fontSize: "13px", lineHeight: 1.6, color: "var(--text-secondary)" }}>
          {copy.magicLinkSentPrefix}<strong style={{ color: "var(--text-primary)" }}>{email}</strong>{copy.magicLinkSentSuffix}
        </p>
      </div>
    );
  }

  return (
    <form onSubmit={handleSubmit}>
      {error && <ErrorBanner message={error} />}
      <FieldLabel htmlFor="tlf-magic-email">{copy.emailAddress}</FieldLabel>
      <div style={{ ...fieldWrapStyle, marginBottom: "18px" }}>
        <span style={iconSpanStyle}><MailIcon /></span>
        <input
          id="tlf-magic-email"
          type="email" value={email} onChange={e => setEmail(e.target.value)} required autoComplete="email"
          placeholder="alice@example.com" style={inputStyle} onFocus={focusInput} onBlur={blurInput}
        />
      </div>
      <div style={{ display: "flex", gap: "9px", alignItems: "flex-start", background: "var(--bg-input)", border: "1px solid var(--border)", borderRadius: "11px", padding: "13px 14px", marginBottom: "24px" }}>
        <span style={{ flexShrink: 0, marginTop: "1px" }}><MailIcon size={17} color="var(--accent-orange)" /></span>
        <span style={{ fontSize: "12.5px", lineHeight: 1.55, color: "var(--text-secondary)" }}>
          {copy.magicLinkDescription}
        </span>
      </div>
      <button type="submit" disabled={loading} style={primaryButtonStyle(loading)} onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}>
        {loading ? copy.sending : copy.sendSignInLink}
      </button>
    </form>
  );
}

function PasskeyForm({
  tenantSlug,
  loginChallenge,
  onMfaRequired
}: {
  tenantSlug: string;
  loginChallenge: string;
  onMfaRequired: (ctx: { mfaState: MfaState; loginChallenge: string; hasTotpFallback: boolean }) => void;
}) {
  const copy = useContext(LoginCopyContext);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handlePasskeyLogin = async () => {
    setError(null);
    setLoading(true);
    try {
      const start = await startPasskeyLogin(tenantSlug, loginChallenge);
      const credential = await startAuthentication({ optionsJSON: start.options });

      const res = await finishPasskeyLogin(tenantSlug, start.ceremony_id, loginChallenge, credential);
      if (!res.ok) {
        const body = await res.json().catch(() => ({})) as { error?: string };
        setError(authErrorMessage(body.error, copy.passkeyLoginErrors, copy.passkeyVerificationFailed));
        return;
      }
      const body = await res.json().catch(() => ({})) as {
        redirect_uri?: string;
        mfa_state?: string;
        login_challenge?: string;
        has_totp_fallback?: boolean;
      };
      if (body.mfa_state && body.login_challenge) {
        onMfaRequired({
          mfaState: body.mfa_state as MfaState,
          loginChallenge: body.login_challenge,
          hasTotpFallback: body.has_totp_fallback ?? false
        });
        return;
      }
      if (body.redirect_uri) window.location.href = body.redirect_uri;
    } catch (err) {
      setError(passkeyCeremonyErrorMessage(err, copy.passkeyRetry, copy.passkeyCanceled));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center", paddingTop: "6px" }}>
      {error && <div style={{ alignSelf: "stretch" }}><ErrorBanner message={error} /></div>}
      <div style={{ display: "grid", placeItems: "center", width: "64px", height: "64px", borderRadius: "18px", background: "#e7f0e4", marginBottom: "18px" }}>
        <PasskeyIcon size={30} />
      </div>
      <h3 className="font-serif" style={{ margin: "0 0 8px", fontWeight: 600, fontSize: "19px", color: "var(--text-primary)" }}>{copy.signInWithPasskey}</h3>
      <p style={{ margin: "0 0 24px", fontSize: "13px", lineHeight: 1.6, color: "var(--text-secondary)", maxWidth: "300px" }}>
        {copy.passkeyDescription}
      </p>
      <button
        type="button" disabled={loading} onClick={handlePasskeyLogin}
        style={{ ...primaryButtonStyle(loading), display: "flex", alignItems: "center", justifyContent: "center", gap: "9px" }}
        onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}
      >
        <PasskeyButtonIcon />
        {loading ? copy.waitingForPasskey : copy.verifyPasskey}
      </button>
    </div>
  );
}

// Shown once after a password login when the user has no passkey yet. Both choices continue to
// the client, so the offer never blocks sign-in.
function PasskeyEnrollmentOffer({
  tenantSlug,
  redirectUri
}: {
  tenantSlug: string;
  redirectUri: string;
}) {
  const copy = useContext(LoginCopyContext);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleAdd = async () => {
    setError(null);
    setLoading(true);
    try {
      const start = await startPasskeyEnrollment(tenantSlug);
      const credential = await startRegistration({ optionsJSON: start.options });
      const res = await finishPasskeyEnrollment(tenantSlug, start.ceremony_id, credential);
      if (!res.ok) {
        const body = await res.json().catch(() => ({})) as { error?: string };
        setError(authErrorMessage(body.error, copy.passkeyEnrollmentErrors, copy.enrollmentFailed));
        return;
      }
      window.location.href = redirectUri;
    } catch (err) {
      setError(passkeyCeremonyErrorMessage(err, copy.enrollmentFailed, copy.passkeyCanceled));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center", paddingTop: "6px" }}>
      {error && <div style={{ alignSelf: "stretch" }}><ErrorBanner message={error} /></div>}
      <div style={{ display: "grid", placeItems: "center", width: "64px", height: "64px", borderRadius: "18px", background: "#e7f0e4", marginBottom: "18px" }}>
        <PasskeyIcon size={30} />
      </div>
      <h3 className="font-serif" style={{ margin: "0 0 8px", fontWeight: 600, fontSize: "19px", color: "var(--text-primary)" }}>{copy.addPasskey}</h3>
      <p style={{ margin: "0 0 24px", fontSize: "13px", lineHeight: 1.6, color: "var(--text-secondary)", maxWidth: "300px" }}>
        {copy.enrollmentDescription}
      </p>
      <button
        type="button" disabled={loading} onClick={handleAdd}
        style={{ ...primaryButtonStyle(loading), display: "flex", alignItems: "center", justifyContent: "center", gap: "9px" }}
        onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}
      >
        <PasskeyButtonIcon />
        {loading ? copy.waitingForPasskey : copy.addPasskey}
      </button>
      <button
        type="button" disabled={loading}
        onClick={() => { window.location.href = redirectUri; }}
        style={{ ...linkStyle, color: "var(--text-muted)", marginTop: "16px" }}
      >
        {copy.skipEnrollment}
      </button>
    </div>
  );
}

// ─── MFA view components ──────────────────────────────────────────────────────

function MfaTotpVerifyView({
  tenantSlug, loginChallenge
}: {
  tenantSlug: string; loginChallenge: string;
}) {
  const copy = useContext(LoginCopyContext);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await mfaTotpVerify(tenantSlug, loginChallenge, code);
      const body = await res.json().catch(() => ({})) as {
        error?: string; remaining_attempts?: number; redirect_uri?: string
      };
      if (body.redirect_uri) { window.location.href = body.redirect_uri; return; }
      if (body.error === "challenge_invalidated") {
        setError(copy.tooManyAttempts);
      } else {
        setError(copy.invalidCode(body.remaining_attempts));
      }
    } catch { setError(copy.networkError); }
    finally { setLoading(false); }
  };

  return (
    <form onSubmit={handleVerify}>
      <Eyebrow>{copy.twoStepVerification}</Eyebrow>
      {error && <ErrorBanner message={error} />}
      <FieldLabel htmlFor="tlf-otp">{copy.authenticatorCode}</FieldLabel>
      <div style={{ ...fieldWrapStyle, marginBottom: "24px" }}>
        <span style={iconSpanStyle}><LockIcon /></span>
        <input id="tlf-otp" type="text" inputMode="numeric" pattern="[0-9]{6}" maxLength={6}
          value={code} onChange={e => setCode(e.target.value.replace(/\D/g, ""))}
          required autoComplete="one-time-code" placeholder="000000"
          style={inputStyle} onFocus={focusInput} onBlur={blurInput} />
      </div>
      <button type="submit" disabled={loading || code.length !== 6} style={primaryButtonStyle(loading || code.length !== 6)}
        onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}>
        {loading ? copy.verifying : copy.verify}
      </button>
    </form>
  );
}

function MfaPasskeyStepUpView({
  tenantSlug, loginChallenge, hasTotpFallback, onSwitchToTotp
}: {
  tenantSlug: string; loginChallenge: string; hasTotpFallback: boolean;
  onSwitchToTotp: () => void;
}) {
  const copy = useContext(LoginCopyContext);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleStepUp = async () => {
    setError(null); setLoading(true);
    try {
      const start = await mfaPasskeyStart(tenantSlug, loginChallenge);
      const credential = await startAuthentication({ optionsJSON: start.options });
      const res = await mfaPasskeyFinish(tenantSlug, loginChallenge, start.options.challenge, credential);
      const body = await res.json().catch(() => ({})) as { error?: string; redirect_uri?: string };
      if (body.redirect_uri) { window.location.href = body.redirect_uri; return; }
      if (body.error === "challenge_invalidated") {
        setError(copy.tooManyAttempts);
      } else {
        setError(copy.passkeyRetry);
      }
    } catch (err) {
      setError(passkeyCeremonyErrorMessage(err, copy.passkeyRetry, copy.passkeyCanceled));
    } finally { setLoading(false); }
  };

  return (
    <div>
      <Eyebrow>{copy.passkeyVerification}</Eyebrow>
      {error && <ErrorBanner message={error} />}
      <div style={{ display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center" }}>
        <div style={{ display: "grid", placeItems: "center", width: "64px", height: "64px", borderRadius: "18px", background: "#e7f0e4", marginBottom: "18px" }}>
          <PasskeyIcon size={30} />
        </div>
        <p style={{ margin: "0 0 24px", fontSize: "13px", lineHeight: 1.6, color: "var(--text-secondary)", maxWidth: "300px" }}>
          {copy.stepUpDescription}
        </p>
        <button type="button" disabled={loading} onClick={handleStepUp}
          style={{ ...primaryButtonStyle(loading), display: "flex", alignItems: "center", justifyContent: "center", gap: "9px" }}
          onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}>
          <PasskeyButtonIcon />
          {loading ? copy.waitingForPasskey : copy.verifyWithPasskey}
        </button>
        {hasTotpFallback && (
          <button type="button" onClick={onSwitchToTotp} style={{ ...linkStyle, color: "var(--text-muted)", marginTop: "16px" }}>
            {copy.switchToAuthenticator}
          </button>
        )}
      </div>
    </div>
  );
}

function MfaEnrollTotpView({
  tenantSlug, loginChallenge
}: {
  tenantSlug: string; loginChallenge: string;
}) {
  const copy = useContext(LoginCopyContext);
  const [step, setStep] = useState<"loading" | "setup" | "confirm">("loading");
  const [secret, setSecret] = useState("");
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    mfaEnrollStart(tenantSlug, loginChallenge)
      .then(async ({ provisioning_uri, secret: rawSecret }) => {
        setSecret(rawSecret);
        // Render QR code using qrcode package
        const QRCode = await import("qrcode");
        const dataUrl = await QRCode.toDataURL(provisioning_uri);
        setQrDataUrl(dataUrl);
        setStep("setup");
      })
      .catch(() => setError(copy.enrollmentStartFailed));
  }, [tenantSlug, loginChallenge]);

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null); setLoading(true);
    try {
      const res = await mfaEnrollFinish(tenantSlug, loginChallenge, code);
      const body = await res.json().catch(() => ({})) as { error?: string; redirect_uri?: string };
      if (body.redirect_uri) { window.location.href = body.redirect_uri; return; }
      if (body.error === "challenge_invalidated") {
        setError(copy.tooManyAttempts);
      } else {
        setError(copy.invalidCodeRetry);
      }
    } catch { setError(copy.networkError); }
    finally { setLoading(false); }
  };

  if (step === "loading") {
    return <div style={{ textAlign: "center", padding: "24px 0" }}>
      <p style={{ fontSize: "13px", color: "var(--text-muted)" }}>{copy.settingUpVerification}</p>
      {error && <p style={{ color: "var(--accent-orange)", fontSize: "12.5px" }}>{error}</p>}
    </div>;
  }

  if (step === "setup") {
    return (
      <div>
        <Eyebrow>{copy.setUpAuthenticator}</Eyebrow>
        <p style={{ fontSize: "13px", lineHeight: 1.6, color: "var(--text-secondary)", marginBottom: "16px" }}>
          {copy.scanCode}
        </p>
        {qrDataUrl && <img src={qrDataUrl} alt={copy.totpQrCode}
          style={{ display: "block", margin: "0 auto 16px", width: "180px", height: "180px", borderRadius: "12px", border: "1px solid var(--border)" }} />}
        <div style={{ background: "var(--bg-input)", border: "1px solid var(--border)", borderRadius: "10px", padding: "10px 12px", marginBottom: "24px",
          fontFamily: "monospace", fontSize: "12px", color: "var(--text-secondary)", wordBreak: "break-all" }}>
          {secret}
        </div>
        <button type="button" onClick={() => setStep("confirm")} style={primaryButtonStyle(false)}
          onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}>
          {copy.scannedCode}
        </button>
      </div>
    );
  }

  return (
    <form onSubmit={handleConfirm}>
      <Eyebrow>{copy.confirmSetup}</Eyebrow>
      {error && <ErrorBanner message={error} />}
      <p style={{ fontSize: "13px", lineHeight: 1.6, color: "var(--text-secondary)", marginBottom: "16px" }}>
        {copy.confirmSetupDescription}
      </p>
      <FieldLabel htmlFor="tlf-otp-confirm">{copy.confirmCode}</FieldLabel>
      <div style={{ ...fieldWrapStyle, marginBottom: "24px" }}>
        <span style={iconSpanStyle}><LockIcon /></span>
        <input id="tlf-otp-confirm" type="text" inputMode="numeric" pattern="[0-9]{6}" maxLength={6}
          value={code} onChange={e => setCode(e.target.value.replace(/\D/g, ""))}
          required autoComplete="one-time-code" placeholder="000000"
          style={inputStyle} onFocus={focusInput} onBlur={blurInput} />
      </div>
      <button type="submit" disabled={loading || code.length !== 6} style={primaryButtonStyle(loading || code.length !== 6)}
        onMouseEnter={hoverPrimary} onMouseLeave={unhoverPrimary}>
        {loading ? copy.confirming : copy.confirmAndSignIn}
      </button>
      <div style={{ textAlign: "center", marginTop: "16px" }}>
        <button type="button" onClick={() => setStep("setup")} style={{ ...linkStyle, color: "var(--text-muted)" }}>
          {copy.backToQrCode}
        </button>
      </div>
    </form>
  );
}

// ─── Magic link consume handler ───────────────────────────────────────────────

function MagicLinkConsuming({
  tenantSlug,
  token
}: {
  tenantSlug: string;
  token: string;
}) {
  const copy = useContext(LoginCopyContext);
  const [error, setError] = useState<"expiredMagicLink" | "magicLinkVerificationFailed" | null>(null);

  useEffect(() => {
    consumeMagicLink(tenantSlug, token).then(async res => {
      if (res.ok) {
        const body = await res.json().catch(() => ({})) as { redirect_uri?: string };
        if (body.redirect_uri) { window.location.href = body.redirect_uri; return; }
      }
      setError("expiredMagicLink");
    }).catch(() => {
      setError("magicLinkVerificationFailed");
    });
  }, [tenantSlug, token]);

  if (error) {
    return (
      <div style={{ textAlign: "center", padding: "24px 0" }}>
        <h3 className="font-serif" style={{ margin: "0 0 8px", fontWeight: 600, fontSize: "18px", color: "var(--accent-orange)" }}>{copy.invalidLink}</h3>
        <p style={{ fontSize: "13px", color: "var(--text-secondary)" }}>{copy[error]}</p>
      </div>
    );
  }

  return (
    <div style={{ textAlign: "center", padding: "24px 0" }}>
      <p style={{ fontSize: "13px", color: "var(--text-muted)" }}>{copy.verifyingLink}</p>
    </div>
  );
}

// ─── Page shell ───────────────────────────────────────────────────────────────

export default function TenantLoginPage({ tenantSlug, searchParams }: {
  tenantSlug: string | undefined;
  searchParams: URLSearchParams;
}) {
  const loginChallenge = searchParams.get("login_challenge") ?? "";
  const magicLinkToken = searchParams.get("token");
  const uiLocales = searchParams.get("ui_locales");

  const [negotiatedLocale, setNegotiatedLocale] = useState<UiLocale>();
  const language = localeFromUiLocales(uiLocales) ?? negotiatedLocale ?? "zh";
  const copy = tenantLoginCopy[language];
  const [info, setInfo] = useState<ChallengeInfo | null>(null);
  const [activeMethod, setActiveMethod] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<"noSession" | "invalidSession" | null>(null);
  const [mfaContext, setMfaContext] = useState<{
    mfaState: MfaState;
    loginChallenge: string;
    hasTotpFallback: boolean;
  } | null>(null);
  const [testKitToken, setTestKitToken] = useState(() => {
    if (tenantSlug !== "ck" || typeof window === "undefined") return null;
    const token = new URLSearchParams(window.location.hash.slice(1)).get("test-kit-login");
    return token && /^[0-9a-f]{64}$/.test(token) ? token : null;
  });
  const [testKitLinkFailed, setTestKitLinkFailed] = useState(false);
  const [testKitLinkBusy, setTestKitLinkBusy] = useState(false);
  const testKitStarted = useRef(false);
  useEffect(() => {
    if (testKitToken && window.location.hash) {
      history.replaceState(history.state, "", window.location.pathname + window.location.search);
    }
  }, [testKitToken]);

  async function confirmTestKitLogin() {
    if (!testKitToken || !loginChallenge || testKitStarted.current) return;
    testKitStarted.current = true;
    setTestKitLinkBusy(true);
    try {
      const response = await consumeTestKitLink(loginChallenge, testKitToken);
      const result = await response.json().catch(() => null) as {
        redirect_uri?: string; login_challenge?: string; mfa_state?: MfaState; has_totp_fallback?: boolean;
      } | null;
      if (!response.ok || !result) throw new Error("test_kit_link_failed");
      if (result.mfa_state && result.login_challenge) {
        setMfaContext({
          mfaState: result.mfa_state,
          loginChallenge: result.login_challenge,
          hasTotpFallback: result.has_totp_fallback === true
        });
        return;
      }
      if (!result.redirect_uri) throw new Error("test_kit_link_failed");
      window.location.assign(result.redirect_uri);
    } catch {
      // Do not replay a credential whose consumption outcome is unknown.
      setTestKitLinkFailed(true);
    } finally {
      setTestKitToken(null);
      setTestKitLinkBusy(false);
    }
  }

  // Redirect target held back while the user decides whether to add a passkey.
  const [passkeyOfferRedirect, setPasskeyOfferRedirect] = useState<string | null>(null);

  useEffect(() => {
    let ignore = false;

    setInfo(null);
    setActiveMethod(null);
    setLoadError(null);
    setNegotiatedLocale(undefined);

    if (!tenantSlug) {
      setLoadError("noSession");
      return;
    }
    getChallengeInfo(tenantSlug, loginChallenge, uiLocales).then(({ info: data, locale }) => {
      if (ignore) return;
      setNegotiatedLocale(locale);
      if (!data) {
        setLoadError(loginChallenge ? "invalidSession" : "noSession");
        return;
      }
      setInfo(data);
      if (data.methods.length > 0) setActiveMethod(data.methods[0].method);
    }).catch(() => {
      if (ignore) return;
      setLoadError(loginChallenge ? "invalidSession" : "noSession");
    });

    return () => {
      ignore = true;
    };
  }, [tenantSlug, loginChallenge, uiLocales]);

  const brand = tenantBrandCopy(language, info?.tenant_display_name);
  const tenantName = brand.tenantName;
  const tenantInitial = tenantName.trim().charAt(0) || "·";
  const passwordAllowRegistration = info?.methods.find((m) => m.method === "password")?.allow_registration ?? false;

  const rootRef = useRef<HTMLDivElement>(null);
  useEmbedReporter(rootRef, info !== null || loadError !== null);

  useEffect(() => {
    const previousLanguage = document.documentElement.lang;
    document.documentElement.lang = language;
    return () => { document.documentElement.lang = previousLanguage; };
  }, [language]);

  useEffect(() => {
    document.title = info ? `${copy.signInTo(info.tenant_display_name)}｜${copy.productName}` : copy.productName;
  }, [copy, info]);

  // 持久化静态壳同步：就地改文本（不换节点，保住 LCP），仅在标准登录视图显示静态头
  const standardSignInView = !loadError && !magicLinkToken && !testKitToken && !testKitLinkFailed
    && passkeyOfferRedirect === null && mfaContext === null;
  useEffect(() => {
    const header = document.getElementById("static-header");
    if (header) header.style.display = standardSignInView ? "" : "none";
  }, [standardSignInView]);

  useEffect(() => {
    const eyebrow = document.getElementById("static-eyebrow");
    if (eyebrow) eyebrow.textContent = isEmbedded ? copy.signInTo(tenantName) : copy.signIn;
    const h1 = document.getElementById("static-h1");
    if (h1) h1.textContent = copy.welcomeBack;
    const intro = document.getElementById("static-intro");
    if (intro) intro.textContent = copy.chooseMethod;
    const tenant = document.getElementById("static-tenant-name");
    if (tenant) tenant.textContent = tenantName;
    const initial = document.getElementById("static-tenant-initial");
    if (initial) initial.textContent = tenantInitial;
    const continueTo = document.getElementById("static-continue-to");
    if (continueTo) continueTo.textContent = brand.continueTo;
    const brandName = document.getElementById("static-brand-name");
    if (brandName) brandName.textContent = brand.productBrand;
    const brandIdentity = document.getElementById("static-brand-identity");
    if (brandIdentity) brandIdentity.textContent = brand.identity;
    const brandH2 = document.querySelector("#static-brand h2");
    if (brandH2) brandH2.innerHTML = `${brand.heading}<br>${brand.subheading}`;
    const brandDesc = document.querySelector("#static-brand div:nth-of-type(2) p");
    if (brandDesc) brandDesc.textContent = brand.description;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [language, tenantName, tenantInitial, copy, brand]);

  return (
    <LoginCopyContext.Provider value={copy}>
    <div ref={rootRef} lang={language} style={{ display: "flex", flexDirection: "column", flex: 1 }}>
        {loadError ? (
          <div style={{ margin: "auto 0", textAlign: "center" }}>
            <h1 className="font-serif" style={{ margin: "0 0 10px", fontWeight: 600, fontSize: "22px", color: "var(--accent-orange)" }}>{copy.sessionError}</h1>
            <p style={{ fontSize: "13.5px", lineHeight: 1.6, color: "var(--text-secondary)" }}>{copy[loadError]}</p>
          </div>
        ) : !info ? (
          <div style={{ margin: "auto 0", textAlign: "center", color: "var(--text-muted)", fontSize: "13px" }}>{copy.loading}</div>
        ) : testKitToken || testKitLinkFailed ? (
          <div style={{ margin: "auto 0", textAlign: "center" }}>
            {testKitLinkFailed ? (
              <p role="alert" style={{ color: "var(--accent-orange)" }}>
                {language === "en" ? "This test sign-in link couldn't be used. Request a new link." : "此测试登录链接无法使用，请重新签发。"}
              </p>
            ) : (
              <button type="button" disabled={testKitLinkBusy} onClick={() => { void confirmTestKitLogin(); }}>
                {language === "en" ? "Sign in to the test account" : "登录测试账号"}
              </button>
            )}
          </div>
        ) : magicLinkToken ? (
          <div style={{ margin: "auto 0" }}>
            <MagicLinkConsuming tenantSlug={tenantSlug!} token={magicLinkToken} />
          </div>
        ) : passkeyOfferRedirect !== null ? (
          <div style={{ margin: "auto 0" }}>
            <PasskeyEnrollmentOffer tenantSlug={tenantSlug!} redirectUri={passkeyOfferRedirect} />
          </div>
        ) : mfaContext !== null ? (
          <div>
            <div style={{ fontSize: "11px", fontWeight: 700, letterSpacing: "0.18em", textTransform: "uppercase", color: "var(--accent-orange)", marginBottom: "10px" }}>{copy.verify}</div>
            <h1 className="font-serif" style={{ margin: "0 0 24px", fontWeight: 600, fontSize: "26px", color: "var(--text-primary)" }}>{copy.securityVerification}</h1>
            {mfaContext.mfaState === "pending_totp" && (
              <MfaTotpVerifyView tenantSlug={tenantSlug!} loginChallenge={mfaContext.loginChallenge} />
            )}
            {mfaContext.mfaState === "pending_passkey_step_up" && (
              <MfaPasskeyStepUpView
                tenantSlug={tenantSlug!}
                loginChallenge={mfaContext.loginChallenge}
                hasTotpFallback={mfaContext.hasTotpFallback}
                onSwitchToTotp={async () => {
                  await mfaSwitchToTotp(tenantSlug!, mfaContext.loginChallenge);
                  setMfaContext(prev => prev ? { ...prev, mfaState: "pending_totp" } : null);
                }}
              />
            )}
            {mfaContext.mfaState === "pending_enrollment" && (
              <MfaEnrollTotpView tenantSlug={tenantSlug!} loginChallenge={mfaContext.loginChallenge} />
            )}
          </div>
        ) : (
          <>
            {info.methods.length > 1 && (
              <MethodTabs
                methods={info.methods.map(m => m.method)}
                active={activeMethod}
                onSelect={setActiveMethod}
              />
            )}

            {info.methods.length === 0 ? (
              <p style={{ fontSize: "13px", color: "var(--text-secondary)", textAlign: "center" }}>
                {copy.noMethods}
              </p>
            ) : activeMethod === "password" ? (
              <PasswordForm
                language={language}
                tenantSlug={tenantSlug!}
                loginChallenge={loginChallenge}
                allowRegistration={passwordAllowRegistration}
                transactionalEmailAvailable={info.transactional_email_available === true}
                onMfaRequired={(ctx) => setMfaContext(ctx)}
                onPasskeyOffer={(redirectUri) => setPasskeyOfferRedirect(redirectUri)}
              />
            ) : activeMethod === "magic_link" ? (
              <MagicLinkForm tenantSlug={tenantSlug!} loginChallenge={loginChallenge} />
            ) : activeMethod === "passkey" ? (
              <PasskeyForm
                tenantSlug={tenantSlug!}
                loginChallenge={loginChallenge}
                onMfaRequired={(ctx) => setMfaContext(ctx)}
              />
            ) : null}

            {!passwordAllowRegistration && (
              <div style={{ marginTop: "auto", paddingTop: "26px", textAlign: "center", fontSize: "12.5px", color: "var(--text-muted)" }}>
                {copy.noAccount}{" "}{copy.contactAdmin}
              </div>
            )}
          </>
        )}
    </div>
    </LoginCopyContext.Provider>
  );
}
