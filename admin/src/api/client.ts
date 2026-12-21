import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON
} from "@simplewebauthn/browser";
import type { UiLocale } from "../../../src/lib/ui-locale";

// SPA and Worker API share the same origin (auth.{domain}), so use a relative base path.
const BASE_URL = "/api";

export interface TenantSummary {
  id: string;
  slug: string;
  display_name: string;
  status: "active" | "disabled";
  issuer: string | null;
}

export interface UserSummary {
  id: string;
  email: string;
  display_name: string;
  status: string;
}

class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string
  ) {
    super(message);
  }
}

const authHeaders = (token: string) => ({
  Authorization: `Bearer ${token}`,
  "Content-Type": "application/json"
});

const checkOk = async (res: Response) => {
  if (res.status === 401) {
    sessionStorage.removeItem("admin_session_token");
    window.location.href = "/login";
    throw new ApiError(401, "unauthorized");
  }
  if (!res.ok) {
    throw new ApiError(res.status, `Request failed: ${res.status}`);
  }
  return res;
};

export const login = async (email: string, password: string) => {
  const res = await fetch(`${BASE_URL}/admin/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password })
  });
  if (!res.ok) throw new ApiError(res.status, "Login failed");
  return res.json() as Promise<{ email: string; session_token: string }>;
};

export const listTenants = async (token: string) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants`, { headers: authHeaders(token) })
  );
  return res.json() as Promise<{ tenants: TenantSummary[] }>;
};

export const getTenant = async (token: string, tenantId: string) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}`, { headers: authHeaders(token) })
  );
  return res.json() as Promise<TenantSummary>;
};

export const updateTenant = async (
  token: string,
  tenantId: string,
  payload: { display_name?: string; status?: string; primary_issuer_url?: string }
) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}`, {
      method: "PATCH",
      headers: authHeaders(token),
      body: JSON.stringify(payload)
    })
  );
  return res.json() as Promise<TenantSummary>;
};

export const deleteTenant = async (token: string, tenantId: string) => {
  await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}`, {
      method: "DELETE",
      headers: authHeaders(token)
    })
  );
};

export const prepareTenantKey = async (
  token: string,
  tenantId: string
): Promise<{ kid: string; alg: string; published_at: string; status: "prepublished" }> => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/keys/rotate`, {
      method: "POST",
      headers: authHeaders(token)
    })
  );
  return res.json() as Promise<{ kid: string; alg: string; published_at: string; status: "prepublished" }>;
};

export const createTenant = async (token: string, slug: string, displayName: string) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants`, {
      method: "POST",
      headers: authHeaders(token),
      body: JSON.stringify({ slug, display_name: displayName })
    })
  );
  return res.json() as Promise<{ id: string; slug: string; display_name: string; issuer: string }>;
};

export const listUsers = async (token: string, tenantId: string) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/users`, { headers: authHeaders(token) })
  );
  return res.json() as Promise<{ users: UserSummary[] }>;
};

export const provisionUser = async (
  token: string,
  tenantId: string,
  email: string,
  displayName: string,
  username?: string
) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/users`, {
      method: "POST",
      headers: authHeaders(token),
      body: JSON.stringify({
        email,
        display_name: displayName,
        ...(username ? { username } : {})
      })
    })
  );
  return res.json();
};

// ─── Client management API ───────────────────────────────────────────────────

export interface ClientSummary {
  id: string;
  client_id: string;
  client_name: string;
  application_type: "web" | "native";
  client_profile: "spa" | "web" | "native" | "db";
  access_token_audience: string | null;
  initiate_login_uri: string | null;
  claim_hook_url: string | null;
  claim_hook_auth_header_name: string | null;
  claim_hook_auth_header_value: string | null;
  access_token_custom_claims_count?: number;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  token_endpoint_auth_method: string;
  trust_level: string;
  consent_policy: string;
  auth_method_policy: AuthMethodPolicyWire | null;
}

export interface AuthMethodPolicyWire {
  password: {
    enabled: boolean;
    allow_registration: boolean;
    token_ttl_seconds: number;
  };
  magic_link: {
    enabled: boolean;
    allow_registration: boolean;
    token_ttl_seconds: number;
  };
  passkey: {
    enabled: boolean;
    allow_registration: boolean;
    token_ttl_seconds: number;
  };
  google: {
    enabled: boolean;
    token_ttl_seconds: number;
  };
  apple: {
    enabled: boolean;
    token_ttl_seconds: number;
  };
  facebook: {
    enabled: boolean;
    token_ttl_seconds: number;
  };
  wechat: {
    enabled: boolean;
    token_ttl_seconds: number;
  };
  mfa_required: boolean;
}

export const listClients = async (token: string, tenantId: string) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/clients`, { headers: authHeaders(token) })
  );
  return res.json() as Promise<{ clients: ClientSummary[] }>;
};

export interface ClientDetail extends ClientSummary {
  access_token_custom_claims?: {
    claim_name: string;
    source_type: "fixed" | "user_field" | "hook";
    fixed_value: string | null;
    user_field: string | null;
    hook_field: string | null;
  }[];
}

export const getClient = async (token: string, tenantId: string, clientId: string) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/clients/${clientId}`, {
      headers: authHeaders(token)
    })
  );
  return res.json() as Promise<ClientDetail>;
};

export const updateClientAuthMethodPolicy = async (
  token: string,
  tenantId: string,
  clientId: string,
  policy: Partial<AuthMethodPolicyWire>
) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/clients/${clientId}/auth-method-policy`, {
      method: "PATCH",
      headers: authHeaders(token),
      body: JSON.stringify(policy)
    })
  );
  return res.json() as Promise<{ auth_method_policy: AuthMethodPolicyWire }>;
};

// Keep language separate from account and recipient data, in particular the
// session-bound resend POST must retain its strict, empty JSON body.
const mailLocaleQuery = (locale?: UiLocale) => locale ? "?ui_locales=" + encodeURIComponent(locale) : "";

export const registerUser = async (
  tenantSlug: string,
  payload: {
    login_challenge: string;
    email: string;
    username?: string;
    password?: string;
  },
  locale?: UiLocale
): Promise<Response> => {
  return fetch(`${BASE_URL}/t/${tenantSlug}/register${mailLocaleQuery(locale)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
};

export const createClient = async (
  token: string,
  tenantId: string,
  payload: {
    client_name: string;
    client_profile: "spa" | "web" | "native" | "db";
    application_type: "web" | "native";
    redirect_uris: string[];
    token_endpoint_auth_method: string;
    grant_types: string[];
    response_types: string[];
    access_token_audience?: string;
    initiate_login_uri?: string;
    claim_hook_url?: string;
    claim_hook_auth_header_name?: string;
    claim_hook_auth_header_value?: string;
    access_token_custom_claims?: {
      claim_name: string;
      source_type: "fixed" | "user_field" | "hook";
      fixed_value?: string;
      user_field?: string;
      hook_field?: string;
    }[];
  }
) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/clients`, {
      method: "POST",
      headers: authHeaders(token),
      body: JSON.stringify(payload)
    })
  );
  return res.json() as Promise<ClientSummary & { client_secret?: string }>;
};

export const deleteClient = async (token: string, tenantId: string, clientId: string) => {
  await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/clients/${clientId}`, {
      method: "DELETE",
      headers: authHeaders(token)
    })
  );
};

export const resetClientSecret = async (
  token: string,
  tenantId: string,
  clientId: string
) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/clients/${clientId}/secret/reset`, {
      method: "POST",
      headers: authHeaders(token)
    })
  );
  return res.json() as Promise<{ client_id: string; client_secret: string }>;
};

export const updateClient = async (
  token: string,
  tenantId: string,
  clientId: string,
  payload: {
    client_name?: string;
    client_profile?: "spa" | "web" | "native" | "db";
    application_type?: "web" | "native";
    redirect_uris?: string[];
    grant_types?: string[];
    response_types?: string[];
    token_endpoint_auth_method?: string;
    access_token_audience?: string | null;
    initiate_login_uri?: string | null;
    claim_hook_url?: string | null;
    claim_hook_auth_header_name?: string | null;
    claim_hook_auth_header_value?: string | null;
    access_token_custom_claims?: {
      claim_name: string;
      source_type: "fixed" | "user_field" | "hook";
      fixed_value?: string;
      user_field?: string;
      hook_field?: string;
    }[];
  }
) => {
  const res = await checkOk(
    await fetch(`${BASE_URL}/admin/tenants/${tenantId}/clients/${clientId}`, {
      method: "PATCH",
      headers: authHeaders(token),
      body: JSON.stringify(payload)
    })
  );
  return res.json() as Promise<ClientSummary & { client_secret?: string | null }>;
};

// ─── Tenant login API ────────────────────────────────────────────────────────

export interface ChallengeInfo {
  transactional_email_available?: boolean;
  tenant_display_name: string;
  methods: { method: string; allow_registration: boolean }[];
}

declare global {
  interface Window {
    __maTakeInitialChallenge?: (path: string) => Promise<Response | null> | undefined;
  }
}
export const getChallengeInfo = async (
  tenantSlug: string,
  loginChallenge: string,
  uiLocales: string | null
): Promise<{ info: ChallengeInfo | null; locale: UiLocale | undefined }> => {
  const query = new URLSearchParams({ login_challenge: loginChallenge });
  if (uiLocales !== null) query.set("ui_locales", uiLocales);
  const url = `${BASE_URL}/login/${tenantSlug}/challenge-info?${query}`;
  // 仅复用本 document 启动时对 *完全相同* 的 GET 的进行中结果。客户端不推定可用方法。
  const preload = window.__maTakeInitialChallenge?.(url);
  const res = await (preload ?? fetch(url, {
    cache: "no-store", credentials: "same-origin", referrerPolicy: "no-referrer"
  }));
  if (!res) return { info: null, locale: undefined };
  const language = res.headers.get("Content-Language");
  return {
    info: res.ok ? await res.json() as ChallengeInfo : null,
    locale: language === "en" || language === "zh" ? language : undefined
  };
};

export const requestPasswordReset = async (tenantSlug: string, email: string, locale?: UiLocale): Promise<void> => {
  const response = await fetch(`${BASE_URL}/t/${encodeURIComponent(tenantSlug)}/email/password/request${mailLocaleQuery(locale)}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    cache: "no-store",
    body: JSON.stringify({ email })
  });
  if (!response.ok) throw new Error("email_request_unavailable");
  const result = await response.json().catch(() => null) as { accepted?: boolean } | null;
  if (result?.accepted !== true) throw new Error("email_request_unavailable");
};

export async function accountVerificationResend(tenantSlug: string, method: "GET" | "POST", locale?: UiLocale): Promise<string | null> {
  const response = await fetch(`${BASE_URL}/t/${encodeURIComponent(tenantSlug)}/email/verification/resend${mailLocaleQuery(locale)}`, {
    method, cache: "no-store",
    ...(method === "POST" ? { headers: { "content-type": "application/json" }, body: "{}" } : {})
  });
  const body = await response.json().catch(() => null) as { available?: boolean; accepted?: boolean; error?: string } | null;
  if (method === "GET" ? response.status === 200 && body?.available === true : response.status === 202 && body?.accepted === true) return null;
  // During a rolling release the old app used 503 for a deliberately disabled route.
  if (body?.error === "email_service_unavailable") return body.error;
  if (response.status >= 500) return "temporarily_unavailable";
  return typeof body?.error === "string" ? body.error : "request_failed";
}

export const loginWithPassword = async (
  tenantSlug: string,
  loginChallenge: string,
  username: string,
  password: string
): Promise<Response> => {
  const body = new URLSearchParams({ login_challenge: loginChallenge, username, password });
  return fetch(`${BASE_URL}/login/${tenantSlug}/password`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body
  });
};

export type MagicLinkRequestState = "sent" | "disabled" | "temporarily_unavailable" | "too_many_requests" | "failed";
export const requestMagicLink = async (
  tenantSlug: string,
  loginChallenge: string,
  email: string
): Promise<MagicLinkRequestState> => {
  const body = new URLSearchParams({ login_challenge: loginChallenge, email });
  const res = await fetch(`${BASE_URL}/login/${tenantSlug}/magic-link/request`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body
  });
  if (res.ok) return "sent";
  const payload = await res.json().catch(() => null) as { error?: unknown } | null;
  if (payload?.error === "email_delivery_unavailable" || payload?.error === "magic_link_login_disabled") return "disabled";
  if (res.status === 429) return "too_many_requests";
  if (res.status >= 500) return "temporarily_unavailable";
  return "failed";
};

export const consumeTestKitLink = async (loginChallenge: string, token: string) => {
  return fetch(BASE_URL + "/login/ck/test-kit-link/consume", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ login_challenge: loginChallenge, token })
  });
};

export const consumeMagicLink = async (
  tenantSlug: string,
  token: string
): Promise<Response> => {
  const body = new URLSearchParams({ token });
  return fetch(`${BASE_URL}/login/${tenantSlug}/magic-link/consume`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
};

export interface PasskeyLoginStart {
  ceremony_id: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

export const startPasskeyLogin = async (
  tenantSlug: string,
  loginChallenge: string
): Promise<PasskeyLoginStart> => {
  const body = new URLSearchParams({ login_challenge: loginChallenge });
  const res = await fetch(`${BASE_URL}/login/${tenantSlug}/passkey/start`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body
  });
  if (!res.ok) throw new ApiError(res.status, "Failed to start passkey login");
  return res.json() as Promise<PasskeyLoginStart>;
};

export const finishPasskeyLogin = (
  tenantSlug: string,
  ceremonyId: string,
  loginChallenge: string,
  credential: AuthenticationResponseJSON
): Promise<Response> =>
  fetch(`${BASE_URL}/login/${tenantSlug}/passkey/finish`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      ceremony_id: ceremonyId,
      login_challenge: loginChallenge,
      credential
    }),
  });

export interface PasskeyEnrollmentStart {
  ceremony_id: string;
  options: PublicKeyCredentialCreationOptionsJSON;
}

// Registration runs inside the user_session cookie that the password login sets.
export const startPasskeyEnrollment = async (
  tenantSlug: string
): Promise<PasskeyEnrollmentStart> => {
  const res = await fetch(`${BASE_URL}/passkey/${tenantSlug}/enroll/start`, {
    method: "POST"
  });
  if (!res.ok) throw new ApiError(res.status, "Failed to start passkey enrollment");
  return res.json() as Promise<PasskeyEnrollmentStart>;
};

export const finishPasskeyEnrollment = (
  tenantSlug: string,
  ceremonyId: string,
  credential: RegistrationResponseJSON
): Promise<Response> =>
  fetch(`${BASE_URL}/passkey/${tenantSlug}/enroll/finish`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ceremony_id: ceremonyId, credential }),
  });

// ─── MFA API ─────────────────────────────────────────────────────────────────

export interface MfaRequiredResponse {
  mfa_state: "pending_totp" | "pending_passkey_step_up" | "pending_enrollment";
  login_challenge: string;
  has_totp_fallback?: boolean;
}

export const mfaTotpVerify = async (
  tenantSlug: string,
  loginChallenge: string,
  code: string
): Promise<Response> =>
  fetch(`${BASE_URL}/login/${tenantSlug}/mfa/totp/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ login_challenge: loginChallenge, code }),
  });

export interface MfaPasskeyStart {
  options: PublicKeyCredentialRequestOptionsJSON;
}

export const mfaPasskeyStart = async (
  tenantSlug: string,
  loginChallenge: string
): Promise<MfaPasskeyStart> => {
  const res = await fetch(`${BASE_URL}/login/${tenantSlug}/mfa/passkey/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ login_challenge: loginChallenge })
  });
  if (!res.ok) throw new ApiError(res.status, "Failed to start passkey step-up");
  return res.json() as Promise<MfaPasskeyStart>;
};

// `challenge` is options.challenge from mfaPasskeyStart. The server only accepts challenges it issued.
export const mfaPasskeyFinish = (
  tenantSlug: string,
  loginChallenge: string,
  challenge: string,
  credential: AuthenticationResponseJSON
): Promise<Response> =>
  fetch(`${BASE_URL}/login/${tenantSlug}/mfa/passkey/finish`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ login_challenge: loginChallenge, challenge, credential }),
  });

export const mfaSwitchToTotp = async (
  tenantSlug: string,
  loginChallenge: string
): Promise<void> => {
  const res = await fetch(`${BASE_URL}/login/${tenantSlug}/mfa/switch-to-totp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ login_challenge: loginChallenge })
  });
  if (!res.ok) throw new ApiError(res.status, "Failed to switch to TOTP");
};

export const mfaEnrollStart = async (
  tenantSlug: string,
  loginChallenge: string
): Promise<{ provisioning_uri: string; secret: string }> => {
  const res = await fetch(`${BASE_URL}/login/${tenantSlug}/mfa/totp/enroll/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ login_challenge: loginChallenge })
  });
  if (!res.ok) throw new ApiError(res.status, "Failed to start enrollment");
  return res.json() as Promise<{ provisioning_uri: string; secret: string }>;
};

export const mfaEnrollFinish = async (
  tenantSlug: string,
  loginChallenge: string,
  code: string
): Promise<Response> =>
  fetch(`${BASE_URL}/login/${tenantSlug}/mfa/totp/enroll/finish`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ login_challenge: loginChallenge, code }),
  });
