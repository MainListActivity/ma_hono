import { z } from "zod";

import { isMcpRedirectUri, isNativeMcpRedirectUri } from "./mcp-redirect-uri";

// These OIDC decorations do not grant MCP permissions. Do not persist or
// advertise them as managed resource scopes.
const decorativeScopes = new Set(["profile", "email", "address", "phone", "offline_access"]);

const mcpRedirectUriSchema = z.string().min(1).refine(isMcpRedirectUri, {
  message: "MCP redirect URI must be a valid HTTPS, loopback HTTP, or native custom-scheme URI without userinfo or fragments"
});

const mcpScopeSchema = z.string().trim().min(1).superRefine((value, context) => {
  if (value === "openid" || !/^[a-z][a-z0-9._:-]{0,63}$/u.test(value)) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "scope is not supported by the MCP resource"
    });
  }
});

/**
 * MCP DCR accepts only metadata needed for an MCP PKCE client.
 * Connector platforms often send minimal RFC 7591 metadata: omitted fields take the
 * public-PKCE defaults, unknown descriptive fields (logo_uri, client_uri, software_id…)
 * are dropped without fetching them, and an explicit scope gets openid
 * added if needed. An omitted scope is resolved by the managed resource policy.
 * Trust, audience and hooks are server-assigned.
 */
export const mcpClientRegistrationSchema = z
  .object({
    client_name: z.string().trim().min(1).max(200).default("MCP client"),
    application_type: z.enum(["web", "native"]).optional(),
    grant_types: z
      .array(z.enum(["authorization_code", "refresh_token"]))
      .min(1)
      .max(16)
      .default(["authorization_code", "refresh_token"])
      .transform((value) => [...new Set(value)])
      .superRefine((value, context) => {
        if (!value.includes("authorization_code")) {
          context.addIssue({
            code: z.ZodIssueCode.custom,
            message: "grant_types must include authorization_code",
            path: ["grant_types"]
          });
        }
      }),
    redirect_uris: z.array(mcpRedirectUriSchema).min(1).max(16),
    response_types: z.array(z.literal("code")).min(1).max(16).default(["code"])
      .transform((value) => [...new Set(value)]),
    token_endpoint_auth_method: z.enum(["none", "client_secret_post", "client_secret_basic"]).default("none"),
    resource: z.string().trim().min(1).optional(),
    scope: z
      .string()
      .trim()
      .min(1)
      .transform((value) => {
        const scopes = [...new Set(value.split(/\s+/u).filter((scope) => scope.length > 0 && !decorativeScopes.has(scope)))];
        return (scopes.includes("openid") ? scopes : ["openid", ...scopes]).join(" ");
      })
      .superRefine((value, context) => {
        const scopes = value.split(" ");
        for (const scope of scopes.filter((entry) => entry !== "openid")) {
          mcpScopeSchema.safeParse(scope).success ||
            context.addIssue({
              code: z.ZodIssueCode.custom,
              message: `scope ${scope} is not supported by the MCP resource`,
              path: ["scope"]
            });
        }
      })
      .optional()
  })
  .strip()
  .transform((value) => ({
    ...value,
    application_type: value.application_type ??
      (value.redirect_uris.some(isNativeMcpRedirectUri) ? "native" as const : "web" as const)
  }))
  .superRefine((value, context) => {
    if (value.application_type === "web") {
      for (const redirectUri of value.redirect_uris) {
        if (isNativeMcpRedirectUri(redirectUri)) {
          context.addIssue({
            code: z.ZodIssueCode.custom,
            message: "web MCP clients must use HTTPS redirect URIs",
            path: ["redirect_uris"]
          });
        }
      }
    }
  });

export type McpClientRegistrationInput = z.infer<typeof mcpClientRegistrationSchema>;
