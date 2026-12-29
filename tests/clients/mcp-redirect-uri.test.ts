import { describe, expect, it } from "vitest";
import { isMcpRedirectUri, isNativeMcpRedirectUri, matchesMcpRegisteredRedirect } from "../../src/domain/clients/mcp-redirect-uri";
import { mcpClientRegistrationSchema } from "../../src/domain/clients/mcp-registration-schema";

describe("MCP connector redirect URIs", () => {
  it.each([
    "https://oauth-redirect.googleusercontent.com/r/example",
    "https://claude.ai/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://grok.com/oauth/callback",
    "https://unlisted.example.test/callback?tenant=abc%2Fdef"
  ])("allows any legal HTTPS callback, no vendor allowlist: %s", (uri) => {
    expect(isMcpRedirectUri(uri)).toBe(true);
    expect(isNativeMcpRedirectUri(uri)).toBe(false);
    expect(mcpClientRegistrationSchema.parse({ redirect_uris: [uri] }).application_type).toBe("web");
    expect(matchesMcpRegisteredRedirect([uri], uri, "web")).toBe(true);
    expect(matchesMcpRegisteredRedirect([uri], uri + "x", "native")).toBe(false);
  });
  it.each([
    "cursor://anysphere.cursor-mcp/oauth/callback",
    "vscode://vendor.extension/oauth/callback",
    "windsurf://vendor.extension/oauth/callback?x=1",
    "com.vendor.app:/oauth/callback?x=1",
    "http://127.0.0.1:1000/callback",
    "http://localhost:2000/callback",
    "http://[::1]:3000/callback"
  ])("detects native callbacks and rejects explicit web type: %s", (uri) => {
    expect(isMcpRedirectUri(uri)).toBe(true);
    expect(isNativeMcpRedirectUri(uri)).toBe(true);
    expect(mcpClientRegistrationSchema.parse({
      redirect_uris: ["https://unlisted.example.test/callback", uri]
    }).application_type).toBe("native");
    expect(mcpClientRegistrationSchema.safeParse({
      application_type: "web", redirect_uris: [uri]
    }).success).toBe(false);
    expect(matchesMcpRegisteredRedirect([uri], uri, "native")).toBe(true);
    expect(matchesMcpRegisteredRedirect([uri], uri, "web")).toBe(false);
  });
  it.each([
    "javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/plain,abc",
    "file:///tmp/a", "blob:https://example.test/id", "vbscript:msgbox(1)", "regex:.*", "REGEX:.*",
    "about:blank", "filesystem:https://example.test/a", "view-source:https://example.test",
    "chrome://settings", "resource://system/cb", "chrome-extension://extension/cb",
    "mailto:user@example.test", "tel:123456", "ftp://example.test/cb",
    "https://user:pass@example.test/cb", "https://@example.test/cb",
    "cursor://@extension/cb", "cursor://u:p@extension/cb",
    "https://example.test/cb#", "cursor://extension/cb#frag",
    "http://evil.example/cb", "http://127.1/cb", "http://0x7f000001/cb",
    "http://127.0.0.1.evil.example/cb", "https:example.test/cb",
    "https://example.test/cb\n", "cursor://extension/cb\t", "cursor://extension/cb%00",
    "https://example.test/cb%0d", "https://example.test/cb%zz",
    "https://example.test/a\\b", "https://example.test/a b"
  ])("rejects invalid or dangerous callback: %j", (uri) => {
    expect(isMcpRedirectUri(uri)).toBe(false);
    expect(mcpClientRegistrationSchema.safeParse({redirect_uris: [uri]}).success).toBe(false);
    expect(matchesMcpRegisteredRedirect([uri], uri, "native")).toBe(false);
  });
  it.each(["127.0.0.1", "localhost", "[::1]"])("only the port may vary for native HTTP %s", (host) => {
    const registered = `http://${host}:1234/oauth/callback?code=%61&foo=bar`;
    const changed = `http://${host}:8888/oauth/callback?code=%61&foo=bar`;
    expect(matchesMcpRegisteredRedirect([registered], changed, "native")).toBe(true);
    expect(matchesMcpRegisteredRedirect([registered], changed, "web")).toBe(false);
    for (const altered of [
      changed.replace("/oauth/callback", "/oauth/../oauth/callback"),
      changed.replace("/oauth/callback", "/oauth/%63allback"),
      changed.replace("%61", "a"),
      changed.replace("code=%61&foo=bar", "foo=bar&code=%61"),
      changed.replace(host, host === "localhost" ? "127.0.0.1" : "localhost"),
      changed + "#",
      changed + "\n",
      changed.replace("http:", "https:")
    ]) expect(matchesMcpRegisteredRedirect([registered], altered, "native")).toBe(false);
  });
  it("does not change HTTPS or custom scheme port/path/query matching", () => {
    for (const uri of ["https://example.test:1234/callback?x=1", "cursor://vendor:1234/callback?x=1", "com.vendor.app:/callback?x=1"]) {
      expect(matchesMcpRegisteredRedirect([uri], uri, "native")).toBe(true);
      if (uri.includes(":1234")) expect(matchesMcpRegisteredRedirect([uri], uri.replace(":1234", ":5678"), "native")).toBe(false);
      expect(matchesMcpRegisteredRedirect([uri], uri.replace("?x=1", "?x=2"), "native")).toBe(false);
    }
  });
});
