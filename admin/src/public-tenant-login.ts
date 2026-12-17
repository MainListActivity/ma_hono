/** 仅识别根目录下普通租户 slug；管理、嵌套、编码和历史路径仍由原 Router 解析。 */
export function publicTenantLogin(location: string): { tenantSlug: string; searchParams: URLSearchParams } | null {
  const index = location.indexOf("?");
  const path = index < 0 ? location : location.slice(0, index);
  const match = /^\/login\/([A-Za-z0-9_-]+)\/?$/u.exec(path);
  return match ? { tenantSlug: match[1]!, searchParams: new URLSearchParams(index < 0 ? "" : location.slice(index + 1)) } : null;
}
