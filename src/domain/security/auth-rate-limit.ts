export type AuthRateLimitAction =
  | "password_login"
  | "magic_link_request"
  | "register"
  | "token_exchange"
  | "cimd_authorize";

export interface AuthRateLimiter {
  /** 当前是否还允许尝试；不写入。 */
  allow(action: AuthRateLimitAction, ip: string, account?: string): Promise<boolean>;
  /** 原子准入并记录一次应计数的尝试；用于请求前就消耗配额的端点。 */
  admit(action: AuthRateLimitAction, ip: string, account?: string): Promise<boolean>;
  /** 记录一次应计数的尝试。IP 与账号分两行，任一行超阈值都会拦后续。 */
  record(action: AuthRateLimitAction, ip: string, account?: string): Promise<void>;
}

const limits: Record<AuthRateLimitAction, { account: number; ip: number }> = {
  password_login: { account: 10, ip: 30 },
  magic_link_request: { account: 3, ip: 15 },
  register: { account: 5, ip: 20 },
  token_exchange: { account: 120, ip: 300 },
  cimd_authorize: { account: 120, ip: 300 },
};

const windowSeconds = 3600;
const maxSubject = 160;

async function fingerprint(key: Promise<CryptoKey>, action: AuthRateLimitAction, kind: "ip" | "account", value: string): Promise<string> {
  const digest = await crypto.subtle.sign("HMAC", await key, new TextEncoder().encode(`${action}\0${kind}\0${value}`));
  const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${kind}:${hex}`;
}

function clean(value: string | undefined): string {
  return (value ?? "").trim().toLowerCase().slice(0, maxSubject);
}

/** D1 跨 isolate 的滚动小时限流。只存带 pepper 的指纹，不存明文 IP/账号。 */
export function createD1AuthRateLimiter(db: D1Database, pepper: string, now: () => number = Date.now): AuthRateLimiter {
  const encoder = new TextEncoder();
  const hmacKey = crypto.subtle.digest("SHA-256", encoder.encode(`ma-auth-rate-limit\0${pepper}`))
    .then((material) => crypto.subtle.importKey("raw", material, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]));
  async function count(action: AuthRateLimitAction, subject: string, since: number): Promise<number> {
    const row = await db.prepare("SELECT COUNT(*) AS n FROM auth_rate_limit_attempt WHERE action=? AND subject=? AND ts>?")
      .bind(action, subject, since).first("n");
    return typeof row === "number" ? row : Number(row ?? 0);
  }
  async function subjects(action: AuthRateLimitAction, ip: string, account?: string): Promise<{ ip?: string; account?: string }> {
    const cleanIp = clean(ip) || "unknown";
    const cleanAccount = clean(account);
    return {
      ip: await fingerprint(hmacKey, action, "ip", cleanIp),
      ...(cleanAccount ? { account: await fingerprint(hmacKey, action, "account", cleanAccount) } : {})
    };
  }
  return {
    async admit(action, ip, account) {
      const ts = Math.floor(now() / 1000);
      const since = ts - windowSeconds;
      const keys = await subjects(action, ip, account);
      const policy = limits[action];
      const ipCondition = "(SELECT COUNT(*) FROM auth_rate_limit_attempt WHERE action=? AND subject=? AND ts>?)<?";
      const accountCondition = "(SELECT COUNT(*) FROM auth_rate_limit_attempt WHERE action=? AND subject=? AND ts>?)<?";
      const conditions = keys.account === undefined ? ipCondition : `${ipCondition} AND ${accountCondition}`;
      const selects = keys.account === undefined
        ? `SELECT ?,?,? WHERE ${conditions}`
        : `SELECT ?,?,? WHERE ${conditions} UNION ALL SELECT ?,?,? WHERE ${conditions}`;
      const insert = db.prepare(`INSERT INTO auth_rate_limit_attempt(action,subject,ts) ${selects}`);
      const bound = keys.account === undefined
        ? insert.bind(action, keys.ip, ts, action, keys.ip, since, policy.ip)
        : insert.bind(
          action, keys.ip, ts,
          action, keys.ip, since, policy.ip,
          action, keys.account, since, policy.account,
          action, keys.account, ts,
          action, keys.ip, since, policy.ip,
          action, keys.account, since, policy.account,
        );
      const [, inserted] = await db.batch([
        db.prepare("DELETE FROM auth_rate_limit_attempt WHERE ts<=?").bind(since),
        bound,
      ]);
      return inserted.meta.changes === (keys.account === undefined ? 1 : 2);
    },
    async allow(action, ip, account) {
      const since = Math.floor(now() / 1000) - windowSeconds;
      const keys = await subjects(action, ip, account);
      const policy = limits[action];
      if (keys.ip !== undefined && await count(action, keys.ip, since) >= policy.ip) return false;
      if (keys.account !== undefined && await count(action, keys.account, since) >= policy.account) return false;
      return true;
    },
    async record(action, ip, account) {
      const ts = Math.floor(now() / 1000);
      const keys = await subjects(action, ip, account);
      const statements = [
        db.prepare("DELETE FROM auth_rate_limit_attempt WHERE ts<=?").bind(ts - windowSeconds),
        db.prepare("INSERT INTO auth_rate_limit_attempt(action,subject,ts) VALUES(?,?,?)").bind(action, keys.ip, ts),
      ];
      if (keys.account !== undefined) {
        statements.push(db.prepare("INSERT INTO auth_rate_limit_attempt(action,subject,ts) VALUES(?,?,?)").bind(action, keys.account, ts));
      }
      await db.batch(statements);
    },
  };
}

/** 测试用内存实现，与 D1 实现共享同一阈值语义。 */
export function createMemoryAuthRateLimiter(now: () => number = Date.now): AuthRateLimiter & { size(): number } {
  const rows: { action: AuthRateLimitAction; subject: string; ts: number }[] = [];
  const key = (kind: "ip" | "account", value: string) => `${kind}:${clean(value) || "unknown"}`;
  const check = (action: AuthRateLimitAction, ip: string, account?: string) => {
    const since = Math.floor(now() / 1000) - windowSeconds;
    const policy = limits[action];
    const ipKey = key("ip", ip);
    const accountKey = account === undefined || clean(account) === "" ? undefined : key("account", account);
    const count = (subject: string) => rows.filter((row) => row.action === action && row.subject === subject && row.ts > since).length;
    return { allowed: count(ipKey) < policy.ip && (accountKey === undefined || count(accountKey) < policy.account), ipKey, accountKey };
  };
  return {
    async admit(action, ip, account) {
      const state = check(action, ip, account);
      if (!state.allowed) return false;
      const ts = Math.floor(now() / 1000);
      rows.push({ action, subject: state.ipKey, ts });
      if (state.accountKey !== undefined) rows.push({ action, subject: state.accountKey, ts });
      return true;
    },
    async allow(action, ip, account) {
      return check(action, ip, account).allowed;
    },
    async record(action, ip, account) {
      const ts = Math.floor(now() / 1000);
      rows.push({ action, subject: key("ip", ip), ts });
      if (account !== undefined && clean(account) !== "") rows.push({ action, subject: key("account", account), ts });
    },
    size() { return rows.length; },
  };
}
