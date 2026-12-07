import { APP_CONFIG } from "@/config/app-config";

const TOKEN_KEY = "artex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 天（秒）

export interface AuthSession {
  authenticated: boolean;
  sso_enabled: boolean;
  public_origin?: string;
  auth_type?: "sso" | "local";
  csrf_token?: string;
  user?: { id: number; username: string; name: string; email: string; role: "admin" | "developer" | "disabled" };
}
let currentSession: AuthSession | null = null;
let pendingSession: Promise<AuthSession> | null = null;
let redirectingToSSO = false;
const returnKey = "artex-sso-return";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  async session(): Promise<AuthSession> {
    if (process.env.NEXT_PUBLIC_MOCK === "1") return { authenticated: true, sso_enabled: false, user: { id: 0, username: "ARTEX", name: "ARTEX", email: "", role: "admin" } };
    if (pendingSession) return pendingSession;
    pendingSession = (async () => {
      const token = this.getToken();
      const response = await fetch("/api/auth/me", { credentials: "same-origin", cache: "no-store", headers: token ? { Authorization: `Bearer ${token}` } : {} });
      if (!response.ok) throw new Error("无法检查登录状态");
      currentSession = await response.json() as AuthSession;
      return currentSession;
    })();
    try { return await pendingSession; } finally { pendingSession = null; }
  },

  async headers(): Promise<Record<string, string>> {
    const token = this.getToken();
    if (!currentSession && !token) await this.session();
    return { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(currentSession?.csrf_token ? { "X-ARTEX-CSRF": currentSession.csrf_token } : {}) };
  },

  startSSO(target = "/developer/"): void {
    if (redirectingToSSO) return;
    const next = new URL(target, window.location.origin);
    if (next.origin !== window.location.origin) throw new Error("登录返回地址无效");
    const loginOrigin = currentSession?.public_origin || window.location.origin;
    // Secure OIDC cookies and sessionStorage must share the registered origin.
    // Move an IP-based share URL, including its fragment, before starting SSO.
    if (loginOrigin !== window.location.origin && next.pathname.startsWith("/share/finding")) {
      redirectingToSSO = true;
      window.location.assign(new URL(next.pathname + next.search + next.hash, loginOrigin).toString());
      return;
    }
    redirectingToSSO = true;
    this.clearToken();
    if (next.pathname.startsWith("/share/finding")) sessionStorage.setItem(returnKey, next.pathname + next.search + next.hash);
    window.location.assign(`${loginOrigin}/api/auth/oidc/login?next=${encodeURIComponent(next.pathname + next.search)}`);
  },

  restoreShareReturn(): void {
    const target = sessionStorage.getItem(returnKey);
    if (!target) return;
    const next = new URL(target, window.location.origin);
    if (next.origin === window.location.origin && next.pathname === window.location.pathname && next.search === window.location.search) {
      if (!window.location.hash) window.history.replaceState(null, "", target);
      sessionStorage.removeItem(returnKey);
    }
  },

  isSSO(): boolean { return currentSession?.auth_type === "sso"; },

  async logout(): Promise<void> {
    await this.session();
    const response = await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin", headers: await this.headers() });
    if (!response.ok) throw new Error("退出登录失败，请刷新后重试");
    this.clearToken();
    window.location.assign("/login/");
  },

  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // Mock demo：无真实登录，返回一个假 token 让路由守卫放行、直接进主界面。
    return localStorage.getItem(TOKEN_KEY) ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    // 同步写 cookie，供 Next.js middleware 服务端读取
    document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  },

  clearToken(): void {
    currentSession = null;
    localStorage.removeItem(TOKEN_KEY);
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0`;
  },

  // 从 JWT payload 的 sub 字段解析当前用户，仅用于展示，不做签名验证。
  getCurrentUser(): CurrentUser | null {
    if (currentSession?.authenticated && currentSession.user) {
      const u = currentSession.user;
      return { id: String(u.id), name: currentSession.auth_type === "local" ? APP_CONFIG.name : u.name || u.username, username: u.username, email: u.email, avatar: "", role: u.role };
    }
    const token = this.getToken();
    if (!token) return null;
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      // base64url → base64
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      const username: string = payload.sub ?? "ARTEX";
      const name = username === "ARTEX" ? APP_CONFIG.name : username;
      return { id: "1", name, username, email: "", avatar: "", role: "operator" };
    } catch {
      return null;
    }
  },
};
