import type { Finding, FindingRetest } from "@/lib/types";
import { auth } from "@/lib/auth";

// A share capability scopes the finding; when SSO is enabled the BFF session
// also identifies the reader. It never grants access to administrator APIs.
export function findingShareClient(findingId: string, token: string) {
  async function request<T>(suffix: string, method = "GET"): Promise<T> {
    const response = await fetch(`/api/shared/findings/${encodeURIComponent(findingId)}${suffix}`, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      headers: { ...(await auth.headers()), "X-Finding-Share": token, ...(method === "POST" ? { "Content-Type": "application/json" } : {}) },
      ...(method === "POST" ? { body: "{}" } : {}),
    });
    if (!response.ok) {
      const body = await response.json().catch(() => null);
      if (response.status === 401 && body?.sso_required) {
        auth.startSSO(window.location.href);
        throw new Error("正在跳转公司 SSO…");
      }
      throw new Error(body?.error || "请求失败，请稍后重试");
    }
    return response.json();
  }
  return {
    finding: () => request<{ finding: Finding; expires_at: string | null }>(""),
    retests: async () => (await request<{ retests: FindingRetest[] }>("/retests")).retests,
    startRetest: () => request<{ retest: FindingRetest; created: boolean }>("/retests", "POST"),
  };
}
