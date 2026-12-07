"use client";

import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { http } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

type User = { id: number; issuer: string; subject: string; username: string; name: string; email: string; role: string; role_override: string | null; last_login: string };
export default function UsersPage() {
  const [users, setUsers] = useState<User[]>([]);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { setUsers((await http<{ users: User[] }>("/admin/users")).users); }
    catch (e) { toast.error(e instanceof Error ? e.message : "读取用户失败"); }
  }, []);
  useEffect(() => { void load(); }, [load]);
  async function changeRole(user: User, value: string) {
    setBusy(true);
    try {
      await http(`/admin/users/${user.id}/role`, { method: "PATCH", body: JSON.stringify({ role: value || null }) });
      toast.success("角色已更新，该用户需重新登录"); await load();
    } catch (e) { toast.error(e instanceof Error ? e.message : "更新失败"); }
    finally { setBusy(false); }
  }
  return <div className="space-y-6 p-6">
    <div><h1 className="text-2xl font-semibold">用户与角色</h1><p className="mt-2 text-muted-foreground">公司 SSO 用户首次登录后自动出现，默认 developer。管理员可访问全部页面；developer 仅可通过分享链接查看单个漏洞和发起复测。现有 ARTEX 本地账号保留管理员权限。</p></div>
    <Card><CardHeader className="flex-row items-center justify-between"><CardTitle>SSO 用户</CardTitle><Button variant="outline" onClick={load}>刷新</Button></CardHeader>
      <CardContent className="overflow-x-auto"><table className="w-full text-left text-sm"><thead><tr className="border-b"><th className="p-3">用户</th><th className="p-3">身份</th><th className="p-3">当前角色</th><th className="p-3">授权配置</th></tr></thead>
        <tbody>{users.map((user) => <tr key={user.id} className="border-b"><td className="p-3"><p>{user.name || user.username}</p><p className="text-muted-foreground">{user.email}</p></td><td className="max-w-xs break-all p-3 text-muted-foreground"><p>{user.issuer}</p><p>{user.subject}</p></td><td className="p-3">{user.role}</td><td className="p-3"><select aria-label={`设置 ${user.username} 的角色`} className="rounded-md border bg-background p-2" value={user.role_override ?? ""} disabled={busy} onChange={(e) => changeRole(user, e.target.value)}><option value="">跟随 SSO 配置（默认 developer）</option><option value="developer">developer · 受限漏洞入口</option><option value="admin">admin · 全部页面</option><option value="disabled">停用</option></select></td></tr>)}</tbody>
      </table>{users.length === 0 && <p className="py-6 text-muted-foreground">暂无 SSO 用户。完成公司 SSO 登录后，可在此配置角色。</p>}</CardContent>
    </Card>
  </div>;
}
