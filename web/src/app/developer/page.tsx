"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { auth, type AuthSession } from "@/lib/auth";

export default function DeveloperPage() {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    auth.session().then((value) => {
      if (!value.authenticated) window.location.replace("/login/");
      else setSession(value);
    }).catch((e: Error) => setError(e.message));
  }, []);
  return <main className="flex min-h-dvh items-center justify-center bg-muted/30 p-6">
    <Card className="w-full max-w-lg">
      <CardHeader><CardTitle>研发漏洞入口</CardTitle></CardHeader>
      <CardContent className="space-y-4">
        {!session && !error && <p>正在检查登录状态…</p>}
        {session && <>
          <p>{session.user?.name || session.user?.username} · {session.user?.role}</p>
          {session.user?.role === "disabled" ? <p>该账号已停用，请联系管理员。</p> : <p className="text-muted-foreground">请打开管理员发送的完整漏洞分享链接。你可以查看该漏洞及复测结果、发起复测；漏洞处理状态由管理员维护。</p>}
          {session.user?.role === "admin" && <Button asChild><a href="/function/tasks/">进入管理平台</a></Button>}
          <Button variant="outline" onClick={() => auth.logout().catch((e: Error) => setError(e.message))}>退出登录</Button>
        </>}
        {error && <p role="alert" className="text-destructive">{error}</p>}
      </CardContent>
    </Card>
  </main>;
}
