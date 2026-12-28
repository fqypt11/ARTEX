"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { http } from "@/lib/api";

type SMSStatus = {
  configured: boolean;
  importing: boolean;
  matched: number;
  project_key: string;
  error: string;
  last_imported: string;
};

export function SMSSessionPanel({ onImported }: { onImported: () => void }) {
  const [status, setStatus] = React.useState<SMSStatus | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => {
    let active = true;
    let imported = "";
    const load = async () => {
      try {
        const next = await http<SMSStatus>("/sms/session");
        if (!active) return;
        setStatus(next);
        setError("");
        if (next.last_imported !== imported) {
          imported = next.last_imported;
          onImported();
        }
      } catch (e) {
        if (active) setError((e as Error).message);
      }
    };
    void load();
    const timer = setInterval(() => void load(), 10_000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [onImported]);

  async function refresh() {
    setBusy(true);
    try {
      setStatus(await http<SMSStatus>("/sms/refresh", { method: "POST" }));
      toast.success("开始刷新 SMS 关联");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  let sessionLabel = "正在读取同步状态…";
  if (status) {
    sessionLabel = "等待同步 SMS 会话";
    if (status.configured)
      sessionLabel = `会话可用 · 项目 ${status.project_key} · 已关联 ${status.matched} 个问题${status.importing ? " · 正在刷新" : ""}`;
  }

  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-base">SMS 问题状态同步</CardTitle>
      </CardHeader>
      <CardContent className="grid gap-3 text-sm">
        <p>DAST 已修复 → 关联的 SMS 问题关闭。复测通过后自动触发，普通研发保持只读状态权限。</p>
        <p className="text-muted-foreground">
          在 Chrome 登录 SMS，打开本页，再通过「RD / SMS
          会话同步」扩展同步。会话过期或服务重启后需要重新同步；推送总开关和 SMS 渠道开关控制执行。
        </p>
        <p>{sessionLabel}</p>
        {(error || status?.error) && <p className="text-destructive">{error || status?.error}</p>}
        <div>
          <Button
            variant="outline"
            disabled={!status?.configured || status.importing || busy}
            onClick={() => void refresh()}
          >
            刷新问题关联
          </Button>
        </div>
        <p className="text-muted-foreground text-xs">
          仅关联问题描述中包含本站漏洞链接的问题单。同步成功及失败原因可在投递记录中查看。
        </p>
      </CardContent>
    </Card>
  );
}
