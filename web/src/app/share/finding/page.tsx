"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import { RotateCcwIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { findingShareClient } from "@/lib/finding-share";
import { auth } from "@/lib/auth";
import type { Finding, FindingRetest } from "@/lib/types";

const statusLabels = {
  pending: "等待启动",
  running: "复测中",
  completed: "已完成",
  failed: "复测失败",
  stopped: "已停止",
};
const verdictLabels = { reproduced: "仍可复现", fixed: "验证已修复", inconclusive: "无法确认" };
const active = (item: FindingRetest) => item.status === "pending" || item.status === "running";

function SharedFinding() {
  const id = useSearchParams().get("id") ?? "";
  const [token, setToken] = React.useState<string | null>(null);
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [expiresAt, setExpiresAt] = React.useState<string | null>(null);
  const [retests, setRetests] = React.useState<FindingRetest[]>([]);
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [submitting, setSubmitting] = React.useState(false);
  const submitLock = React.useRef(false);

  React.useEffect(() => {
    auth.restoreShareReturn();
    const readToken = () => setToken(new URLSearchParams(window.location.hash.slice(1)).get("access") ?? "");
    readToken();
    window.addEventListener("hashchange", readToken);
    return () => window.removeEventListener("hashchange", readToken);
  }, []);

  const client = React.useMemo(() => findingShareClient(id, token ?? ""), [id, token]);
  const load = React.useCallback(async () => {
    const [details, history] = await Promise.all([client.finding(), client.retests()]);
    setFinding(details.finding);
    setExpiresAt(details.expires_at);
    setRetests(history);
    setError("");
  }, [client]);

  React.useEffect(() => {
    if (token === null) return;
    let cancelled = false;
    setFinding(null);
    setRetests([]);
    setError("");
    setLoading(true);
    if (!/^\d+$/.test(id) || !/^fs_[A-Za-z0-9_-]{43}$/.test(token)) {
      setError("分享链接不完整，请使用管理员提供的完整链接。");
      setLoading(false);
      return;
    }
    Promise.all([client.finding(), client.retests()])
      .then(([details, history]) => {
        if (cancelled) return;
        setFinding(details.finding);
        setExpiresAt(details.expires_at);
        setRetests(history);
      })
      .catch((e: Error) => {
        if (!cancelled) setError(e.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [client, id, token]);

  // Also revalidate expiry/revocation while an otherwise idle share stays open.
  React.useEffect(() => {
    if (!finding || error) return;
    let cancelled = false;
    const timer = setTimeout(
      () => {
        Promise.all([client.finding(), client.retests()])
          .then(([details, history]) => {
            if (cancelled) return;
            setFinding(details.finding);
            setRetests(history);
          })
          .catch((e: Error) => {
            if (cancelled) return;
            setFinding(null);
            setRetests([]);
            setError(e.message);
          });
      },
      retests.some(active) ? 3000 : 30000,
    );
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [client, error, finding, retests]);

  async function startRetest() {
    if (submitLock.current) return;
    submitLock.current = true;
    setSubmitting(true);
    try {
      const result = await client.startRetest();
      setRetests((previous) => [result.retest, ...previous.filter((item) => item.id !== result.retest.id)]);
      toast.success(result.created ? "复测已启动，结果将在本页更新" : "该漏洞正在复测，结果将在本页更新");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      submitLock.current = false;
      setSubmitting(false);
    }
  }

  return (
    <main className="mx-auto flex max-w-5xl flex-col gap-5 px-4 py-8 sm:px-6">
      <header className="flex items-center gap-2 text-sm text-muted-foreground">
        <ShieldCheckIcon className="size-5" /> Sigen DAST · 漏洞修复验证
      </header>
      {loading ? <p className="py-10 text-center text-muted-foreground">正在加载漏洞…</p> : null}
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
      {!loading && finding && !error ? (
        <>
          <div className="flex flex-col gap-3">
            <h1 className="break-words text-xl font-semibold">{finding.name || finding.vulnclass || "漏洞详情"}</h1>
            <div className="flex flex-wrap items-center gap-3 text-sm">
              <span>#{finding.id}</span>
              <StatusBadge domain="severity" value={finding.severity} dot />
              <span>处理状态：</span>
              <StatusBadge domain="finding" value={finding.status} dot />
            </div>
            <p className="text-xs text-muted-foreground">
              {expiresAt === null ? "链接永久有效" : `链接有效至 ${new Date(expiresAt).toLocaleString("zh-CN")}`}
              。可查看本漏洞及发起复测，复测确认修复后系统自动更新处理状态。
            </p>
          </div>
          <Card>
            <CardHeader>
              <CardTitle>问题摘要</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="whitespace-pre-wrap break-words text-sm">{finding.summary || "暂无摘要"}</p>
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
              <div className="space-y-2">
                <CardTitle>修复复测</CardTitle>
                <CardDescription>复测成功完成并确认修复后，处理状态自动更新为「已修复」。</CardDescription>
              </div>
              <Button disabled={submitting || retests.some(active)} onClick={() => void startRetest()}>
                <RotateCcwIcon className="size-4" />
                {submitting ? "正在创建…" : retests.some(active) ? "复测中…" : "发起复测"}
              </Button>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {!retests.length ? <p className="text-sm text-muted-foreground">暂无复测记录</p> : null}
              {retests.map((item) => (
                <div key={item.id} className="min-w-0 space-y-3 rounded-lg border p-4">
                  <div className="flex flex-wrap items-center gap-3">
                    <Badge
                      variant={
                        item.status === "completed" && item.verdict === "reproduced" ? "destructive" : "secondary"
                      }
                    >
                      {item.status === "completed" && item.verdict
                        ? verdictLabels[item.verdict]
                        : statusLabels[item.status]}
                    </Badge>
                    <span className="text-xs text-muted-foreground">
                      {new Date(item.created_at).toLocaleString("zh-CN")}
                    </span>
                  </div>
                  {item.status === "completed" && item.summary ? (
                    <p className="whitespace-pre-wrap break-words text-sm">{item.summary}</p>
                  ) : null}
                  {item.error ? <p className="text-sm text-destructive">{item.error}</p> : null}
                  {item.status === "completed" && item.evidence ? (
                    <details>
                      <summary className="cursor-pointer text-sm">查看复测证据</summary>
                      <div className="mt-3">
                        <Markdown restricted text={item.evidence} />
                      </div>
                    </details>
                  ) : null}
                </div>
              ))}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>复现证据 / PoC</CardTitle>
            </CardHeader>
            <CardContent>
              <pre className="max-h-[32rem] overflow-auto rounded-lg bg-muted p-4 text-xs whitespace-pre-wrap break-words">
                {finding.evidence || "暂无证据"}
              </pre>
            </CardContent>
          </Card>
          {finding.report ? (
            <Card>
              <CardHeader>
                <CardTitle>详细报告与修复建议</CardTitle>
              </CardHeader>
              <CardContent>
                <Markdown restricted text={finding.report} />
              </CardContent>
            </Card>
          ) : null}
        </>
      ) : null}
      {!loading && error ? (
        <Button
          variant="outline"
          onClick={() => {
            setLoading(true);
            void load()
              .catch((e: Error) => setError(e.message))
              .finally(() => setLoading(false));
          }}
        >
          重新加载
        </Button>
      ) : null}
    </main>
  );
}

export default function SharedFindingPage() {
  return (
    <React.Suspense fallback={null}>
      <SharedFinding />
    </React.Suspense>
  );
}
