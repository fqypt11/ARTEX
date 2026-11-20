"use client";

import * as React from "react";
import { toast } from "sonner";
import { http } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/copy-button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";

interface SRCState {
  phase: string;
  requests: number;
  intents: number;
  config: { allowed_hosts: string[]; path_prefixes?: string[]; max_requests: number; max_intents: number; secops?: { manifest_id?: string } };
  checklist: { category: string; status: string; notes: string }[];
}
const statusNames: Record<string, string> = {
  not_tested: "未覆盖", testing: "检查中", confirmed: "已验证", not_found: "本次未发现",
  inconclusive: "证据不足", blocked: "受阻",
};

export function SRCModePanel({ taskId }: { taskId: string }) {
  const [state, setState] = React.useState<SRCState | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const load = React.useCallback(() => http<SRCState>(`/tasks/${taskId}/src`).then(setState).catch((e: Error) => setError(e.message)), [taskId]);
  React.useEffect(() => { void load(); const timer = setInterval(() => void load(), 10000); return () => clearInterval(timer); }, [load]);
  async function freeze() {
    setBusy(true);
    try { await http(`/tasks/${taskId}/src/freeze`, { method: "POST" }); await load(); toast.success("已冻结清单，已有意图完成或说明阻碍后收尾"); }
    catch (e) { toast.error((e as Error).message); } finally { setBusy(false); }
  }
  if (error) return <p className="text-destructive">{error}</p>;
  if (!state) return <p>正在读取 SRC 检查清单…</p>;
  return <div className="grid gap-4">
    <Card><CardHeader><CardTitle>SRC 黑盒检查</CardTitle></CardHeader><CardContent className="grid gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <Badge>{({ exploring: "探索中", draining: "冻结收尾", completed: "已收尾" } as Record<string, string>)[state.phase] ?? state.phase}</Badge>
        <span>意图 {state.intents} / {state.config.max_intents}</span><span>请求 {state.requests} / {state.config.max_requests}</span>
        <Button variant="outline" disabled={busy || state.phase !== "exploring"} onClick={() => void freeze()}>冻结清单并收尾</Button>
      </div>
      <p className="text-sm">授权主机：{state.config.allowed_hosts.join("、")}</p>
      {state.config.path_prefixes?.length ? <p className="text-sm">服务路径：{state.config.path_prefixes.join("、")}</p> : null}
      {state.config.secops && <p className="text-sm">secops 固定清单：{state.config.secops.manifest_id}；匿名/登录请求均通过 SRC 工具自动留证。</p>}
      <p className="text-sm text-muted-foreground">使用 src_planner、src_worker、src_reporter。每项最多首测及一次补验；未覆盖、受阻与证据不足均允许结案。完成不代表系统不存在漏洞。</p>
      <p className="text-sm text-muted-foreground">SRC 仅开放受控 HTTP 和本任务证据工具，不开放本地业务源码、通用 Shell、任意脚本执行、其他任务资料或内部代码 MCP。</p>
    </CardContent></Card>
    <Card><CardHeader><CardTitle>OWASP Top 10:2025 检查清单</CardTitle></CardHeader><CardContent>
      <div className="divide-y">{state.checklist.map((item) => <div key={item.category} className="grid gap-2 py-3 sm:grid-cols-[minmax(15rem,1fr)_7rem_2fr]">
        <span className="text-sm font-medium">{item.category}</span><span className="text-sm">{statusNames[item.status] ?? item.status}</span>
        <p className="whitespace-pre-wrap text-sm text-muted-foreground">{item.notes || "尚无检查结论"}</p>
      </div>)}</div>
    </CardContent></Card>
  </div>;
}

interface SRCEvidence {
  id: string; task_id: number; url: string; method: string; status: number; captured_at: string;
  request: string; response: string; request_hash: string; response_hash: string; truncated: boolean;
  identity_ref?: string; endpoint_id?: string; auth_variant?: string; request_error?: string;
}
function mask(value: string): string {
  return value.replace(/^(authorization|proxy-authorization|cookie|set-cookie|x-api-key):[^\r\n]*/gim, "$1: [已脱敏]")
    .replace(/("(?:password|access_token|refresh_token|token|secret)"\s*:\s*)"[^"]*"/gi, '$1"[已脱敏]"');
}
export function SRCFindingEvidence({ findingId }: { findingId: string }) {
  const [items, setItems] = React.useState<SRCEvidence[]>([]);
  const [active, setActive] = React.useState(0);
  const [showSecrets, setShowSecrets] = React.useState(false);
  React.useEffect(() => { let live = true; void http<{ evidence: SRCEvidence[] }>(`/findings/${findingId}/src-evidence`).then((r) => { if (live) { setItems(r.evidence); setActive(0); } }).catch(() => {}); return () => { live = false; }; }, [findingId]);
  const item = items[active];
  if (!item) return null;
  return <Card><CardHeader><CardTitle>SRC 请求 / 响应证据</CardTitle></CardHeader><CardContent className="grid gap-3">
    <p className="text-sm text-muted-foreground">HTTP 客户端自动记录，非网络原始字节抓包。文本展示可能经过字符替换；证据用于核对实际行为，业务影响仍需复核。</p>
    <div className="flex flex-wrap gap-2">{items.map((e, index) => <Button key={e.id} variant={index === active ? "default" : "outline"} size="sm" onClick={() => setActive(index)}>证据 {index + 1} · {e.method} · {e.status}</Button>)}</div>
    <div className="flex flex-wrap justify-between gap-2 text-xs"><span>{item.captured_at} · {item.id}</span><Button variant="outline" size="sm" onClick={() => setShowSecrets(!showSecrets)}>{showSecrets ? "隐藏敏感值" : "显示敏感值"}</Button></div>
    <p className="break-all text-sm">{item.url}{item.truncated && <strong className="ml-2 text-destructive">响应已截断，不能据此宣称完整验证</strong>}</p>
    {item.identity_ref && <p className="text-sm">身份：{item.identity_ref} · 认证对照：{item.auth_variant || "normal"}</p>}
    {item.request_error && <p className="text-sm text-destructive">请求未取得完整响应：{item.request_error}，不能据此确认漏洞。</p>}
    <div className="grid min-w-0 gap-3 lg:grid-cols-2">{(["request", "response"] as const).map((side) => <div key={side} className="min-w-0 rounded-md border">
      <div className="flex items-center justify-between border-b px-3 py-2 text-sm font-medium"><span>{side === "request" ? "请求 Request" : "响应 Response"}</span><CopyButton text={showSecrets ? item[side] : mask(item[side])} successMessage="已复制当前展示报文" /></div>
      <pre className="max-h-[65vh] overflow-auto p-3 font-mono text-xs whitespace-pre">{showSecrets ? item[side] : mask(item[side])}</pre>
      <p className="break-all border-t p-2 text-[10px] text-muted-foreground">SHA-256：{side === "request" ? item.request_hash : item.response_hash}</p>
    </div>)}</div>
  </CardContent></Card>;
}
