"use client";

import * as React from "react";

import { Share2Icon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import type { FindingShare } from "@/lib/types";

export function FindingShareDialog({ findingId }: { findingId: string }) {
  const [open, setOpen] = React.useState(false);
  const [days, setDays] = React.useState("0");
  const [shares, setShares] = React.useState<FindingShare[]>([]);
  const [link, setLink] = React.useState("");
  const [publicOrigin, setPublicOrigin] = React.useState("");
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const lock = React.useRef(false);
  const daysId = React.useId();
  const originId = React.useId();
  const load = React.useCallback(() => api.findingShares(findingId).then(setShares), [findingId]);

  React.useEffect(() => {
    if (!open) return;
    let cancelled = false;
    auth.session().then((session) => {
      if (!cancelled) setPublicOrigin((current) => current || session.public_origin || window.location.origin);
    }).catch(() => {
      if (!cancelled) setPublicOrigin((current) => current || window.location.origin);
    });
    setError("");
    api
      .findingShares(findingId)
      .then((items) => {
        if (!cancelled) setShares(items);
      })
      .catch((e: Error) => {
        if (!cancelled) setError(e.message);
      });
    return () => {
      cancelled = true;
    };
  }, [findingId, open]);

  async function create() {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setError("");
    try {
      let origin: URL;
      try {
        origin = new URL(publicOrigin.trim());
        if (
          !/^https?:$/.test(origin.protocol) ||
          origin.username ||
          origin.password ||
          origin.pathname !== "/" ||
          origin.search ||
          origin.hash
        ) {
          throw new Error("invalid origin");
        }
      } catch {
        throw new Error("请输入研发能够访问的平台地址，例如 https://sec-dast.sigenergy.com");
      }
      const result = await api.createFindingShare(findingId, Number(days));
      setLink(new URL(result.path, origin.origin).toString());
      setShares((items) => [result.share, ...items]);
      toast.success("分享链接已生成，请复制给对应研发人员");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  async function revoke(shareId: number) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setError("");
    try {
      await api.revokeFindingShare(findingId, shareId);
      setLink("");
      await load();
      toast.success("分享链接已撤销");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm">
          <Share2Icon className="size-4" />
          研发分享
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>分享漏洞 #{findingId}</DialogTitle>
          <DialogDescription>
            研发人员按平台登录要求，使用有效分享链接查看本漏洞的摘要、证据和报告，发起复测并查看结果。处理状态由管理端维护。
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-2">
          <Label htmlFor={originId}>研发可访问的平台地址</Label>
          <Input
            id={originId}
            value={publicOrigin}
            disabled={busy}
            onChange={(event) => setPublicOrigin(event.target.value)}
            placeholder="https://sec-dast.sigenergy.com"
          />
          <p className="text-muted-foreground text-xs">
            其他电脑无法通过 127.0.0.1 访问本机，请填写研发能够访问的域名或服务器地址。
          </p>
        </div>
        <div className="flex items-end gap-3">
          <div className="flex flex-1 flex-col gap-2">
            <Label htmlFor={daysId}>链接有效期</Label>
            <Select value={days} onValueChange={setDays} disabled={busy}>
              <SelectTrigger id={daysId}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="0">永久有效</SelectItem>
                <SelectItem value="1">1 天</SelectItem>
                <SelectItem value="7">7 天</SelectItem>
                <SelectItem value="30">30 天</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <Button disabled={busy} onClick={() => void create()}>
            {busy ? "处理中…" : "生成分享链接"}
          </Button>
        </div>
        {link ? (
          <div className="flex items-center gap-2">
            <Input aria-label="研发分享链接" value={link} readOnly />
            <CopyButton text={link} successMessage="已复制研发分享链接" />
          </div>
        ) : null}
        <p className="text-xs text-muted-foreground">
          完整链接仅在生成时显示，请复制保存。其他电脑需通过可访问的平台地址打开。
        </p>
        {error ? (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        ) : null}
        <div className="max-h-64 space-y-2 overflow-y-auto">
          {shares.map((item) => {
            const expired = item.expires_at !== null && new Date(item.expires_at).getTime() <= Date.now();
            return (
              <div key={item.id} className="flex items-center justify-between gap-3 rounded-lg border p-3 text-sm">
                <div>
                  <p>
                    分享 #{item.id} · {item.revoked_at ? "已撤销" : expired ? "已过期" : "有效"}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {item.expires_at === null ? "永久有效" : `到期：${new Date(item.expires_at).toLocaleString("zh-CN")}`}
                  </p>
                </div>
                {!item.revoked_at && !expired ? (
                  <Button variant="outline" size="sm" disabled={busy} onClick={() => void revoke(item.id)}>
                    撤销
                  </Button>
                ) : null}
              </div>
            );
          })}
        </div>
      </DialogContent>
    </Dialog>
  );
}
