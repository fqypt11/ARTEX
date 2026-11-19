"use client";

import * as React from "react";

import { Clock3Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

function formatMinute(value: number | undefined, fallback: string): string {
  if (value === undefined || value < 0 || value >= 24 * 60) return fallback;
  return `${String(Math.floor(value / 60)).padStart(2, "0")}:${String(value % 60).padStart(2, "0")}`;
}

function minuteOfDay(value: string): number {
  if (!/^\d{2}:\d{2}$/.test(value)) return -1;
  const [hour, minute] = value.split(":").map(Number);
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59) return -1;
  return hour * 60 + minute;
}

function draftTimes(task: Task): { start: string; end: string } {
  if (!task.run_window_enabled && task.run_window_start_minute === 0 && task.run_window_end_minute === 0) {
    return { start: "00:30", end: "08:30" };
  }
  return {
    start: formatMinute(task.run_window_start_minute, "00:30"),
    end: formatMinute(task.run_window_end_minute, "08:30"),
  };
}

export function TaskRunWindowDialog({
  task,
  compact = false,
  onUpdated,
}: {
  task: Task;
  compact?: boolean;
  onUpdated?: (task: Task) => void;
}) {
  const initialTimes = draftTimes(task);
  const [open, setOpen] = React.useState(false);
  const [enabled, setEnabled] = React.useState(task.run_window_enabled ?? false);
  const [start, setStart] = React.useState(initialTimes.start);
  const [end, setEnd] = React.useState(initialTimes.end);
  const [timezone, setTimezone] = React.useState(task.run_window_timezone || "Asia/Shanghai");
  const [saving, setSaving] = React.useState(false);

  function syncDraft() {
    const times = draftTimes(task);
    setEnabled(task.run_window_enabled ?? false);
    setStart(times.start);
    setEnd(times.end);
    setTimezone(task.run_window_timezone || "Asia/Shanghai");
  }

  async function save() {
    const startMinute = minuteOfDay(start);
    const endMinute = minuteOfDay(end);
    if (enabled && (startMinute < 0 || endMinute < 0)) {
      toast.error("请填写完整的开始与结束时间");
      return;
    }
    if (enabled && startMinute === endMinute) {
      toast.error("开始与结束时间不能相同");
      return;
    }
    setSaving(true);
    try {
      const updated = await api.updateTask(task.id, {
        run_window_enabled: enabled,
        run_window_start_minute: Math.max(0, startMinute),
        run_window_end_minute: Math.max(0, endMinute),
        run_window_timezone: timezone.trim() || "Asia/Shanghai",
      });
      toast.success("计划运行时段已更新");
      setOpen(false);
      onUpdated?.(updated);
    } catch (error) {
      toast.error(`保存失败：${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (next) syncDraft();
        setOpen(next);
      }}
    >
      <DialogTrigger asChild>
        <Button
          type="button"
          variant={compact ? "ghost" : "outline"}
          size={compact ? "icon" : "sm"}
          aria-label="编辑计划运行时段"
          title="编辑计划运行时段"
        >
          <Clock3Icon />
          {!compact && "运行时段"}
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>编辑计划运行时段</DialogTitle>
          <DialogDescription>
            保存后立即生效。关闭计划会恢复因等待时段而暂停的任务；跨午夜时可将开始时间设置得晚于结束时间。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-5 py-2">
          <label htmlFor={`run-window-enabled-${task.id}`} className="flex items-center gap-2 text-sm font-medium">
            <Checkbox
              id={`run-window-enabled-${task.id}`}
              checked={enabled}
              onCheckedChange={(value) => setEnabled(!!value)}
            />
            仅在每日指定时段运行
          </label>
          {enabled && (
            <div className="grid gap-4 rounded-md border bg-muted/30 p-4 sm:grid-cols-2">
              <div className="grid gap-2">
                <Label htmlFor={`run-window-start-${task.id}`}>开始时间</Label>
                <Input
                  id={`run-window-start-${task.id}`}
                  type="time"
                  value={start}
                  onChange={(event) => setStart(event.target.value)}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor={`run-window-end-${task.id}`}>结束时间</Label>
                <Input
                  id={`run-window-end-${task.id}`}
                  type="time"
                  value={end}
                  onChange={(event) => setEnd(event.target.value)}
                />
              </div>
              <div className="grid gap-2 sm:col-span-2">
                <Label htmlFor={`run-window-timezone-${task.id}`}>时区</Label>
                <Input
                  id={`run-window-timezone-${task.id}`}
                  value={timezone}
                  onChange={(event) => setTimezone(event.target.value)}
                  placeholder="Asia/Shanghai"
                />
              </div>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => setOpen(false)} disabled={saving}>
            取消
          </Button>
          <Button type="button" onClick={() => void save()} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            保存
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
