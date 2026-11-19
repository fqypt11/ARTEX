package server

import (
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func formatTaskRunWindow(t *Task) string {
	if t == nil {
		return "未设置"
	}
	lifecycle := t.lifecycleSnapshot()
	if !lifecycle.RunWindowEnabled {
		return "未设置"
	}
	formatMinute := func(minute int) string {
		return fmt.Sprintf("%02d:%02d", minute/60, minute%60)
	}
	return fmt.Sprintf("%s–%s（%s）", formatMinute(lifecycle.RunWindowStartMinute), formatMinute(lifecycle.RunWindowEndMinute), lifecycle.RunWindowTimezone)
}

func (s *Server) taskRunWindowOpen(t *Task, now time.Time) (bool, error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.RunWindowOverrideUntil > now.Unix() {
		return true, nil
	}
	return db.TaskRunWindowOpen(lifecycle.RunWindowEnabled, lifecycle.RunWindowStartMinute, lifecycle.RunWindowEndMinute, lifecycle.RunWindowTimezone, now)
}

// pauseTaskForSchedule persists an automatic pause and installs the Engine
// barrier. A task already paused by the user is deliberately left untouched so
// entering the next run window cannot undo an explicit manual pause.
func (s *Server) pauseTaskForSchedule(t *Task) (bool, error) {
	if t == nil {
		return false, nil
	}
	lifecycle := t.lifecycleSnapshot()
	if !lifecycle.RunWindowEnabled {
		return false, nil
	}
	if isTerminalStatus(lifecycle.Status) {
		return false, nil
	}
	if lifecycle.Paused {
		if !lifecycle.SchedulePaused {
			return false, nil
		}
		if s.engine.IsPaused(t.ID) {
			return false, nil
		}
		s.engine.Pause(t.ID, agent.AbortPausedBySchedule)
		s.cancelTaskChat(t.ID, agent.AbortChatPausedBySchedule)
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: "当前不在计划运行时段，任务已保存状态并等待：" + formatTaskRunWindow(t)})
		return true, nil
	}
	if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedBySchedule, true); err != nil {
		return false, err
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "已离开计划运行时段，任务自动暂停并保存状态：" + formatTaskRunWindow(t)})
	return true, nil
}

// reconcileTaskRunWindows is independent of custom Agent triggers and runs on
// every scheduler tick. It pauses outside the window and resumes only pauses
// that were created by this scheduler.
func (s *Server) reconcileTaskRunWindows(now time.Time) {
	for _, task := range s.m.List() {
		if err := s.reconcileTaskRunWindow(task, now); err != nil {
			log.Printf("[schedule] task %s 调度失败: %v", task.ID, err)
		}
	}
}

func (s *Server) reconcileTaskRunWindow(task *Task, now time.Time) error {
	if task == nil {
		return nil
	}
	lifecycle := task.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		return nil
	}
	if !lifecycle.RunWindowEnabled {
		if lifecycle.Paused && lifecycle.SchedulePaused {
			result, err := s.applyTaskControl(task, "resume")
			if err != nil {
				return err
			}
			summary := "计划运行时段已关闭，任务自动恢复"
			if result.Queued {
				summary = "计划运行时段已关闭，任务进入并发队列"
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return nil
	}
	open, err := s.taskRunWindowOpen(task, now)
	if err != nil {
		return err
	}
	if !open {
		_, err := s.pauseTaskForSchedule(task)
		return err
	}
	if !lifecycle.Paused || !lifecycle.SchedulePaused {
		return nil
	}
	result, err := s.applyTaskControl(task, "resume")
	if err != nil {
		return err
	}
	summary := "已进入计划运行时段，任务自动恢复：" + formatTaskRunWindow(task)
	if result.Queued {
		summary = "已进入计划运行时段，任务进入并发队列：" + formatTaskRunWindow(task)
	}
	s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	return nil
}
