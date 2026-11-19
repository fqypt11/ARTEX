package server

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name                 *string `json:"name"`
		Pinned               *bool   `json:"pinned"`
		RunWindowEnabled     *bool   `json:"run_window_enabled"`
		RunWindowStartMinute *int    `json:"run_window_start_minute"`
		RunWindowEndMinute   *int    `json:"run_window_end_minute"`
		RunWindowTimezone    *string `json:"run_window_timezone"`
	}
	if err := decode(r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	scheduleChanged := request.RunWindowEnabled != nil || request.RunWindowStartMinute != nil || request.RunWindowEndMinute != nil || request.RunWindowTimezone != nil
	if request.Name == nil && request.Pinned == nil && !scheduleChanged {
		writeErr(w, http.StatusBadRequest, "至少需要提供 name、pinned 或计划运行时段")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "任务名称不能为空")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("任务名称最多 %d 个字符", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	if scheduleChanged {
		if request.RunWindowEnabled == nil || request.RunWindowStartMinute == nil || request.RunWindowEndMinute == nil || request.RunWindowTimezone == nil {
			writeErr(w, http.StatusBadRequest, "编辑计划时段必须同时提供 enabled、start、end 和 timezone")
			return
		}
		start, end, timezone, err := db.NormalizeTaskRunWindow(*request.RunWindowEnabled, *request.RunWindowStartMinute, *request.RunWindowEndMinute, *request.RunWindowTimezone)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		request.RunWindowStartMinute = &start
		request.RunWindowEndMinute = &end
		request.RunWindowTimezone = &timezone
	}
	task, err := s.m.UpdateTaskMetadata(taskID, db.TaskPatch{
		Name: request.Name, Pinned: request.Pinned,
		RunWindowEnabled: request.RunWindowEnabled, RunWindowStartMinute: request.RunWindowStartMinute,
		RunWindowEndMinute: request.RunWindowEndMinute, RunWindowTimezone: request.RunWindowTimezone,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if scheduleChanged {
		if err := s.reconcileTaskRunWindow(task, time.Now()); err != nil {
			log.Printf("[schedule] task %s 编辑时段后的状态同步失败，将由调度器重试: %v", task.ID, err)
		}
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}
