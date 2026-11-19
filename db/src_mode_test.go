package db

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSRCModeValidationAndDefaultCompatibility(t *testing.T) {
	mode, cfg, timeout, err := NormalizeTaskMode("", SRCConfig{}, 0, 1, 1)
	if err != nil || mode != ModeDefault || timeout != 0 || len(cfg.AllowedHosts) > 0 {
		t.Fatal(mode, cfg, timeout, err)
	}
	mode, cfg, timeout, err = NormalizeTaskMode(ModeSRC, SRCConfig{AllowedHosts: []string{"https://example.test", "127.0.0.1:8888"}}, 0, 0, 0)
	if err != nil || mode != ModeSRC || timeout != 5400 || !cfg.Allows("http://127.0.0.1:8888/login") || cfg.Allows("http://127.0.0.1:8787") || cfg.Allows("https://example.test.evil.invalid") || cfg.Allows("file:///etc/passwd") {
		t.Fatal(mode, cfg, timeout, err)
	}
	for _, h := range []string{"*.example.test", "https://user:pass@example.test", "https://example.test/path", "https://example.test?x=1"} {
		if _, _, _, err := NormalizeTaskMode(ModeSRC, SRCConfig{AllowedHosts: []string{h}}, 60, 0, 0); err == nil {
			t.Fatal("accepted host", h)
		}
	}
	if _, _, _, err := NormalizeTaskMode(ModeSRC, cfg, 60, 1, 0); err == nil {
		t.Fatal("SRC inherited other task")
	}
}

func TestSRCConcurrentBudgetsFreezeAndRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("SRC local test", "bounded test", TaskCreateOptions{Mode: ModeSRC, SRCConfig: SRCConfig{AllowedHosts: []string{"127.0.0.1:8888"}, MaxIntents: 5, MaxRequests: 7}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	var wg sync.WaitGroup
	var count atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": fmt.Sprint(i), "case_key": fmt.Sprintf("A01|GET|/objects|id|%d", i)}, 5, nil, "src_planner")
			if err == nil {
				count.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if count.Load() != 5 {
		t.Fatalf("intent budget race: %d", count.Load())
	}
	count.Store(0)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d.SRCReserveRequest(context.Background(), task.ID) == nil {
				count.Add(1)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 7 {
		t.Fatalf("request budget race: %d", count.Load())
	}
	if err = d.SRCFreeze(context.Background(), task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exploration(task.ExplorationID).AddNode(KindIntent, map[string]any{"summary": "bypass", "case_key": "new"}, 5, "open", "human", nil); err == nil {
		t.Fatal("raw node insert bypassed freeze")
	}
	other, err := d.CreateTaskWithOptions("retry", "retry", TaskCreateOptions{Mode: ModeSRC, SRCConfig: SRCConfig{AllowedHosts: []string{"127.0.0.1:8888"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(other.ID) })
	es := d.Exploration(other.ExplorationID)
	for i := 0; i < 2; i++ {
		id, err := es.AddIntent(map[string]any{"summary": fmt.Sprint(i), "case_key": "A01|GET|/o|id|A-B"}, 5, nil, "src_planner")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = d.Exec(`UPDATE exploration_nodes SET state='done' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = es.AddIntent(map[string]any{"summary": "third wording", "case_key": "A01|GET|/o|id|A-B"}, 5, nil, "src_planner"); err == nil {
		t.Fatal("third attempt accepted")
	}
	got, err := d.GetTask(other.ID)
	if err != nil || got.Mode != ModeSRC || got.SRCConfig.MaxIntents != 40 {
		t.Fatal(got, err)
	}
}

func TestSRCArchivePreservesModeBudgetAndEvidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("SRC archive", "local test", TaskCreateOptions{Mode: ModeSRC, SRCConfig: SRCConfig{AllowedHosts: []string{"127.0.0.1:8888"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID); d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	if _, err = es.AddIntent(map[string]any{"summary": "archive intent", "case_key": "A01|GET|/|id|anonymous"}, 5, nil, "src_planner"); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`UPDATE exploration_nodes SET state='done' WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	if err = d.SRCReserveRequest(context.Background(), task.ID); err != nil {
		t.Fatal(err)
	}
	if err = d.SRCFreeze(context.Background(), task.ID); err != nil {
		t.Fatal(err)
	}
	if err = d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DataCounts["src_checklist"] != 10 || snapshot.DataCounts["src_task_state"] != 1 {
		t.Fatal(snapshot.DataCounts)
	}
	if err = d.CompleteTaskArchive(archive.ID, snapshot, "local-src-test.tar.zst", "test", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	got, err := d.SRCState(context.Background(), task.ID)
	if err != nil || got.Phase != "draining" || got.Requests != 1 || got.Intents != 1 {
		t.Fatal(got, err)
	}
	mode, err := d.GetTask(task.ID)
	if err != nil || mode == nil || mode.Mode != ModeSRC {
		t.Fatal(mode, err)
	}
}
