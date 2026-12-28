package db

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

func TestSMSConfigureBackfillsOnlyFixedAndPreservesSent(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	fixed, err := d.AddFinding(0, 0, "sms-test", "SMS test", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := d.AddFinding(0, 0, "sms-test-pending", "SMS test pending", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteFinding(fixed); d.DeleteFinding(pending) })
	if _, err = d.Exec(`UPDATE findings SET status='fixed' WHERE id=$1`, fixed); err != nil {
		t.Fatal(err)
	}
	good := addTestEvent(t, d, notify.EventFindingStatusChanged, fixed, notify.Snapshot{ToStatus: "fixed"})
	addTestEvent(t, d, notify.EventFindingStatusChanged, pending, notify.Snapshot{ToStatus: "fixed"})
	if _, _, err = d.FanOutPendingEvents(ctx, 1000); err != nil {
		t.Fatal(err)
	}
	project := "SMS-" + strconv.FormatInt(fixed, 10)
	t.Cleanup(func() {
		d.Exec(`DELETE FROM notification_channels WHERE kind='sms' AND config->>'project_key'=$1`, project)
	})
	bindings := map[string]notify.SMSBinding{}
	for _, id := range []int64{fixed, pending} {
		bindings[strconv.FormatInt(id, 10)] = notify.SMSBinding{ProjectKey: project, IssueKey: "issue-" + strconv.FormatInt(id, 10)}
	}
	configure := func() {
		t.Helper()
		if err := d.ConfigureSMSSync(ctx, project, "https://sec-dast.sigenergy.com", bindings); err != nil {
			t.Fatal(err)
		}
	}
	configure()
	var channel, delivery int64
	var config string
	if err = d.QueryRow(`SELECT id,config::text FROM notification_channels WHERE kind='sms' AND config->>'project_key'=$1`, project).Scan(&channel, &config); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(config, "cookie") {
		t.Fatal("persisted credential field")
	}
	var count int
	if err = d.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1`, channel).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if err = d.QueryRow(`SELECT id FROM notification_deliveries WHERE channel_id=$1 AND event_id=$2`, channel, good).Scan(&delivery); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"failed", "sent"} {
		if _, err = d.Exec(`UPDATE notification_deliveries SET state=$2,attempts=4 WHERE id=$1`, delivery, state); err != nil {
			t.Fatal(err)
		}
		configure()
		var got string
		var attempts int
		if err = d.QueryRow(`SELECT state,attempts FROM notification_deliveries WHERE id=$1`, delivery).Scan(&got, &attempts); err != nil {
			t.Fatal(err)
		}
		if state == "failed" && (got != "pending" || attempts != 0) || state == "sent" && (got != "sent" || attempts != 4) {
			t.Fatal(got, attempts)
		}
	}
	if _, err = d.Exec(`UPDATE notification_channels SET enabled=false WHERE id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	configure()
	var enabled bool
	if err = d.QueryRow(`SELECT enabled FROM notification_channels WHERE id=$1`, channel).Scan(&enabled); err != nil || enabled {
		t.Fatal(enabled, err)
	}
}

func TestSMSFanoutOnlyFixedStatusEvents(t *testing.T) {
	d := notifyTestDB(t)
	ch := newTestChannel(t, d, notify.KindSMS, NotifyModeRealtime, `{"on_status_change":true}`)
	for _, tc := range []struct {
		kind, status string
		want         int
	}{
		{notify.EventFindingCreated, "", 0}, {notify.EventFindingStatusChanged, "in_progress", 0}, {notify.EventFindingStatusChanged, "fixed", 1},
	} {
		id := addTestEvent(t, d, tc.kind, 780, notify.Snapshot{ToStatus: tc.status})
		if _, _, err := d.FanOutPendingEvents(context.Background(), 1000); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE event_id=$1 AND channel_id=$2`, id, ch.ID).Scan(&count); err != nil || count != tc.want {
			t.Fatal(tc, count, err)
		}
	}
}

func TestSMSVerificationNeverUsesAnOlderPassedAttempt(t *testing.T) {
	d := notifyTestDB(t)
	fid, err := d.AddFinding(0, 0, "sms-proof", "SMS proof", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteFinding(fid) })
	id, summary, err := d.LatestSMSVerification(t.Context(), fid)
	if err != nil || id != 0 || summary != "" {
		t.Fatal(id, summary, err)
	}
	var passed int64
	if err = d.QueryRow(`INSERT INTO finding_retests(finding_id,status,verdict,snapshot,summary) VALUES($1,'completed','fixed','{}','真实复测结论') RETURNING id`, fid).Scan(&passed); err != nil {
		t.Fatal(err)
	}
	id, summary, err = d.LatestSMSVerification(t.Context(), fid)
	if err != nil || id != passed || summary != "真实复测结论" {
		t.Fatal(id, summary, err)
	}
	for _, state := range []string{"pending", "running", "failed", "stopped", "completed"} {
		var newer int64
		if err = d.QueryRow(`INSERT INTO finding_retests(finding_id,status,verdict,snapshot,summary) VALUES($1,$2,'reproduced','{}','不得用旧结论代替') RETURNING id`, fid, state).Scan(&newer); err != nil {
			t.Fatal(err)
		}
		id, summary, err = d.LatestSMSVerification(t.Context(), fid)
		if err != nil || id != 0 || summary != "" {
			t.Fatal(state, id, summary, err)
		}
		if _, err = d.Exec(`UPDATE finding_retests SET status='failed' WHERE id=$1`, newer); err != nil {
			t.Fatal(err)
		}
	}
}
