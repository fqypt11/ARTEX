package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/Autumn-27/artex/notify"
)

// LatestSMSVerification deliberately considers the newest attempt, including
// active or failed attempts. An older fixed result cannot justify a new opinion.
func (d *DB) LatestSMSVerification(ctx context.Context, findingID int64) (int64, string, error) {
	var id int64
	var status, verdict, summary string
	err := d.QueryRowContext(ctx, `SELECT id,status,verdict,summary FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, findingID).Scan(&id, &status, &verdict, &summary)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	if status != "completed" || verdict != "fixed" {
		return 0, "", nil
	}
	return id, summary, nil
}

func (d *DB) SMSFindingNames(ctx context.Context) (map[int64]string, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,COALESCE(NULLIF(name,''),vulnclass) FROM findings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[int64]string{}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		names[id] = name
	}
	return names, rows.Err()
}

// ConfigureSMSSync stores only issue identifiers. Authentication stays in the
// server's memory. Existing notifications provide durable delivery and retries.
func (d *DB) ConfigureSMSSync(ctx context.Context, project, origin string, bindings map[string]notify.SMSBinding) error {
	config, err := json.Marshal(map[string]any{"project_key": project, "source_origin": origin, "bindings": bindings})
	if err != nil {
		return err
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('artex-sms-channel:'||$1,0))`, project); err != nil {
			return err
		}
		var channelID int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM notification_channels WHERE kind=$1 AND config->>'project_key'=$2 ORDER BY id LIMIT 1 FOR UPDATE`, notify.KindSMS, project).Scan(&channelID)
		if errors.Is(err, sql.ErrNoRows) {
			err = tx.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,mode,filter,config,rate_per_min)
			VALUES('SMS 问题状态同步',$1,true,'realtime','{"on_status_change":true}',$2,30) RETURNING id`, notify.KindSMS, string(config)).Scan(&channelID)
		} else if err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE notification_channels SET config=$2,mode='realtime',filter=filter||'{"on_status_change":true}'::jsonb WHERE id=$1`, channelID, string(config))
		}
		if err != nil {
			return err
		}
		// Include already-fixed linked findings, and retry deliveries whose session
		// or mapping was unavailable. Successful deliveries remain immutable.
		const latest = `SELECT DISTINCT ON (f.id) e.id,c.id AS channel_id FROM findings f
		JOIN notification_events e ON e.finding_id=f.id
		JOIN notification_channels c ON c.id=$1
		WHERE c.enabled AND f.status='fixed' AND c.config->'bindings' ? f.id::text
		AND e.fanned_out AND e.kind='finding_status_changed' AND e.snapshot->>'to_status'='fixed'
		ORDER BY f.id,e.id DESC`
		// Pending events belong to the normal fan-out transaction. Only backfill
		// completed fan-out events so both paths cannot insert the same delivery.
		_, err = tx.ExecContext(ctx, `WITH latest AS (`+latest+`)
		INSERT INTO notification_deliveries(event_id,channel_id)
		SELECT id,channel_id FROM latest e WHERE NOT EXISTS
		(SELECT 1 FROM notification_deliveries d WHERE d.event_id=e.id AND d.channel_id=e.channel_id)`, channelID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `WITH latest AS (`+latest+`)
		UPDATE notification_deliveries d SET state='pending',attempts=0,next_attempt_at=now(),last_error=''
		FROM latest e WHERE d.event_id=e.id AND d.channel_id=e.channel_id AND d.state IN ('failed','skipped')`, channelID)
		return err
	})
}
