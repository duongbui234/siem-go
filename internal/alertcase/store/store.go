// Package store là nơi duy nhất của Alert & Case chạm PostgreSQL (schema alertcase, role
// svc_alertcase, ADR-0010). Mọi hàm nhận tenant.ID ngay sau ctx và mọi câu SQL có tenant_id ở
// tham số $1 (quy-tac-code mục 8); TestQueriesBindTenant_F03 quét gói này để giữ luật đó.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/mini-siem/internal/ids"
	"github.com/duongbui234/mini-siem/internal/tenant"
)

// ErrNoTenant là lỗi khi gọi với tenant.ID chưa gán: từ chối trước khi gửi câu SQL nào.
var ErrNoTenant = errors.New("alert store: no tenant")

// Severity là mức độ cảnh báo, cùng số với siem.alert.v1.Severity và cột severity.
type Severity int16

// Các mức theo 06-1 mục 4; 0 là chưa đặt.
const (
	SeverityInfo Severity = iota + 1
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String trả tên dùng ở JSON của REST và nhãn metric (06-7 mục 3.2).
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// Alert là một dòng alertcase.alerts. HitCount, CreatedAt, UpdatedAt do kho đặt: Record bỏ qua
// giá trị người gọi điền vào.
type Alert struct {
	AlertID         string // hex 64 ký tự (06-1 mục 3.3)
	RuleID          string
	RuleVersion     int32
	RuleName        string
	Origin          string // tên trong bảng ở 06-7 mục 3.1
	OriginRef       string // rỗng là không có
	Severity        Severity
	EntityKey       string // "{loại}:{giá trị}", ví dụ ip:45.9.1.2
	WindowStart     time.Time
	FirstEventTime  time.Time
	LastEventTime   time.Time
	EventCount      int64
	HitCount        int32 // số signal_id khác nhau đã nhận
	RiskScore       int16 // 0–100
	SampleEventIDs  []string
	Fields          map[string]string
	MITRETechniques []string
	MITRETactics    []string
	DetectedAt      time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// Outcome là kết quả ghi một lần phát.
type Outcome int

const (
	// Created nghĩa là cảnh báo mới.
	Created Outcome = iota + 1
	// Merged nghĩa là lần phát mới của một cảnh báo đã có, hit_count tăng.
	Merged
	// Duplicate nghĩa là bản phát lại của một signal_id đã nhận, không đổi gì.
	Duplicate
)

// Store đọc ghi cảnh báo.
type Store struct{ pool *pgxpool.Pool }

// New tạo Store trên pool đã mở bằng role svc_alertcase. Người gọi đóng pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

const insertSignal = `
INSERT INTO alertcase.alert_signals (tenant_id, alert_id, signal_id)
VALUES ($1, $2, $3)
ON CONFLICT DO NOTHING`

// MaxSampleEventIDs là số event_id mẫu tối đa của một cảnh báo (06-7 mục 3 bước 2).
const MaxSampleEventIDs = 20

// Mảng gộp giữ thứ tự cũ rồi tới giá trị mới chưa có. greatest để lần phát của một cửa sổ cũ hơn
// (chạy bù) không kéo cảnh báo lùi lại.
const upsertAlert = `
INSERT INTO alertcase.alerts AS a (
    tenant_id, alert_id, rule_id, rule_version, rule_name, origin, origin_ref, severity,
    entity_key, window_start, first_event_time, last_event_time, event_count, risk_score,
    sample_event_ids, fields, mitre, mitre_tactics, detected_at)
VALUES ($1, $2, $3, $4, $5, $6, nullif($7, ''), $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
ON CONFLICT (tenant_id, alert_id) DO UPDATE SET
    hit_count = a.hit_count + 1,
    last_event_time = greatest(a.last_event_time, excluded.last_event_time),
    event_count = greatest(a.event_count, excluded.event_count),
    risk_score = greatest(a.risk_score, excluded.risk_score),
    sample_event_ids = ARRAY(
        SELECT id FROM unnest(a.sample_event_ids || excluded.sample_event_ids) WITH ORDINALITY AS u (id, ord)
        GROUP BY id ORDER BY min(ord) LIMIT $20),
    mitre_tactics = ARRAY(
        SELECT tactic FROM unnest(a.mitre_tactics || excluded.mitre_tactics) WITH ORDINALITY AS u (tactic, ord)
        GROUP BY tactic ORDER BY min(ord)),
    updated_at = now()
RETURNING hit_count`

// Record ghi một lần phát của cảnh báo a trong một giao dịch (06-7 mục 3 bước 2): signalID đã
// có thì không đổi gì, chưa có thì tạo cảnh báo hoặc tăng hit_count của nó. Gọi lại với cùng
// đối số sau lỗi hay sau khi sập cho cùng kết quả cuối, nên người gọi được thử lại thoải mái.
//
// Hai phiên ghi cùng signalID cùng lúc: phiên sau chờ phiên trước ở khoá chính của
// alert_signals rồi thấy Duplicate.
func (s *Store) Record(ctx context.Context, t tenant.ID, a Alert, signalID ids.SignalID) (Outcome, error) {
	if t.IsZero() {
		return 0, ErrNoTenant
	}
	fields := a.Fields
	if fields == nil {
		fields = map[string]string{}
	}
	var out Outcome
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, insertSignal, t.String(), a.AlertID, signalID[:])
		if err != nil {
			return fmt.Errorf("insert alert signal: %w", err)
		}
		if tag.RowsAffected() == 0 {
			out = Duplicate
			return nil
		}
		var hits int32
		err = tx.QueryRow(ctx, upsertAlert,
			t.String(), a.AlertID, a.RuleID, a.RuleVersion, a.RuleName, a.Origin, a.OriginRef, a.Severity,
			a.EntityKey, a.WindowStart, a.FirstEventTime, a.LastEventTime, a.EventCount, a.RiskScore,
			nonNil(a.SampleEventIDs[:min(len(a.SampleEventIDs), MaxSampleEventIDs)]), fields, nonNil(a.MITRETechniques), nonNil(a.MITRETactics), a.DetectedAt,
			MaxSampleEventIDs,
		).Scan(&hits)
		if err != nil {
			return fmt.Errorf("upsert alert: %w", err)
		}
		out = Merged
		if hits == 1 {
			out = Created
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return out, nil
}

// nonNil đổi slice nil thành rỗng: pgx ghi nil thành NULL, mà cột mảng là NOT NULL.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Position là vị trí của một cảnh báo trong danh sách mới nhất trước. Giá trị zero là đầu danh sách.
type Position struct {
	CreatedAt time.Time
	AlertID   string
}

const listAlerts = `
SELECT alert_id, rule_id, rule_version, rule_name, origin, coalesce(origin_ref, ''), severity,
    entity_key, window_start, first_event_time, last_event_time, event_count, hit_count, risk_score,
    sample_event_ids, fields, mitre, mitre_tactics, detected_at, created_at, updated_at
FROM alertcase.alerts
WHERE tenant_id = $1 AND (created_at, alert_id) < ($2, $3)
ORDER BY created_at DESC, alert_id DESC
LIMIT $4`

// List trả tối đa limit cảnh báo của tenant t đứng sau vị trí after, mới nhất trước.
func (s *Store) List(ctx context.Context, t tenant.ID, after Position, limit int) ([]Alert, error) {
	if t.IsZero() {
		return nil, ErrNoTenant
	}
	from := pgtype.Timestamptz{Time: after.CreatedAt, Valid: true}
	if after.CreatedAt.IsZero() {
		from = pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}
	}
	rows, err := s.pool.Query(ctx, listAlerts, t.String(), from, after.AlertID, limit)
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	alerts, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Alert, error) {
		var a Alert
		err := r.Scan(&a.AlertID, &a.RuleID, &a.RuleVersion, &a.RuleName, &a.Origin, &a.OriginRef, &a.Severity,
			&a.EntityKey, &a.WindowStart, &a.FirstEventTime, &a.LastEventTime, &a.EventCount, &a.HitCount, &a.RiskScore,
			&a.SampleEventIDs, &a.Fields, &a.MITRETechniques, &a.MITRETactics, &a.DetectedAt, &a.CreatedAt, &a.UpdatedAt)
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	return alerts, nil
}
