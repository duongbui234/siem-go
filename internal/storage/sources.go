package storage

import (
	"context"
	"fmt"
	"time"

	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

const (
	// lastReceived đọc phần vừa vào kho, không đọc cả bảng: idx_ingest_time bỏ qua mọi khối cũ, nên giá không tăng theo hạn giữ log.
	lastReceived = `SELECT source_id, max(received_at) FROM events WHERE ingest_time >= {since:DateTime64(3, 'UTC')} GROUP BY source_id`

	// Hai con số tách nhau (ADR-0050): dòng hỏng có parse_error, dòng chưa có lớp là Base Event không có parse_error. Một
	// sự kiện không bao giờ nằm ở cả hai. Cỡ trung bình bỏ qua dòng không biết cỡ gốc; không dòng nào biết thì avgIf ra
	// NaN, và ifNotFinite đổi nó thành 0.
	sourceErrors = `SELECT source_id, count(), countIf(parse_error != ''), countIf(class_uid = 0 AND parse_error = ''), arrayElement(topKIf(1)(parse_error, parse_error != ''), 1),
	toUInt32(ifNotFinite(avgIf(original_size, original_size > 0), 0))
FROM events WHERE ingest_time >= {since:DateTime64(3, 'UTC')} GROUP BY source_id`
)

// LastReceived trả giờ nhận mới nhất của từng nguồn, trong các sự kiện vào kho từ since trở đi theo giờ của kho, và giờ đó lúc bắt đầu hỏi. Nguồn không có gì mới thì vắng.
func (e *Events) LastReceived(ctx context.Context, since time.Time) (last map[string]time.Time, until time.Time, err error) {
	if until, err = e.Now(ctx); err != nil {
		return nil, time.Time{}, err
	}
	params := new(chquery.Params)
	params.Time("since", since)
	last = map[string]time.Time{}
	var (
		id string
		at time.Time
	)
	if err := e.each(ctx, lastReceived, params, []any{&id, &at}, func() { last[id] = at.UTC() }); err != nil {
		return nil, time.Time{}, fmt.Errorf("read the latest event of each source: %w", err)
	}
	return last, until, nil
}

// SourceErrors là số sự kiện của một nguồn theo mức hiểu được: tổng, số hỏng và số chưa có lớp.
type SourceErrors struct {
	Events, Broken uint64 // Broken: parser không đọc được, hay không tới được parser, nên chỉ có dòng gốc
	NoClass        uint64 // đọc được mà chưa có lớp OCSF (ADR-0050); không phải lỗi
	Kind           string // loại hỏng hay gặp nhất; rỗng khi không có cái nào hỏng
	LineBytes      uint32 // cỡ gốc trung bình của một dòng; 0 khi không biết
}

// SourceErrors đếm, cho từng nguồn, log hỏng và log chưa có lớp trong quãng within vừa vào kho. Dòng trùng được đếm cả hai
// lần. Sự kiện vào kho trước ADR-0050 giữ nguyên parse_error của nó, nên vẫn tính là hỏng cho tới khi ra khỏi quãng.
func (e *Events) SourceErrors(ctx context.Context, within time.Duration) (map[string]SourceErrors, error) {
	now, err := e.Now(ctx)
	if err != nil {
		return nil, err
	}
	params := new(chquery.Params)
	params.Time("since", now.Add(-within))
	out := map[string]SourceErrors{}
	var (
		id string
		s  SourceErrors
	)
	if err := e.each(ctx, sourceErrors, params, []any{&id, &s.Events, &s.Broken, &s.NoClass, &s.Kind, &s.LineBytes}, func() { out[id] = s }); err != nil {
		return nil, fmt.Errorf("count broken events of each source: %w", err)
	}
	return out, nil
}
