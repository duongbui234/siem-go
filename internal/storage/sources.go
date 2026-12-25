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

	sourceErrors = `SELECT source_id, count(), countIf(parse_error != ''), arrayElement(topKIf(1)(parse_error, parse_error != ''), 1)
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

// SourceErrors là log hỏng của một nguồn: sự kiện mà parser không đọc được, nên chỉ có dòng gốc.
type SourceErrors struct {
	Events, Broken uint64
	Kind           string // loại hỏng hay gặp nhất; rỗng khi không có cái nào hỏng
}

// SourceErrors đếm log hỏng của từng nguồn trong quãng within vừa vào kho. Dòng trùng được đếm cả hai lần.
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
	if err := e.each(ctx, sourceErrors, params, []any{&id, &s.Events, &s.Broken, &s.Kind}, func() { out[id] = s }); err != nil {
		return nil, fmt.Errorf("count broken events of each source: %w", err)
	}
	return out, nil
}
