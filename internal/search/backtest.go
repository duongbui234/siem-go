package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/query"
)

// Thử luật trên log cũ (LLD 09 mục 3.7) là một câu tìm loại "backtest": cùng hàng chờ, tiến độ, huỷ, hạn giữ kết quả,
// trần và phạm vi nguồn. Gói này không biết gì về luật: nó đưa phần việc cho một hàm mà app nối vào.

// Loại của một câu tìm, đúng các giá trị cột kind.
const (
	KindQuery    = "query"
	KindBacktest = "backtest"
)

// MaxBacktestDays là số ngày nhiều nhất của một lần thử luật (LLD 09 mục 5).
const MaxBacktestDays = 30

// ErrBadDays là số ngày thử ngoài khoảng cho phép.
var ErrBadDays = errors.New("days must be 1 to " + strconv.Itoa(MaxBacktestDays))

// BacktestFunc chạy một lần thử trên khoảng r, đọc đúng những nguồn sources cho đọc, chia ngày theo loc; job là thứ
// người đặt đưa vào CreateBacktest. Trả bảng kết quả, hay lỗi của kho và *query.LimitError như một câu tìm.
type BacktestFunc func(ctx context.Context, job []byte, r query.TimeRange, sources query.Sources, loc *time.Location) (query.Table, error)

// Backtest là một lần thử người gọi muốn đặt.
type Backtest struct {
	Query    string          // câu của luật đang thử, để hiện lại và ghi kiểm toán
	Rule     string          // mã luật, cho kiểm toán
	Days     int             // 1..MaxBacktestDays ngày, kể cả hôm nay theo múi giờ người đặt
	Job      json.RawMessage // chuyển nguyên cho BacktestFunc
	Warnings []string        // câu nhắc hiện cùng kết quả
}

// params là cột params của một lần thử.
type params struct {
	// Rule là mã luật được thử, để trang của luật không hiện bảng của luật khác cạnh nút bật.
	Rule     string          `json:"rule,omitempty"`
	Job      json.RawMessage `json:"job,omitempty"`
	Warnings []string        `json:"warnings,omitempty"`
	// Lookups là các bảng tra một câu tìm đã đọc; câu như vậy ghi params lúc chạy, cùng câu nhắc của bản đã gắn.
	Lookups []query.TableUse `json:"lookups,omitempty"`
}

// CreateBacktest đặt một lần thử cho by, từ 0 giờ của ngày cách đây Days-1 ngày tới lúc này. Người gọi đã kiểm quyền
// thử luật; quyền đọc sự kiện được tra lại lúc chạy, như mọi câu tìm.
//
// Lỗi: ErrBadDays, ErrQueueFull, hay lỗi của PostgreSQL.
func (s *Service) CreateBacktest(ctx context.Context, by auth.Principal, req Backtest, from Origin) (Search, error) {
	if s.cfg.Backtest == nil {
		return Search{}, errors.New("search: this process runs no backtests")
	}
	if req.Days < 1 || req.Days > MaxBacktestDays {
		return Search{}, ErrBadDays
	}
	now := s.now().Truncate(time.Millisecond)
	loc := localtime.Zone(by.TimeZone)
	y, m, d := now.In(loc).Date()
	out := Search{
		ID: uuid.Must(uuid.NewV7()), State: Queued, Kind: KindBacktest, Query: req.Query, Rule: req.Rule, Warnings: req.Warnings,
		Earliest: time.Date(y, m, d-(req.Days-1), 0, 0, 0, 0, loc), Latest: now,
	}
	raw, err := json.Marshal(params{Rule: req.Rule, Job: req.Job, Warnings: req.Warnings})
	if err != nil {
		return Search{}, fmt.Errorf("encode the backtest: %w", err)
	}
	detail := map[string]string{"kind": KindBacktest, "rule": req.Rule, "days": strconv.Itoa(req.Days)}
	if err := s.enqueue(ctx, by, &out, raw, from, detail); err != nil {
		return Search{}, err
	}
	return out, nil
}

// backtest chạy phần việc của một lần thử đã nhận, trong phạm vi nguồn và múi giờ lúc này của người đặt.
func (s *Service) backtest(ctx context.Context, r running, owner auth.Principal, sources query.Sources, read, total *atomic.Uint64) outcome {
	var p params
	if s.cfg.Backtest == nil || json.Unmarshal(r.params, &p) != nil {
		return outcome{code: CodeInternal, detail: "This version of siem-go cannot run the backtest"}
	}
	qctx, cancel := context.WithTimeout(ctx, s.cfg.Limits.BacktestTimeout)
	defer cancel()
	if s.cfg.Progress != nil {
		qctx = s.cfg.Progress(qctx, func(rows, all uint64) { read.Add(rows); total.Add(all) })
	}
	table, err := s.cfg.Backtest(qctx, p.Job, query.TimeRange{From: r.earliest, To: r.latest}, sources, localtime.Zone(owner.TimeZone))
	return s.outcomeOf(ctx, qctx, r, table, err)
}
