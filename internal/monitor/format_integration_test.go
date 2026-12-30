//go:build integration

package monitor_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
)

// Seam: việc format-check trong vòng việc nền thật, trên PostgreSQL thật, đăng nhập bằng siem_app. Kho đếm là bản giả, nên
// đồng hồ và số đếm do bài đặt; câu đếm thật trên ClickHouse thử ở internal/storage.

// formatBench là bench cùng một kho giả và một nguồn "web" có trường cốt lõi src_endpoint.ip.
type formatBench struct {
	*bench
	now     time.Time
	changed time.Time // từ khoảng này nguồn mất trường; zero là chưa đổi
	fixed   time.Time // từ khoảng này nguồn gửi lại đúng
	store   error
	rules   error
	sources []monitor.FormatSource
	job     lease.Job
}

// newFormatBench dựng bench với đồng hồ của kho ở 08:01 một ngày cố định.
func newFormatBench(t *testing.T) *formatBench {
	t.Helper()
	f := &formatBench{
		bench:   newBench(t),
		now:     time.Date(2026, 12, 30, 8, 1, 0, 0, time.UTC),
		sources: []monitor.FormatSource{{ID: "web", Parser: "nginx", Mark: "nginx@1", Core: []string{"src_endpoint.ip"}}},
	}
	f.job = monitor.FormatJob(monitor.FormatConfig{
		DB:  f.app,
		Now: func(context.Context) (time.Time, error) { return f.now, f.store },
		Count: func(_ context.Context, from, to time.Time, core []string, skew time.Duration) ([]monitor.FormatCount, error) {
			if f.store != nil || to.Sub(from) != 5*time.Minute || skew != monitor.FormatSkew {
				return nil, cmpErr(f.store, "khoảng hay độ lệch lạ")
			}
			has := uint64(1000)
			if !f.changed.IsZero() && !from.Before(f.changed) && (f.fixed.IsZero() || from.Before(f.fixed)) {
				has = 0
			}
			row := monitor.FormatCount{Source: "web", Events: 1000, Expected: 1000, Classified: 1000, Shapes: []monitor.KeyShape{{Keys: []int64{7}, Events: 1000}}}
			for range core {
				row.Core = append(row.Core, has)
			}
			return []monitor.FormatCount{row}, nil
		},
		Sources: func(context.Context) ([]monitor.FormatSource, error) { return f.sources, nil },
		Uses: func(_ context.Context, fields []string) (monitor.FormatUses, error) {
			if !slices.Equal(fields, []string{"src_endpoint.ip"}) {
				return monitor.FormatUses{}, errors.New("hỏi sai trường")
			}
			return monitor.FormatUses{Rules: []string{"do-quet-web"}, Pages: []string{"may-chu-web"}}, f.rules
		},
	})
	return f
}

// cmpErr trả err, hay một lỗi mang text khi err là nil.
func cmpErr(err error, text string) error {
	if err != nil {
		return err
	}
	return errors.New(text)
}

// step đẩy đồng hồ của kho đi by, chạy một lượt, rồi so khoá các sự cố.
func (f *formatBench) step(t *testing.T, what string, by time.Duration, list ...string) {
	t.Helper()
	f.now = f.now.Add(by)
	keys, err := f.run(t, f.job)
	if (err != nil) != (f.store != nil) {
		t.Fatalf("%s: %v", what, err)
	}
	want(t, what, keys, list...)
}

// number trả số mà câu sql cho ra.
func (f *formatBench) number(t *testing.T, sql string) (n int) {
	t.Helper()
	if err := f.admin.QueryRow(t.Context(), sql).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// text trả câu báo của sự cố đầu tiên mà lượt gần nhất thấy.
func (f *formatBench) text(t *testing.T) string {
	t.Helper()
	s, err := lease.ReadStatus(t.Context(), f.admin, monitor.FormatJobName)
	if err != nil || len(s.Problems) == 0 {
		t.Fatalf("không có sự cố nào: %v", err)
	}
	return s.Problems[0].Text
}

// drift đưa nguồn qua một giờ tốt làm mốc rồi để nó mất trường, tới khi sự cố mở.
func (f *formatBench) drift(t *testing.T) {
	t.Helper()
	f.step(t, "giờ đầu", 0)
	f.step(t, "giờ thứ hai, có mốc", time.Hour)
	f.changed = f.now.Add(-time.Minute)
	f.step(t, "đổi được 30 phút: còn đúng 50%", 30*time.Minute)
	f.step(t, "đổi được 40 phút", 10*time.Minute, "format-drift:web")
}

// Một lần đổi là một sự cố: mở khi trường cốt lõi tụt, đứng yên qua kho lỗi và qua những lượt sau, đóng khi số thật sự về.
// Đếm lại không cộng đôi.
func TestFormatJob_OneIssue_INV06(t *testing.T) {
	t.Parallel()
	f := newFormatBench(t)
	f.drift(t)
	for _, want := range []string{"src_endpoint.ip còn 33% (trước 100%)", "luật do-quet-web", "trang may-chu-web", "siemctl source accept-format web"} {
		if !strings.Contains(f.text(t), want) {
			t.Errorf("câu báo thiếu %q: %s", want, f.text(t))
		}
	}
	// Mất báo cáo của lượt trước (ghi số đếm xong mà chết trước khi ghi mốc) thì lượt sau đếm lại cả giờ: ghi đè, không cộng.
	const counts = "SELECT count(*) * 1000000 + sum(events) FROM siem.source_format_stats"
	before := f.number(t, counts)
	if _, err := f.admin.Exec(t.Context(), "UPDATE siem.job_state SET detail = detail - 'report' WHERE job = $1", monitor.FormatJobName); err != nil {
		t.Fatal(err)
	}
	f.step(t, "đếm lại giờ vừa qua", 0, "format-drift:web")
	if got := f.number(t, counts); got != before {
		t.Errorf("đếm lại mà số khoảng và số dòng đổi: %d thành %d", before, got)
	}
	if n := f.number(t, "SELECT count(*) FROM siem.source_format_stats WHERE suspect"); n < 12 {
		t.Errorf("giờ lúc đổi phải bị để ra khỏi mốc, mới đánh dấu %d khoảng", n)
	}

	f.store = errors.New("kho không trả lời")
	f.step(t, "kho lỗi", time.Hour, "format-drift:web")
	f.store = nil
	f.rules = errors.New("bảng luật hỏng")
	f.step(t, "kho sống lại", 0, "format-drift:web")
	if !strings.Contains(f.text(t), "Không đọc được danh sách luật") {
		t.Errorf("câu báo khi không đọc được luật: %s", f.text(t))
	}
	f.rules = nil

	f.fixed = f.now.Add(-time.Minute)
	f.step(t, "sửa được 30 phút: mới về một nửa", 30*time.Minute, "format-drift:web")
	f.step(t, "sửa được một giờ", 30*time.Minute)
	f.step(t, "vẫn đúng", time.Hour)
}

// accept-format nhận định dạng hiện tại làm định dạng mới: sự cố đóng ở lượt sau và không mở lại.
func TestFormatJob_Accept(t *testing.T) {
	t.Parallel()
	f := newFormatBench(t)
	f.drift(t)
	forgot := false
	err := pgx.BeginFunc(t.Context(), f.admin, func(tx pgx.Tx) (err error) {
		forgot, err = monitor.AcceptFormat(t.Context(), tx, "web")
		return err
	})
	if err != nil || !forgot {
		t.Fatalf("AcceptFormat = %v, %v", forgot, err)
	}
	f.step(t, "vừa chấp nhận", 5*time.Minute)
	f.step(t, "định dạng mới thành mốc", time.Hour)
	got, err := monitor.ReadFormats(t.Context(), f.api)
	if err != nil {
		t.Fatalf("siem_api đọc trạng thái: %v", err)
	}
	if got["web"].Label != "ổn" {
		t.Errorf("trạng thái = %q", got["web"].Label)
	}
}

// Sửa parser khi nguồn đang đổi: mốc đóng băng ở lại, nên chỉ đóng khi số về. Nguồn bỏ đi thì sự cố đóng và số đếm bị quên.
// Sửa parser khi không đang đổi thì mốc dựng lại từ đầu.
func TestFormatJob_ParserAndSourceChanges(t *testing.T) {
	t.Parallel()
	f := newFormatBench(t)
	f.drift(t)
	f.sources[0].Mark = "nginx@2"
	f.step(t, "parser mới chưa sửa được gì", 5*time.Minute, "format-drift:web")

	f.fixed = f.now.Add(-time.Minute)
	f.step(t, "parser mới đọc đúng", time.Hour)
	before := f.number(t, "SELECT count(*) FROM siem.source_format_stats")
	f.sources[0].Mark = "nginx@3"
	f.step(t, "đổi parser khi đang ổn", 5*time.Minute)
	if after := f.number(t, "SELECT count(*) FROM siem.source_format_stats"); after != 1 || before < 12 {
		t.Errorf("đổi parser khi đang ổn: %d khoảng thành %d, muốn chỉ còn khoảng vừa đếm", before, after)
	}

	f.sources = nil
	f.step(t, "nguồn bỏ đi", 5*time.Minute)
	for _, table := range []string{"source_format_state", "source_format_stats", "source_format_keys"} {
		if n := f.number(t, "SELECT count(*) FROM siem."+table); n != 0 {
			t.Errorf("%s còn %d dòng của nguồn đã bỏ", table, n)
		}
	}
}
