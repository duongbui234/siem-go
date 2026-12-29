package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/audit"
)

// rows là nơi ghi giả của Folder: giữ lại mọi dòng được ghi. Dùng đồng thời được.
type rows struct {
	mu   sync.Mutex
	got  []audit.Entry
	fail error // khác nil: lần ghi nào cũng lỗi này
	hang bool  // true: lần ghi chờ tới khi ctx hết hạn, như PostgreSQL không trả lời
}

// write cài hàm ghi mà NewFolder đòi.
func (r *rows) write(ctx context.Context, e audit.Entry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	if r.fail != nil {
		return r.fail
	}
	r.got = append(r.got, e)
	return nil
}

// all trả bản sao các dòng đã ghi.
func (r *rows) all() []audit.Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]audit.Entry(nil), r.got...)
}

// setFail bật hay tắt lỗi ghi.
func (r *rows) setFail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail = err
}

// count trả số lần bị từ chối mà một dòng đại diện: dòng tổng mang số của nó trong detail, dòng thường là một.
func count(t *testing.T, e audit.Entry) int {
	t.Helper()
	if e.Detail == nil {
		return 1
	}
	text, err := json.Marshal(e.Detail)
	if err != nil {
		t.Fatalf("Marshal detail: %v", err)
	}
	var d struct {
		Count int       `json:"count"`
		Since time.Time `json:"since"`
	}
	if err := json.Unmarshal(text, &d); err != nil || d.Count < 1 || d.Since.IsZero() {
		t.Fatalf("detail của dòng tổng = %s (%v), muốn có count và since", text, err)
	}
	return d.Count
}

// total cộng số lần của mọi dòng.
func total(t *testing.T, got []audit.Entry) int {
	t.Helper()
	n := 0
	for _, e := range got {
		n += count(t, e)
	}
	return n
}

// refusal là một lần đăng nhập bị từ chối của actor từ địa chỉ ip.
func refusal(actor, ip string) audit.Entry {
	return audit.Entry{Actor: actor, Action: "auth.login", Object: actor, ClientIP: netip.MustParseAddr(ip)}
}

// startFolder chạy một Folder trong bong bóng synctest và trả hàm dừng: huỷ ctx rồi chờ Run về.
func startFolder(t *testing.T, sink *rows) (*audit.Folder, func()) {
	t.Helper()
	f := audit.NewFolder(sink.write, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.Run(ctx)
	}()
	return f, func() {
		cancel()
		<-done
	}
}

// nextWindow cho thời gian giả trôi hết một cửa sổ và chờ Run ghi xong.
func nextWindow() {
	time.Sleep(audit.FoldWindow)
	synctest.Wait()
}

// TestAudit_FailuresFolded: mỗi cặp (tên, địa chỉ) có 5 dòng riêng rồi một dòng tổng; cả cửa sổ tối đa 200 dòng cộng
// một dòng chung; tổng số lần thì không mất (T-50).
func TestAudit_FailuresFolded(t *testing.T) {
	cases := []struct {
		name      string
		refusals  []audit.Entry
		now       int // số dòng ghi ngay
		atClose   int // số dòng sau khi cửa sổ đóng
		summaries map[string]int
	}{
		{
			name:     "một cặp, dưới trần",
			refusals: many(3, func(int) audit.Entry { return refusal("truc-1", "10.0.0.1") }),
			now:      3, atClose: 3,
		},
		{
			name:     "một cặp, quá 5",
			refusals: many(12, func(int) audit.Entry { return refusal("truc-1", "10.0.0.1") }),
			now:      5, atClose: 6, summaries: map[string]int{"truc-1": 7},
		},
		{
			name:     "IPv6 cùng /64 là một địa chỉ",
			refusals: many(8, func(i int) audit.Entry { return refusal("truc-1", fmt.Sprintf("2001:db8::%x", i+1)) }),
			now:      5, atClose: 6, summaries: map[string]int{"truc-1": 3},
		},
		{
			name:     "mười nghìn lần từ rất nhiều cặp",
			refusals: many(10000, func(i int) audit.Entry { return refusal("unknown", fmt.Sprintf("10.%d.%d.1", i/250, i%250)) }),
			now:      200, atClose: 201, summaries: map[string]int{"api:overflow": 9800},
		},
		{
			name: "hết dòng khi cặp đang chờ dòng tổng",
			refusals: append(many(7, func(int) audit.Entry { return refusal("truc-1", "10.0.0.1") }),
				many(400, func(i int) audit.Entry { return refusal("unknown", fmt.Sprintf("10.%d.%d.2", i/250, i%250)) })...),
			// 5 dòng riêng + 1 chỗ giữ cho tổng của truc-1 + 194 dòng của người khác = 200.
			now: 199, atClose: 201, summaries: map[string]int{"truc-1": 2, "api:overflow": 206},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sink := &rows{}
				f, stop := startFolder(t, sink)
				defer stop()

				for _, e := range tc.refusals {
					f.Denied(t.Context(), e.Actor, e)
				}
				if got := len(sink.all()); got != tc.now {
					t.Fatalf("ghi ngay %d dòng, muốn %d", got, tc.now)
				}
				nextWindow()
				got := sink.all()
				if len(got) != tc.atClose {
					t.Fatalf("sau khi đóng cửa sổ có %d dòng, muốn %d", len(got), tc.atClose)
				}
				if n := total(t, got); n != len(tc.refusals) {
					t.Errorf("tổng số lần = %d, muốn %d", n, len(tc.refusals))
				}
				sums := map[string]int{}
				for _, e := range got {
					if e.Result != audit.Denied {
						t.Fatalf("dòng %+v không phải denied", e)
					}
					if e.Detail != nil {
						sums[e.Actor] = count(t, e)
					}
				}
				if fmt.Sprint(sums) != fmt.Sprint(tc.summaries) && len(sums)+len(tc.summaries) > 0 {
					t.Errorf("dòng tổng = %v, muốn %v", sums, tc.summaries)
				}

				// Cửa sổ mới bắt đầu lại từ đầu.
				f.Denied(t.Context(), "truc-1", refusal("truc-1", "10.0.0.1"))
				if n := len(sink.all()); n != tc.atClose+1 {
					t.Errorf("cửa sổ mới: %d dòng, muốn %d", n, tc.atClose+1)
				}
			})
		})
	}
}

// TestFolder_KeySeparatesAndIsNeverWritten: tên đã gõ tách các cặp dù dòng chỉ ghi "unknown", và nó không lộ ra dòng
// nào.
func TestFolder_KeySeparatesAndIsNeverWritten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &rows{}
		f, stop := startFolder(t, sink)
		defer stop()
		for _, typed := range []string{"mat khau go nham", "ten khac"} {
			for range 5 {
				f.Denied(t.Context(), typed, refusal("unknown", "10.0.0.1"))
			}
		}
		got := sink.all()
		if len(got) != 10 {
			t.Fatalf("%d dòng, muốn 10: mỗi tên đã gõ có 5 dòng riêng", len(got))
		}
		text := fmt.Sprintf("%+v", got)
		for _, typed := range []string{"mat khau", "ten khac"} {
			if strings.Contains(text, typed) {
				t.Errorf("chữ người gõ %q lọt vào dòng kiểm toán", typed)
			}
		}
	})
}

// TestFolder_Shutdown: huỷ ctx của Run thì phần đang cộng dồn được ghi nốt.
func TestFolder_Shutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &rows{}
		f, stop := startFolder(t, sink)
		for range 9 {
			f.Denied(t.Context(), "truc-1", refusal("truc-1", "10.0.0.1"))
		}
		stop()
		if got := sink.all(); len(got) != 6 || total(t, got) != 9 {
			t.Errorf("%d dòng, %d lần; muốn 6 dòng, 9 lần", len(got), total(t, got))
		}
	})
}

// TestFolder_ShutdownBounded: PostgreSQL không trả lời lúc tắt thì Run vẫn về sau đúng một hạn ghi, không phải một
// hạn cho mỗi cặp.
func TestFolder_ShutdownBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &rows{}
		f, stop := startFolder(t, sink)
		for _, who := range []string{"a", "b", "c", "d"} {
			for range 9 {
				f.Denied(t.Context(), who, refusal(who, "10.0.0.1"))
			}
		}
		sink.mu.Lock()
		sink.hang = true
		sink.mu.Unlock()
		start := time.Now()
		stop()
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("tắt mất %v, muốn tối đa 5s", took)
		}
	})
}

// TestFolder_WriteFailureIsNotLost: ghi hỏng thì số lần vào dòng chung của cửa sổ kế.
func TestFolder_WriteFailureIsNotLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &rows{}
		f, stop := startFolder(t, sink)
		defer stop()
		sink.setFail(errors.New("kho đang chết"))
		for range 8 {
			f.Denied(t.Context(), "truc-1", refusal("truc-1", "10.0.0.1"))
		}
		nextWindow() // dòng tổng của cặp và dòng chung cũng ghi hỏng
		sink.setFail(nil)
		nextWindow()
		if got := sink.all(); len(got) != 1 || got[0].Actor != "api:overflow" || total(t, got) != 8 {
			t.Errorf("dòng = %+v, muốn một dòng chung mang 8 lần", got)
		}
	})
}

// TestFolder_CallerGone: người gọi đóng kết nối ngay sau khi sai không được làm mất dòng kiểm toán của họ.
func TestFolder_CallerGone(t *testing.T) {
	var live error
	f := audit.NewFolder(func(ctx context.Context, _ audit.Entry) error {
		live = ctx.Err()
		return nil
	}, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f.Denied(ctx, "truc-1", refusal("truc-1", "10.0.0.1"))
	if live != nil {
		t.Errorf("ctx của lần ghi = %v, muốn còn sống", live)
	}
}

// many trả n lần bị từ chối do one dựng.
func many(n int, one func(i int) audit.Entry) []audit.Entry {
	out := make([]audit.Entry, n)
	for i := range out {
		out[i] = one(i)
	}
	return out
}

// Chỉ dòng tổng của Folder mới đại diện nhiều lần: "count" trong chi tiết của một việc khác là chuyện của việc đó.
func TestRow_Folded(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		result audit.Result
		detail string
		want   int64
	}{
		{"dòng tổng", audit.Denied, `{"count":40,"since":"2026-12-29T08:50:00Z"}`, 40},
		{"một lần", audit.Denied, `{}`, 0},
		{"việc khác có count", audit.OK, `{"count":7,"since":"2026-12-29T08:50:00Z"}`, 0},
		{"count không có đầu cửa sổ", audit.Denied, `{"count":7}`, 0},
	} {
		if got := (audit.Row{Result: tt.result, Detail: tt.detail}).Folded(); got != tt.want {
			t.Errorf("%s: Folded = %d, muốn %d", tt.name, got, tt.want)
		}
	}
}
