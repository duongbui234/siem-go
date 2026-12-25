//go:build integration

package archive_test

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// held là byte của mọi phiên bản đang nằm trong bucket: thứ mà nhà cho thuê tính tiền.
func (b *bench) held(t *testing.T) int64 {
	t.Helper()
	n := int64(0)
	for _, v := range b.versions(t) {
		n += v.Size
	}
	return n
}

// limit đặt trần rồi khởi động lại jobs, như người vận hành sửa cấu hình.
func (b *bench) limit(t *testing.T, n int64) {
	t.Helper()
	b.max = n
	b.restart(t)
	b.arc.SetMaxRows(10)
}

// TestArchive_StopsAtLimit: chỗ còn lại chỉ đủ hai tệp thì gửi đúng hai tệp rồi dừng, báo sự cố gấp, và các lượt sau không gửi thêm byte nào. Nâng trần
// thì đi tiếp từ đúng chỗ đã dừng, không hở không trùng.
func TestArchive_StopsAtLimit(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.arc.SetMaxRows(10)
	b.fill(t, topicID, 0, span(0, 50))
	now := time.Now().Truncate(time.Millisecond)
	b.verified(t, topicID, 0, 0, 10, now)
	b.report(t)
	one := b.held(t) // một tệp cùng bản kê của nó
	limit := one + 2*(one+1024) + one/2

	later := now.Add(time.Second)
	b.verified(t, topicID, 0, 0, 50, later)
	b.limit(t, limit)
	for lap := range 3 {
		rep, problems := b.report(t)
		if got := b.held(t); got > limit {
			t.Fatalf("lượt %d: bucket có %d byte, quá trần %d", lap, got, limit)
		}
		if n := len(b.files(t)); n != 3 || !rep.Full || !rep.ExportedTo.Equal(now) {
			t.Errorf("lượt %d: %d tệp, báo cáo %+v; muốn 3 tệp, đầy, vẫn chỉ xuất tới %s", lap, n, rep, now)
		}
		// Đang đầy thì lượt nào cũng đếm lại, để thấy ngay khi bucket vừa có chỗ; lượt đầu thì cộng dồn, nên cao hơn thật một chút.
		if got := b.held(t); lap > 0 && rep.Stored != got || rep.Stored < got {
			t.Errorf("lượt %d: báo đã dùng %d byte, bucket có %d", lap, rep.Stored, got)
		}
		if len(problems) != 1 || problems[0].Key != "archive-full" || !problems[0].Urgent {
			t.Errorf("lượt %d: sự cố %+v, muốn một cái gấp", lap, problems)
		}
	}

	b.limit(t, 100*one)
	rep, problems := b.report(t)
	if rep.Full || !rep.ExportedTo.Equal(later) || len(problems) != 0 || rep.Stored < b.held(t) {
		t.Errorf("sau khi nâng trần: %+v, sự cố %v, bucket có %d byte", rep, problems, b.held(t))
	}
	var next int64
	for _, f := range b.files(t) {
		if f.From != next {
			t.Errorf("tệp bắt đầu ở %d, muốn %d", f.From, next)
		}
		next = f.To
	}
	if next != 50 {
		t.Errorf("bản lưu tới %d, muốn 50", next)
	}
}

// TestArchive_LimitCountsLostUploads: kho nhận xong rồi mạng mới đứt, lượt nào cũng vậy. PostgreSQL không biết tệp nào, còn bucket thì mỗi lượt đầy thêm
// một tệp không xoá được. Vẫn không bao giờ quá trần, kể cả khi jobs không khởi động lại giữa các lượt.
func TestArchive_LimitCountsLostUploads(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.fill(t, topicID, 0, span(0, 10))
	b.verified(t, topicID, 0, 0, 10, time.Now())
	cut := errors.New("mạng đứt")
	b.store.after = func(op, key string) error {
		if op == "put" && !strings.HasSuffix(key, ".json") {
			return cut
		}
		return nil
	}
	if _, err := b.pass(t); !errors.Is(err, cut) {
		t.Fatalf("lượt đầu: %v, muốn lỗi mạng", err)
	}
	one := b.held(t)
	limit := 4*one + one/2
	b.limit(t, limit)
	full := false
	for lap := 0; lap < 8 && !full; lap++ {
		out, err := b.pass(t)
		full = err == nil && len(out.Problems) == 1 && out.Problems[0].Key == "archive-full"
		if err != nil && !errors.Is(err, cut) {
			t.Fatalf("lượt %d: %v", lap, err)
		}
		if got := b.held(t); got > limit {
			t.Fatalf("lượt %d: bucket có %d byte, quá trần %d", lap, got, limit)
		}
	}
	if !full || b.held(t) < 2*one {
		t.Errorf("sau tám lượt: đầy = %v, bucket có %d byte; muốn đã gửi vài tệp hỏng rồi tự dừng", full, b.held(t))
	}
	if n := len(b.files(t)); n != 0 {
		t.Errorf("%d tệp được ghi nhận, muốn 0", n)
	}
}

// blind là kho không cho liệt kê cả bucket; mọi việc khác vẫn chạy, kể cả liệt kê một phần của nó.
type blind struct{ archive.Store }

// Versions cài archive.Store.
func (b blind) Versions(ctx context.Context, prefix string) iter.Seq2[s3x.Version, error] {
	if prefix != "" {
		return b.Store.Versions(ctx, prefix)
	}
	return func(yield func(s3x.Version, error) bool) { yield(s3x.Version{}, errDead) }
}

// TestArchive_LimitUnknownUsage: không đếm được bucket thì không biết đã dùng bao nhiêu, và khi đó không gửi gì. Không đặt trần thì vẫn gửi như thường:
// bản cài không cần trần không phải trả giá cho nó.
func TestArchive_LimitUnknownUsage(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.fill(t, topicID, 0, span(0, 10))
	b.verified(t, topicID, 0, 0, 10, time.Now())
	b.max = 1 << 40
	b.withStore(t, blind{b.store})
	if _, err := b.pass(t); !errors.Is(err, errDead) {
		t.Errorf("lượt xuất: %v, muốn lỗi của lần đếm", err)
	}
	if n := len(b.versions(t)); n != 0 {
		t.Errorf("đã gửi %d thứ khi chưa biết còn bao nhiêu chỗ", n)
	}
	b.max = 0
	b.withStore(t, blind{b.store})
	if rep, _ := b.report(t); rep.Files != 1 {
		t.Errorf("không đặt trần: %+v, muốn một tệp", rep)
	}
}
