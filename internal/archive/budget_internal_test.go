package archive

import (
	"context"
	"errors"
	"iter"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// listed là một kho chỉ biết liệt kê: mỗi phần tử của sizes là một phiên bản, err khác nil thì danh sách đứt sau chúng.
type listed struct {
	Store
	sizes []int64
	err   error
	calls int
}

// Versions cài Store và đếm số lần được hỏi.
func (l *listed) Versions(context.Context, string) iter.Seq2[s3x.Version, error] {
	l.calls++
	return func(yield func(s3x.Version, error) bool) {
		for _, n := range l.sizes {
			if !yield(s3x.Version{Size: n}, nil) {
				return
			}
		}
		if l.err != nil {
			yield(s3x.Version{}, l.err)
		}
	}
}

// TestBudget_Take: vừa khít trần thì được, thêm một byte thì không, và lần bị từ chối không trừ gì. Không đặt trần thì cỡ nào cũng được.
func TestBudget_Take(t *testing.T) {
	t.Parallel()
	b := budget{max: 100, used: 40}
	if _, ok := errors.AsType[*fullError](b.take(61)); !ok || b.used != 40 {
		t.Errorf("xin 61 khi còn 60: chưa bị từ chối, hay đã trừ (used = %d)", b.used)
	}
	if err := b.take(60); err != nil || b.used != 100 {
		t.Errorf("xin đúng 60 còn lại: %v, used = %d", err, b.used)
	}
	if err := (&budget{}).take(1 << 50); err != nil {
		t.Errorf("không đặt trần mà bị từ chối: %v", err)
	}
}

// TestBudget_Refresh: liệt kê lần đầu, khi không tin được phần cộng dồn, và khi lần đếm trước đã 24 giờ; còn lại thì không hỏi kho. Danh sách
// đứt giữa chừng là lỗi, và phần đã đếm trước đó không bị thay bằng một con số thiếu.
func TestBudget_Refresh(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		kho := &listed{sizes: []int64{10, 20, 0}}
		b := budget{store: kho, max: 100}
		step := func(name string, trusted bool, wantUsed int64, wantCalls int) {
			t.Helper()
			if err := b.refresh(t.Context(), trusted); err != nil || b.used != wantUsed || kho.calls != wantCalls {
				t.Errorf("%s: %v, used = %d, hỏi kho %d lần; muốn %d và %d", name, err, b.used, kho.calls, wantUsed, wantCalls)
			}
		}
		step("lần đầu, dù được bảo là tin được", true, 30, 1)
		if err := b.take(5); err != nil {
			t.Fatal(err)
		}
		step("lượt trước tốt", true, 35, 1)
		step("không tin được", false, 30, 2)
		kho.sizes = []int64{7}
		time.Sleep(recountEvery - time.Second)
		step("chưa đủ một ngày", true, 30, 2)
		time.Sleep(time.Second)
		step("đủ một ngày", true, 7, 3)

		kho.err = errors.New("đứt")
		if err := b.refresh(t.Context(), false); !errors.Is(err, kho.err) || b.used != 7 {
			t.Errorf("danh sách đứt: %v, used = %d; muốn lỗi và vẫn là 7", err, b.used)
		}
		off := &listed{}
		if err := (&budget{store: off}).refresh(t.Context(), false); err != nil || off.calls != 0 {
			t.Errorf("không đặt trần: %v, hỏi kho %d lần; muốn không hỏi", err, off.calls)
		}
	})
}
