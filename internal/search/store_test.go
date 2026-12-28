package search_test

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/search"
)

// PostgreSQL không trả lời vòng nhận câu: mỗi lần là WARN, quá năm phút là đúng một ERROR, trả lời lại là một INFO
// (quy-tac-code mục 4). Không có chúng thì một kho chết cả giờ chỉ là một dòng WARN mỗi giây, không ai được báo.
// Đồng hồ giả của synctest để bài không phải chờ năm phút thật.
func TestRun_StoreOutageIsLoggedOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		s := search.NewForLogs(slog.New(slog.NewTextHandler(&out, nil)))
		refused := error(syscall.ECONNREFUSED)
		for i, step := range []struct {
			after time.Duration
			err   error
			level string // rỗng: không được ghi gì
		}{
			{0, refused, "WARN"},
			{6 * time.Minute, refused, "ERROR"},
			{time.Second, refused, "WARN"},
			{time.Second, nil, "INFO"},
			{time.Second, nil, ""},
		} {
			time.Sleep(step.after)
			out.Reset()
			search.Stored(t.Context(), s, step.err)
			line := out.String()
			if step.level == "" && line != "" || step.level != "" && !strings.Contains(line, "level="+step.level) {
				t.Errorf("bước %d: log %q, muốn mức %q", i, line, step.level)
			}
		}
	})
}

// Lỗi không tự hết khi lượt dọn chạy (thiếu quyền, lược đồ lệch) là ERROR ngay, còn kho tạm không trả lời là WARN.
func TestTidy_FailureLevel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		err   error
		level string
	}{
		{"kho tạm không trả lời", syscall.ECONNREFUSED, "WARN"},
		{"lỗi không nhận ra", errors.New("permission denied for table searches"), "ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			search.TidyFailed(t.Context(), search.NewForLogs(slog.New(slog.NewTextHandler(&out, nil))), tc.err)
			if line := out.String(); !strings.Contains(line, "level="+tc.level) {
				t.Errorf("log %q, muốn mức %s", line, tc.level)
			}
		})
	}
}
