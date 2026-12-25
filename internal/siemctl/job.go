package siemctl

import (
	"fmt"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
)

// describeJob nói một câu về lần chạy gần nhất của một việc nền. Status zero là việc chưa bản jobs nào
// đăng ký.
func describeJob(s lease.Status) string {
	var b strings.Builder
	switch {
	case s.LastOK.IsZero():
		b.WriteString("chưa chạy lần nào")
	case len(s.Problems) == 0:
		fmt.Fprintf(&b, "lần cuối %s, không thấy sự cố", s.LastOK.UTC().Format(time.RFC3339))
	default:
		fmt.Fprintf(&b, "lần cuối %s, thấy %d sự cố", s.LastOK.UTC().Format(time.RFC3339), len(s.Problems))
	}
	if s.LastError != "" {
		fmt.Fprintf(&b, "; lần chạy sau đó lỗi: %s", s.LastError)
	}
	return b.String()
}
