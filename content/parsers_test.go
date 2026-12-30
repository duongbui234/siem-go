package content_test

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/loggen"
	"github.com/duongbui234/siem-go/internal/normalize"
)

// TestShippedSSHD_ReadsLoggen_TD39: chính bộ sinh log đã làm nguồn gia-lap báo 49,9% dòng hỏng (TD-39). Mọi dòng nó
// sinh đều đọc được bằng sshd và linux-auth đi kèm, nên không sự kiện nào mang parse_error; dòng đăng nhập vẫn là 3002,
// dòng còn lại là lớp 0 (ADR-0050). Bài đi qua đúng đường của normalizer (TrialShipped) vì parse_error do đường đó ghi.
// Nằm ở gói content vì nó nói một tính chất của nội dung đi kèm, và gói normalize không được import loggen (F-01).
func TestShippedSSHD_ReadsLoggen_TD39(t *testing.T) {
	t.Parallel()
	const lines = 2000
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	rng := rand.New(rand.NewPCG(39, 50)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
	var encoder loggen.RFC5424
	raw := make([][]byte, lines)
	for i := range raw {
		raw[i] = encoder.Encode(nil, loggen.SSHD{}.Next(now.Add(-time.Duration(i)*time.Second), rng))
	}
	for _, parser := range []string{"sshd", "linux-auth"} {
		tried, err := normalize.TrialShipped(t.Context(), parser, "bastion", time.UTC, now, raw)
		if err != nil {
			t.Fatalf("parser %s: %v", parser, err)
		}
		classes := map[uint32]int{}
		for i, line := range tried {
			ev := line.Event
			if ev == nil || ev.GetParseError() != "" {
				t.Fatalf("%s: dòng %d của loggen: parse_error %q: %s", parser, i, ev.GetParseError(), raw[i])
			}
			classes[ev.GetClassUid()]++
		}
		// Khoảng một nửa số dòng của bộ sinh là đăng nhập (40% Accepted, 10% Failed). Thiếu một trong hai nhóm thì bài
		// này không còn kiểm được gì.
		if classes[3002] < lines/4 || classes[0] < lines/4 || classes[3002]+classes[0] != lines {
			t.Errorf("%s: số dòng theo lớp = %v", parser, classes)
		}
	}
}
