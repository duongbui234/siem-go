package notify

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// mustJSON viết v thành payload như outbox giữ.
func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestCompose: tiêu đề nói mức và chuyện gì, thân nói từ bao giờ và mang mã gửi; tin dài bị cắt thì nói là đã cắt, và payload không đọc được vẫn ra một tin.
func TestCompose(t *testing.T) {
	t.Parallel()
	id, opened := uuid.New(), time.Date(2026, 12, 26, 2, 10, 5, 0, time.UTC)
	issue := func(i Issue) Message { return compose(id, "issue", mustJSON(t, i), opened) }

	m := issue(Issue{Key: "archive-full", Urgent: true, Text: "bản lưu đã chạm trần", Opened: opened, Why: "open"})
	if m.Subject != "[siem-go] GẤP: bản lưu đã chạm trần" {
		t.Errorf("tiêu đề %q", m.Subject)
	}
	for _, part := range []string{"bản lưu đã chạm trần\n", "archive-full, mới mở", "2026-12-26T02:10:05Z", "siemctl issues", id.String()} {
		if !strings.Contains(m.Body, part) {
			t.Errorf("thân thiếu %q:\n%s", part, m.Body)
		}
	}
	if m := issue(Issue{Key: "k", Text: "x", Why: "remind"}); !strings.HasPrefix(m.Subject, "[siem-go] Nhẹ:") || !strings.Contains(m.Body, "24 giờ") {
		t.Errorf("tin nhắc: %+v", m)
	}
	long := issue(Issue{Key: "k", Text: strings.Repeat("ở", 20_000), Why: "open"})
	if len(long.Body) > maxBody || !strings.HasSuffix(long.Body, cutMark) || !utf8.ValidString(long.Body) || utf8.RuneCountInString(long.Subject) != maxSubject {
		t.Errorf("tin dài: thân %d byte, tiêu đề %d ký tự", len(long.Body), utf8.RuneCountInString(long.Subject))
	}
	for _, bad := range []string{`{}`, `[]`, `"x"`} {
		if m := compose(id, "issue", []byte(bad), opened); m.Subject == "" || !strings.Contains(m.Body, id.String()) {
			t.Errorf("payload %s ra %+v", bad, m)
		}
	}
}

// TestCompose_LongEntity: giá trị thực thể do người gửi log đặt. Dài nghìn ký tự thì tiêu đề vẫn còn tên luật và mức, còn thân mang đủ; mức lạ vẫn ra một con số.
func TestCompose_LongEntity(t *testing.T) {
	t.Parallel()
	m := compose(uuid.New(), "alert", mustJSON(t, Alert{ID: "ab", Rule: "Dò mật khẩu SSH", Severity: 9, Fields: []string{"user.name"}, Values: []string{strings.Repeat("a", 1000)}}), time.Now())
	if !strings.HasPrefix(m.Subject, "[siem-go] Cảnh báo mức 9: Dò mật khẩu SSH (aaa") || !strings.HasSuffix(m.Subject, "a…)") {
		t.Errorf("tiêu đề %q", m.Subject)
	}
	if !strings.Contains(m.Body, "Mã gửi: ") {
		t.Errorf("thân %q", m.Body)
	}
	if m := compose(uuid.New(), "alert", []byte(`{"alert_id":"ab","fields":["x"],"values":[]}`), time.Now()); !strings.Contains(m.Subject, "Có chuyện cần xem") {
		t.Errorf("trường và giá trị lệch nhau: %q", m.Subject)
	}
}
