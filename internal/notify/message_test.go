package notify

import (
	"encoding/json"
	"regexp"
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
	issue := func(i Issue) Message { return compose(id, "issue", mustJSON(t, i), opened, wireClock) }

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
	// Chuyện xảy ra một lần (đăng nhập khẩn cấp, T-62) không nằm trong danh sách sự cố, nên tin không được bảo người đọc
	// tìm nó ở đó.
	event := issue(Issue{Key: "emergency-login:khan-cap", Urgent: true, Text: "tài khoản khẩn cấp khan-cap vừa đăng nhập", Opened: opened, Why: WhyEvent})
	if !strings.HasPrefix(event.Subject, "[siem-go] GẤP:") || !strings.Contains(event.Body, "siemctl audit list") ||
		!strings.Contains(event.Body, "2026-12-26T02:10:05Z") || strings.Contains(event.Body, "siemctl issues") {
		t.Errorf("tin một lần: %q\n%s", event.Subject, event.Body)
	}
	// Mỗi chuyện có lời khuyên của nó: khoá tài khoản không giúp gì khi nhật ký bị che (T-66).
	if m := issue(Issue{Key: KeyAuditRestored, Urgent: true, Text: "x", Opened: opened, Why: WhyEvent}); !strings.Contains(m.Body, "siemctl audit verify") || strings.Contains(m.Body, "user disable") {
		t.Errorf("tin khai khôi phục:\n%s", m.Body)
	}
	long := issue(Issue{Key: "k", Text: strings.Repeat("ở", 20_000), Why: "open"})
	if len(long.Body) > maxBody || !strings.HasSuffix(long.Body, cutMark) || !utf8.ValidString(long.Body) || utf8.RuneCountInString(long.Subject) != maxSubject {
		t.Errorf("tin dài: thân %d byte, tiêu đề %d ký tự", len(long.Body), utf8.RuneCountInString(long.Subject))
	}
	for _, bad := range []string{`{}`, `[]`, `"x"`} {
		if m := compose(id, "issue", []byte(bad), opened, wireClock); m.Subject == "" || !strings.Contains(m.Body, id.String()) {
			t.Errorf("payload %s ra %+v", bad, m)
		}
	}
}

// TestCompose_LongEntity: giá trị thực thể do người gửi log đặt. Dài nghìn ký tự thì tiêu đề vẫn còn tên luật và mức, còn thân mang đủ; mức lạ vẫn ra một con số.
func TestCompose_LongEntity(t *testing.T) {
	t.Parallel()
	m := compose(uuid.New(), "alert", mustJSON(t, Alert{ID: "ab", Rule: "Dò mật khẩu SSH", Severity: 9, Fields: []string{"user.name"}, Values: []string{strings.Repeat("a", 1000)}}), time.Now(), wireClock)
	if !strings.HasPrefix(m.Subject, "[siem-go] Cảnh báo mức 9: Dò mật khẩu SSH (aaa") || !strings.HasSuffix(m.Subject, "a…)") {
		t.Errorf("tiêu đề %q", m.Subject)
	}
	if !strings.Contains(m.Body, "Mã gửi: ") {
		t.Errorf("thân %q", m.Body)
	}
	if m := compose(uuid.New(), "alert", []byte(`{"alert_id":"ab","fields":["x"],"values":[]}`), time.Now(), wireClock); !strings.Contains(m.Subject, "Có chuyện cần xem") {
		t.Errorf("trường và giá trị lệch nhau: %q", m.Subject)
	}
}

// TestCompose_Returned: tin "quay về mới" nói ngay ở tiêu đề và đầu thân nguồn nào vừa thêm, ai đã nhận (ADR-0047).
func TestCompose_Returned(t *testing.T) {
	t.Parallel()
	m := compose(uuid.New(), "alert", mustJSON(t, Alert{
		ID: "ab", Rule: "Dò mật khẩu SSH", Severity: 4, Fields: []string{"src_endpoint.ip"}, Values: []string{"45.9.1.2"},
		Sources: []string{"bastion", "web"}, Added: []string{"web"}, AcknowledgedBy: "truc-1",
	}), time.Now(), wireClock)
	if m.Subject != "[siem-go] Cảnh báo CAO quay về mới: Dò mật khẩu SSH (45.9.1.2)" {
		t.Errorf("tiêu đề %q", m.Subject)
	}
	if want := "Dò mật khẩu SSH\n\nThêm nguồn web, trước đó truc-1 đã nhận.\nMức: CAO\n"; !strings.HasPrefix(m.Body, want) {
		t.Errorf("thân %q", m.Body)
	}
}

// webhookBodies dựng thân webhook của một sự cố, một cảnh báo và một tin gom, đúng như pick làm cho kênh webhook.
// Mọi giá trị cố định, nên byte ra cũng cố định.
func webhookBodies(t *testing.T) []string {
	t.Helper()
	clk := clockFor(Webhook, "Asia/Ho_Chi_Minh") // bản cài đã khai múi giờ: webhook vẫn không được đổi
	at := time.Date(2026, 12, 28, 2, 6, 0, 0, time.UTC)
	issue := Issue{
		Key: "source-silent:bastion", Urgent: true, Why: "open", Opened: at,
		Text: "nguồn bastion im từ 2026-12-28T02:06:00Z, quá ngưỡng 1h của nó",
	}
	alert := Alert{
		ID: "ab12", RuleID: "do-mat-khau", Rule: "Dò mật khẩu SSH", Severity: 4,
		Fields: []string{"src_endpoint.ip"}, Values: []string{"45.9.1.2"}, Events: 12,
		First: at, Last: at.Add(time.Minute), Sources: []string{"bastion"},
	}
	messages := []Message{
		compose(uuid.MustParse("01a2b000-0000-7000-8000-000000000001"), "issue", mustJSON(t, issue), at, clk),
		compose(uuid.MustParse("01a2b000-0000-7000-8000-000000000002"), "alert", mustJSON(t, alert), at.Add(time.Minute), clk),
	}
	messages = append(messages, digest(messages, clk))
	var out []string
	for _, m := range messages {
		_, body := webhookRequest("", "", "https://vi-du.test/hook khoa-ky-cho-bai-thu", m)
		out = append(out, string(mustJSON(t, body)))
	}
	return out
}

// TestWebhook_BodyUnchanged: thân webhook không đổi một byte khi giờ của thư và tin chuyển sang múi giờ của bản cài
// (ADR-0048). Chuỗi mong muốn chép từ bản trước đổi: máy đọc webhook đang tin vào đúng những byte này.
func TestWebhook_BodyUnchanged(t *testing.T) {
	t.Parallel()
	want := []string{
		`{"version":1,"id":"01a2b000-0000-7000-8000-000000000001","kind":"issue","at":"2026-12-28T02:06:00Z","subject":"[siem-go] GẤP: nguồn bastion im từ 2026-12-28T02:06:00Z, quá ngưỡng 1h của nó","text":"nguồn bastion im từ 2026-12-28T02:06:00Z, quá ngưỡng 1h của nó\n\nSự cố source-silent:bastion, mới mở.\nTừ 2026-12-28T02:06:00Z.\n\nXem mọi sự cố đang mở: siemctl issues\n\nMã gửi: 01a2b000-0000-7000-8000-000000000001","data":{"key":"source-silent:bastion","urgent":true,"text":"nguồn bastion im từ 2026-12-28T02:06:00Z, quá ngưỡng 1h của nó","opened_at":"2026-12-28T02:06:00Z","why":"open"}}`,
		`{"version":1,"id":"01a2b000-0000-7000-8000-000000000002","kind":"alert","at":"2026-12-28T02:07:00Z","subject":"[siem-go] Cảnh báo CAO: Dò mật khẩu SSH (45.9.1.2)","text":"Dò mật khẩu SSH\n\nMức: CAO\nsrc_endpoint.ip: 45.9.1.2\nSố sự kiện: 12, từ 2026-12-28T02:06:00Z tới 2026-12-28T02:07:00Z\nNguồn: bastion\n\nLuật: do-mat-khau\nMã cảnh báo: ab12\n\nMã gửi: 01a2b000-0000-7000-8000-000000000002","data":{"alert_id":"ab12","rule_id":"do-mat-khau","rule":"Dò mật khẩu SSH","severity":4,"fields":["src_endpoint.ip"],"values":["45.9.1.2"],"events":12,"first_at":"2026-12-28T02:06:00Z","last_at":"2026-12-28T02:07:00Z","sources":["bastion"]}}`,
		`{"version":1,"id":"01a2b000-0000-7000-8000-000000000001","kind":"digest","at":"2026-12-28T02:06:00Z","subject":"[siem-go] 2 tin đang chờ","text":"Kênh này còn nợ 2 tin, từ 2026-12-28T02:06:00Z. Chúng được gom vào đây thay vì gửi từng cái.\n\n28/12 02:06Z  GẤP: nguồn bastion im từ 2026-12-28T02:06:00Z, quá ngưỡng 1h của nó\n  01a2b000-0000-7000-8000-000000000001\n28/12 02:07Z  Cảnh báo CAO: Dò mật khẩu SSH (45.9.1.2)\n  01a2b000-0000-7000-8000-000000000002\n\nXem đủ: siemctl issues -all, và danh sách cảnh báo.\n\nMã gửi: 01a2b000-0000-7000-8000-000000000001"}`,
	}
	for i, got := range webhookBodies(t) {
		if got != want[i] {
			t.Errorf("tin %d:\n%s", i, got)
		}
	}
}

// TestReason_ShowsOffset: thư và tin in mọi giờ theo múi giờ của bản cài, giờ nào cũng kèm độ lệch, kể cả mốc nằm sẵn
// trong câu chữ của một sự cố (monitor ghi nó dạng RFC 3339) và trong tiêu đề, tin gom.
func TestReason_ShowsOffset(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 2, 6, 0, 0, time.UTC)
	zone := clock{time.FixedZone("x", 7*3600)}
	issue := Issue{
		Key: "k", Why: "open", Opened: at,
		Text: "nguồn bastion im từ 2026-12-28T02:06:00Z; kẹt từ 2026-12-28T11:06:00.5+09:00",
	}
	alert := Alert{ID: "ab", Rule: "r", Severity: 4, Events: 2, First: at, Last: at, Sources: []string{"s"}}
	one := compose(uuid.New(), "issue", mustJSON(t, issue), at, zone)
	two := compose(uuid.New(), "alert", mustJSON(t, alert), at, zone)
	stamp := regexp.MustCompile(`\d{4}-\d\d-\d\dT`)
	shown := regexp.MustCompile(`\d\d/\d\d \d\d:\d\d(Z| [+-]\d\d:\d\d)?`)
	for name, text := range map[string]string{
		"sự cố":    one.Subject + "\n" + one.Body,
		"cảnh báo": two.Subject + "\n" + two.Body,
		"tin gom":  digest([]Message{one, two}, zone).Body,
	} {
		if stamp.MatchString(text) {
			t.Errorf("%s còn mốc RFC 3339:\n%s", name, text)
		}
		times := shown.FindAllString(text, -1)
		for _, got := range times {
			if !strings.HasSuffix(got, " +07:00") {
				t.Errorf("%s: giờ %q không phải giờ bản cài:\n%s", name, got, text)
			}
		}
		if !strings.Contains(text, "28/12 09:06 +07:00") {
			t.Errorf("%s thiếu 28/12 09:06 +07:00:\n%s", name, text)
		}
	}
}

// TestCompose_CountIncomplete_INV10: tin của cảnh báo mang dấu "đếm thiếu" nói ra ngay dưới con số (ADR-0055), để người
// nhận trên điện thoại không coi nó là đủ. Cảnh báo không mang dấu thì tin không đổi.
func TestCompose_CountIncomplete_INV10(t *testing.T) {
	t.Parallel()
	const line = "Số sự kiện có thể thiếu: luật chạm trần tín hiệu."
	at := time.Date(2026, 12, 30, 2, 6, 0, 0, time.UTC)
	for name, incomplete := range map[string]bool{"mang dấu": true, "không mang dấu": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := compose(uuid.New(), "alert", mustJSON(t, Alert{
				ID: "ab12", Rule: "r", Severity: 4, Events: 2000, First: at, Last: at, Sources: []string{"bastion"},
				CountIncomplete: incomplete,
			}), at, wireClock)
			if strings.Contains(m.Body, "tới 2026-12-30T02:06:00Z\n"+line+"\nNguồn: ") != incomplete || strings.Contains(m.Body, line) != incomplete {
				t.Errorf("thân (mang dấu = %v):\n%s", incomplete, m.Body)
			}
		})
	}
}

// TestCompose_RuleCredit: tin của một cảnh báo mang tên tác giả và bản gốc của luật, cả ở tin gom (DRL 1.1, ADR-0058).
// Tên tác giả là chữ của tệp luật, nên ký tự điều khiển trong đó không được tạo ra một dòng giả trong thân tin. Luật
// không ghi tác giả thì tin không có dòng trống nào.
func TestCompose_RuleCredit(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 30, 2, 6, 0, 0, time.UTC)
	alert := func(author, reference string) Message {
		return compose(uuid.New(), "alert", mustJSON(t, Alert{
			ID: "ab12", RuleID: "sigma-1", Rule: "r", Severity: 4, Events: 1, First: at, Last: at, Sources: []string{"web"},
			Author: author, Reference: reference,
		}), at, wireClock)
	}
	m := alert("Florian Roth\nMã cảnh báo: giả", "https://example.org/a.yml")
	for _, line := range []string{
		"\nTác giả luật: Florian Roth Mã cảnh báo: giả\n", "\nBản gốc của luật: https://example.org/a.yml\n",
	} {
		if !strings.Contains(m.Body, line) {
			t.Errorf("thân thiếu %q:\n%s", line, m.Body)
		}
	}
	// Webhook gửi nguyên payload, nên hai trường phải ở đó dưới đúng tên đã công bố.
	for _, field := range []string{`"rule_author":`, `"rule_reference":"https://example.org/a.yml"`} {
		if !strings.Contains(string(m.Payload), field) {
			t.Errorf("payload thiếu %s: %s", field, m.Payload)
		}
	}
	if d := digest([]Message{m, m}, wireClock); !strings.Contains(d.Body, "Tác giả luật: Florian Roth") {
		t.Errorf("tin gom thiếu tác giả:\n%s", d.Body)
	}
	plain := alert("", "")
	if strings.Contains(plain.Body, "Tác giả") || strings.Contains(plain.Body, "Bản gốc") ||
		strings.Contains(string(plain.Payload), "rule_author") || strings.Contains(digest([]Message{plain}, wireClock).Body, "Tác giả") {
		t.Errorf("luật không ghi tác giả:\n%s", plain.Body)
	}
}

// TestCompose_Backmatch: tin của cảnh báo phát hiện muộn mở đầu bằng cùng chữ, ở cả tiêu đề lẫn thân (ADR-0062), và
// thân webhook mang run_kind. Cảnh báo thường không đổi một byte (TestWebhook_BodyUnchanged giữ phần đó).
func TestCompose_Backmatch(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 2, 6, 0, 0, time.UTC)
	m := compose(uuid.New(), "alert", mustJSON(t, Alert{
		ID: "ab12", Rule: "r", Severity: 4, Events: 3, First: at, Last: at, Sources: []string{"fw"}, RunKind: Backmatch,
	}), at, wireClock)
	if !strings.HasPrefix(m.Subject, "[siem-go] Phát hiện muộn, cảnh báo CAO: r") || !strings.HasPrefix(m.Body, "Phát hiện muộn: ") {
		t.Errorf("tiêu đề %q, thân:\n%s", m.Subject, m.Body)
	}
	if !strings.Contains(string(m.Payload), `"run_kind":"backmatch"`) {
		t.Errorf("payload: %s", m.Payload)
	}
}
