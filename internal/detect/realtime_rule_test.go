package detect_test

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/detect"
)

// realtimeRule là một luật tức thời nhỏ nhất viết đúng, dùng làm gốc cho các bài dưới.
const realtimeRule = `id: xoa-nhat-ky
version: 1
name: Nhật ký Security bị xoá
severity: high
mode: record
kind: realtime
entity: [device.hostname]
query: class_uid=1003 device.hostname=*
`

// TestRuleFile_Realtime: luật tức thời không cần every và window, mặc định gộp 5 phút; lệnh trên từng dòng thì được,
// lệnh cần nhiều dòng và các khoá của lịch thì bị từ chối lúc lưu.
func TestRuleFile_Realtime(t *testing.T) {
	t.Parallel()
	r, err := detect.Parse("x.yaml", []byte(realtimeRule))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !r.Realtime || r.Every != 0 || r.Window != 5*time.Minute || r.Step != 0 || r.Wait != 0 || !r.Instant() {
		t.Fatalf("luật = realtime %v, every %v, window %v, step %v, wait %v, instant %v", r.Realtime, r.Every, r.Window, r.Step, r.Wait, r.Instant())
	}
	r, err = detect.Parse("x.yaml", []byte(realtimeRule+"window: 10m\n"))
	if err != nil || r.Window != 10*time.Minute {
		t.Fatalf("window khai = %v, %v", r.Window, err)
	}

	query := func(q string) string {
		return strings.Replace(realtimeRule, "query: class_uid=1003 device.hostname=*", "query: "+q, 1)
	}
	for _, q := range []string{
		`class_uid=1003 | where user.name!="backup"`,
		`class_uid=1007 | eval dai=len(process.cmd_line) | where dai > 1000`,
		`unmapped.event_id=1102`,
	} {
		if _, err := detect.Parse("x.yaml", []byte(query(q))); err != nil {
			t.Errorf("câu %q: %v", q, err)
		}
	}
	for _, q := range []string{
		`class_uid=1003 | stats count() by device.hostname`,
		`class_uid=1003 | sort user.name`,
		`class_uid=1003 | head 1`,
		`class_uid=1003 | dedup user.name`,
		`class_uid=1003 | table user.name`,
		`class_uid=1003 | rex field=raw_data "id=(?<id>\\d+)"`,
	} {
		rejects(t, query(q), `query: a "realtime" rule runs on each event`)
	}
	rejects(t, query(`class_uid=1003 | where hour(time) < 6`), "query: now, hour, weekday and strftime are not available")
	rejects(t, query(`earliest=-1h class_uid=1003`), "query: earliest and latest are not allowed")
	rejects(t, realtimeRule+"every: 1m\n", "every: only for a scheduled rule")
	rejects(t, realtimeRule+"step: 1m\n", "step: only for a scheduled rule")
	rejects(t, realtimeRule+"wait: 5m\n", "wait: only for a scheduled rule")
	rejects(t, realtimeRule+"window: 30s\n", "window: must be a duration from 1m to 24h")
	rejects(t, strings.Replace(realtimeRule, "entity: [device.hostname]\n", "", 1), "entity: missing")
}

// TestRuleFile_RealtimeSamples: khoá tests của luật tức thời chạy cả bộ lọc lẫn eval và where, nên một mẫu "khớp" mà
// where loại là sai.
func TestRuleFile_RealtimeSamples(t *testing.T) {
	t.Parallel()
	source := strings.Replace(realtimeRule, "query: class_uid=1003 device.hostname=*",
		`query: class_uid=1003 | eval ten=lower(user.name) | where ten!="backup"`, 1) + `tests:
  - match: {class_uid: 1003, user.name: An}
  - no_match: {class_uid: 1003, user.name: BACKUP}
`
	if _, err := detect.Parse("x.yaml", []byte(source)); err != nil {
		t.Fatalf("mẫu đúng bị coi là sai: %v", err)
	}
	rejects(t, strings.Replace(source, "no_match: {class_uid: 1003, user.name: BACKUP}", "match: {class_uid: 1003, user.name: backup}", 1),
		"the filter does not match")
}
