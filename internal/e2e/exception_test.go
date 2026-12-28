//go:build integration

package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestE2E_ExceptionFromAlert: bài "Xong khi" của 3A.5. Một đợt dò mật khẩu vắt qua ranh giới hai cửa sổ 5 phút (mỗi bên
// 6 lần, ngưỡng 10) ra đúng một cảnh báo; từ cảnh báo đó, một Chrome thật tạo ngoại lệ (điều kiện điền sẵn, chỉ gõ lý
// do); phát lại đợt đó thì chỉ có tín hiệu mang cờ bị chặn: không cảnh báo mới, và cảnh báo cũ không đếm thêm.
func TestE2E_ExceptionFromAlert(t *testing.T) {
	t.Parallel()
	chrome := startChrome(t) // trước bản cài: máy không có Chrome thì bỏ bài ngay, không dựng gì
	rules := t.TempDir()
	rule := "id: do-mat-khau\nversion: 1\nname: Dò mật khẩu SSH\nseverity: high\nmode: alert\nevery: 10s\nwindow: 5m\n" +
		"step: 1m\nentity: [src_endpoint.ip]\nquery: |\n  class_uid=3002 status_id=2\n  | stats count() as lan by src_endpoint.ip\n" +
		"  | where lan >= 10\n"
	if err := os.WriteFile(filepath.Join(rules, "do-mat-khau.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, rules)
	run := in.start(t)

	// Ranh giới 5 phút gần nhất đã qua hẳn, để cả hai nửa của đợt đều là quá khứ.
	now := time.Now().UTC()
	boundary := now.Truncate(5 * time.Minute)
	if now.Sub(boundary) < 40*time.Second {
		boundary = boundary.Add(-5 * time.Minute)
	}
	const half = 6
	// burst gửi một đợt: half lần sai ngay trước ranh giới, half lần ngay sau. shift làm các dòng của hai đợt khác nhau.
	burst := func(shift time.Duration) {
		var lines bytes.Buffer
		for i := range 2 * half {
			at := boundary.Add(time.Duration(i-half)*time.Second + shift)
			fmt.Fprintf(&lines, "<86>1 %s web01 sshd 2211 - - Failed password for root from 45.9.1.2 port %d ssh2\n",
				at.Format(time.RFC3339Nano), 40000+i+int(shift/time.Millisecond))
		}
		run.sendRaw(t, lines.Bytes())
	}
	burst(0)
	run.waitStored(t, 2*half)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	db, err := pgx.Connect(ctx, in.pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	// count trả một số đọc từ PostgreSQL.
	count := func(sql string) int {
		var n int
		if err := db.QueryRow(ctx, sql).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}
	// waitCount chờ câu sql trả đúng want.
	waitCount := func(what, sql string, want int) {
		for ; count(sql) != want; time.Sleep(200 * time.Millisecond) {
			if ctx.Err() != nil {
				t.Fatalf("chờ %s: đang là %d, muốn %d", what, count(sql), want)
			}
		}
	}
	waitCount("cảnh báo đếm đủ cả hai nửa", "SELECT count(*) FROM siem.alerts WHERE rule_id = 'do-mat-khau' AND event_count = 12", 1)
	var alertID string
	if err := db.QueryRow(ctx, "SELECT alert_id FROM siem.alerts").Scan(&alertID); err != nil {
		t.Fatal(err)
	}

	base := "http://" + run.api
	chrome.goTo(base + "/login")
	chrome.fill("#login", "truc-1")
	chrome.fill("#password", "mat khau du dai cho bai")
	chrome.click("form.stack button[type=submit]")
	chrome.waitPath("^/alerts$")
	chrome.goTo(base + "/alerts/" + alertID)
	chrome.click(`a[href="/new-exception?alert=` + alertID + `"]`)
	chrome.waitPath("^/new-exception$")
	chrome.waitFor(`document.querySelector('#condition').value === 'src_endpoint.ip=45.9.1.2' && ` +
		`document.body.innerText.includes('khớp 1 cái')`)
	chrome.fill("#reason", "máy quét của đội an ninh")
	chrome.click(`button[value=create]`)
	chrome.waitPath("^/exceptions$")
	chrome.waitFor("document.body.innerText.includes('máy quét của đội an ninh')")

	burst(500 * time.Millisecond)
	run.waitStored(t, 4*half)
	waitCount("tín hiệu mang cờ bị chặn", "SELECT least(count(*), 1) FROM siem.rule_signals WHERE exception_id IS NOT NULL", 1)
	// Chờ jobs chạy trọn thêm một lần bắt đầu sau lúc này: cảnh báo sai hay số đếm thừa sẽ xuất hiện ở lần đó.
	since := count("SELECT extract(epoch FROM now())::int")
	waitCount("thêm một lần chạy", fmt.Sprintf("SELECT count(*) FROM siem.rule_state WHERE last_run_at > to_timestamp(%d)", since+1), 1)
	if n := count("SELECT count(*) FROM siem.alerts"); n != 1 {
		t.Errorf("có %d cảnh báo, muốn 1", n)
	}
	if n := count("SELECT event_count FROM siem.alerts"); n != 2*half {
		t.Errorf("cảnh báo đếm %d sự kiện, muốn %d: lần khớp bị chặn không được nhập vào", n, 2*half)
	}
	if n := count("SELECT coalesce(sum(hits), 0)::int FROM siem.exceptions"); n < 1 {
		t.Errorf("ngoại lệ chưa ghi lần chặn nào")
	}
}
