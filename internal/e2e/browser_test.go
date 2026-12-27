//go:build integration

package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestE2E_BrowserPath: phần tự động của bài thoát 1 của 3A. Một Chrome thật đăng nhập, mở cảnh báo dò mật khẩu, bấm
// "Xem sự kiện", thấy đúng số sự kiện ghi trên cảnh báo, mở một sự kiện, rồi đóng cảnh báo kèm kết luận; mỗi thao tác
// để lại đúng một dòng kiểm toán. Log cho vào có cả dòng không được tính (đăng nhập thành công cùng địa chỉ, đăng nhập
// hỏng từ địa chỉ khác), nên câu tìm thừa hay thiếu một điều kiện đều làm số dòng lệch.
func TestE2E_BrowserPath(t *testing.T) {
	t.Parallel()
	chrome := startChrome(t) // trước bản cài: máy không có Chrome thì bỏ bài ngay, không dựng gì
	in := newInstall(t)

	// Luật của bài chạy mỗi 10 giây (bản thật mỗi phút), để không chờ lâu.
	rules := t.TempDir()
	rule := "id: do-mat-khau\nversion: 1\nname: Dò mật khẩu SSH\nseverity: high\nmode: alert\nevery: 10s\nwindow: 5m\n" +
		"entity: [src_endpoint.ip]\nquery: |\n  class_uid=3002 status_id=2\n  | stats count() as lan by src_endpoint.ip\n  | where lan >= 10\n"
	if err := os.WriteFile(filepath.Join(rules, "do-mat-khau.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	in.env = append(in.env, "SIEM_JOBS_RULES_DIR="+rules)
	run := in.start(t)

	// Mọi sự kiện mang một giờ chung, cách ranh cửa sổ 5 phút ít nhất 30 giây, để không đợt nào bị cắt đôi.
	at := time.Now().UTC().Truncate(time.Second)
	if since := at.Sub(at.Truncate(5 * time.Minute)); since < 30*time.Second {
		at = at.Add(-since - time.Minute)
	}
	const failed = 12
	var lines bytes.Buffer
	line := func(i int, msg string) {
		fmt.Fprintf(&lines, "<86>1 %s web01 sshd 2211 - - %s port %d ssh2\n",
			at.Add(time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano), msg, 40000+i)
	}
	for i := range failed {
		line(i, "Failed password for root from 45.9.1.2")
	}
	line(100, "Accepted password for root from 45.9.1.2")
	line(101, "Failed password for root from 10.0.0.7")
	run.sendRaw(t, lines.Bytes())
	run.waitStored(t, failed+2)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	db, err := pgx.Connect(ctx, in.pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	alertID := ""
	for ; alertID == ""; time.Sleep(200 * time.Millisecond) {
		err := db.QueryRow(ctx, "SELECT alert_id FROM siem.alerts WHERE rule_id = 'do-mat-khau' AND event_count = $1", failed).Scan(&alertID)
		if ctx.Err() != nil {
			t.Fatalf("chưa có cảnh báo đếm đủ %d sự kiện sau 2 phút: %v", failed, err)
		}
	}

	base := "http://" + run.api
	chrome.goTo(base + "/login")
	chrome.fill("#login", "truc-1")
	chrome.fill("#password", "mat khau du dai cho bai")
	chrome.click("form.stack button[type=submit]")
	chrome.waitPath("^/alerts$")

	chrome.click(`table.alerts a[href="/alerts/` + alertID + `"]`)
	chrome.waitPath("^/alerts/" + alertID + "$")

	chrome.click(`form[action="/search"] button`)
	chrome.waitPath("^/search/[0-9a-f-]{36}$")
	chrome.waitFor("document.querySelector('table.results') !== null") // search.js tải lại trang khi câu xong
	if got := chrome.count("table.results tbody tr"); got != failed {
		t.Fatalf("câu tìm ra %d dòng, cảnh báo đếm %d:\n%s", got, failed, chrome.text("main"))
	}

	chrome.click("table.results tbody a")
	chrome.waitPath("^/events/[0-9a-f]{32}$")
	if got := chrome.text("pre.copy"); !bytes.Contains(lines.Bytes(), []byte(got)) || got == "" {
		t.Fatalf("log gốc trên trang sự kiện: %q", got)
	}

	chrome.goTo(base + "/alerts/" + alertID)
	chrome.click(`input[name=verdict][value=true_positive]`)
	chrome.fill("#note", "trình duyệt của bài đóng")
	chrome.click(`form.close button[type=submit]`)
	chrome.waitFor("document.querySelector('form.close') === null && document.body.innerText.includes('Đã đóng')")

	rows, err := db.Query(ctx, "SELECT action || ' ' || result FROM siem.audit_log WHERE actor = 'truc-1' ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"auth.login ok", "events.search ok", "alert.close ok"}
	if !slices.Equal(got, want) {
		t.Errorf("kiểm toán của người trực = %s, muốn %s", strconv.Quote(fmt.Sprint(got)), strconv.Quote(fmt.Sprint(want)))
	}
}
