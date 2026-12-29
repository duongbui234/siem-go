//go:build integration

package e2e_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Bản sao kiểm toán đi hết đường thật (LLD 10 mục 3.13): PostgreSQL, jobs, Kafka, event-sink, ClickHouse, rồi siemctl đọc
// lại và so. Từng nhánh của việc chép và của phép so có bài riêng ở internal/audit.

// auditCtl chạy một lệnh siemctl đọc được kho sự kiện, và trả phần in ra cùng lỗi của nó.
func (in *install) auditCtl(t *testing.T, args ...string) (string, error) {
	t.Helper()
	env := append([]string{
		"SIEM_CLICKHOUSE_ADDR=" + strings.Join(testkit.ClickHouseAddr(), ","), "SIEM_CLICKHOUSE_DATABASE=" + in.chDB,
		"SIEM_PASSWORD_SIEM_READER=" + chtest.Password.Reveal(), "SIEM_OPERATOR=nguoi-truc",
	}, in.admin...)
	var out strings.Builder
	err := siemctl.Run(t.Context(), args, env, siemctl.Stdin{}, &out, io.Discard)
	return out.String(), err
}

// sql chạy một câu bằng tài khoản quản trị PostgreSQL của bản cài và đọc dòng đầu của kết quả vào dest, khi có dest.
func (in *install) sql(t *testing.T, query string, dest ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, in.pg.Reveal())
	if err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if len(dest) == 0 {
		_, err = conn.Exec(ctx, query)
	} else {
		err = conn.QueryRow(ctx, query).Scan(dest...)
	}
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// stopAuditCopy làm việc chép nhật ký kiểm toán hỏng ở bản cài này, cho bài đếm đúng từng bản ghi của events.norm: mỗi
// lệnh siemctl mà bài gõ cũng để lại một dòng kiểm toán, và dòng đó đi vào cùng topic lúc nào tuỳ nhịp của jobs.
func (in *install) stopAuditCopy(t *testing.T) {
	t.Helper()
	in.sql(t, "REVOKE ALL ON siem.audit_export FROM siem_app")
}

// waitCopied chờ tới khi `audit verify` nói bản sao đã giữ mọi dòng, và trả phần nó in ra.
func (in *install) waitCopied(t *testing.T) string {
	t.Helper()
	var out string
	eventually(t, "bản sao kiểm toán đủ mọi dòng", 2*time.Minute, func() bool {
		var (
			err  error
			head int64
		)
		in.sql(t, "SELECT max(seq) FROM siem.audit_log", &head)
		out, err = in.auditCtl(t, "audit", "verify")
		return err == nil && strings.Contains(out, fmt.Sprintf("bản sao ngoài khớp tới dòng %d, 0 dòng đang chờ xuất", head))
	})
	return out
}

// TestAudit_VerifyAfterRestore (T-66, T-07 phần hai): khôi phục PostgreSQL về một bản cũ thì `audit verify` đỏ, vì nó giống
// hệt một lần cắt nhật ký. Người vận hành khai thì nó xanh và nói ai khai, mất những dòng nào; lời khai có trong nhật ký,
// trong bản sao và ở kênh gửi. Kẻ viết lại nhật ký sau đó vẫn bị thấy, đúng số dòng, và việc chép mở sự cố gấp.
func TestAudit_VerifyAfterRestore(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	in.sql(t, "INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')")
	in.start(t)
	in.waitCopied(t)

	var backup int64
	in.sql(t, "SELECT max(seq) FROM siem.audit_log", &backup)
	in.siemctl(t, "source", "create", "mat-1", "-parser", "sshd")
	in.siemctl(t, "source", "create", "mat-2", "-parser", "sshd")
	in.waitCopied(t)

	// Khôi phục: bảng và mốc cùng về lúc chụp, rồi hệ chạy tiếp và ghi dòng khác vào đúng số đó.
	in.sql(t, fmt.Sprintf(`WITH cut AS (DELETE FROM siem.audit_log WHERE seq > %d)
		UPDATE siem.audit_export SET seq = %[1]d, hash = (SELECT hash FROM siem.audit_log WHERE seq = %[1]d)`, backup))
	in.siemctl(t, "source", "create", "sau-khoi-phuc", "-parser", "sshd")
	red := fmt.Sprintf("rewritten or cut from row %d on", backup+1)
	if out, err := in.auditCtl(t, "audit", "verify"); err == nil || !strings.Contains(err.Error(), red) || !strings.Contains(out, "mat-2") {
		t.Fatalf("chưa khai: %v\n%s", err, out)
	}

	out, err := in.auditCtl(t, "audit", "restored")
	if err != nil || !strings.Contains(out, fmt.Sprintf("lùi về dòng %d, và 2 dòng chỉ còn ở bản sao ngoài", backup)) || !strings.Contains(out, "mat-1") {
		t.Fatalf("audit restored: %v\n%s", err, out)
	}
	if out := in.waitCopied(t); !strings.Contains(out, "Đã khôi phục từ bản sao lưu (khai bởi cli:nguoi-truc") || !strings.Contains(out, "mat-2") {
		t.Errorf("đã khai mà verify in:\n%s", out)
	}
	var told, declared int
	in.sql(t, "SELECT count(*) FROM siem.outbox WHERE payload->>'key' = 'audit-restored' AND payload->>'text' LIKE '%cli:nguoi-truc%'", &told)
	in.sql(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'audit.restored' AND actor = 'cli:nguoi-truc'", &declared)
	if told != 1 || declared != 1 {
		t.Errorf("%d tin và %d dòng nhật ký về lời khai, muốn mỗi thứ một", told, declared)
	}
	if out, err := in.auditCtl(t, "audit", "restored"); err != nil || !strings.Contains(out, "không có gì để khai") {
		t.Errorf("khai lần hai: %v\n%s", err, out)
	}
	in.sql(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'audit.restored'", &declared)
	if declared != 1 {
		t.Errorf("khai khi không có gì khác vẫn ghi: %d dòng", declared)
	}

	// Kẻ chiếm PostgreSQL cắt hai dòng cuối rồi để hệ ghi tiếp: chuỗi liền, mà không phải chuỗi cũ.
	var head int64
	in.sql(t, "SELECT max(seq) FROM siem.audit_log", &head)
	in.sql(t, fmt.Sprintf("DELETE FROM siem.audit_log WHERE seq >= %d", head-1))
	for _, name := range []string{"gia-1", "gia-2", "gia-3"} {
		in.siemctl(t, "source", "create", name, "-parser", "sshd")
	}
	if out, err := in.auditCtl(t, "audit", "verify", "-chain-only"); err != nil {
		t.Errorf("chuỗi phải liền: %v\n%s", err, out)
	}
	if out, err := in.auditCtl(t, "audit", "verify"); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("from row %d on", head-1)) {
		t.Errorf("viết lại sau lời khai: %v\n%s", err, out)
	}
	eventually(t, "sự cố gấp về nhật ký bị viết lại", 2*time.Minute, func() bool {
		var n int
		in.sql(t, "SELECT count(*) FROM siem.health_issues WHERE issue_key = 'audit-rewritten' AND urgent AND closed_at IS NULL", &n)
		return n == 1
	})
}

// TestRule_GuessingSiemGoPasswords: dò mật khẩu của chính siem-go ra một cảnh báo của luật đi kèm, từ địa chỉ của người dò.
// Người trực không có quyền xem kiểm toán thì không thấy cảnh báo đó, vì bằng chứng của nó là nhật ký kiểm toán; và luật SSH
// không trộn những lần đăng nhập này vào cảnh báo của nó (T-68).
func TestRule_GuessingSiemGoPasswords(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	run := in.start(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	for n := range 12 {
		form := url.Values{"login": {fmt.Sprintf("doan-%d", n)}, "password": {"sai mat khau roi"}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+run.api+"/login", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Fatalf("lần dò %d = %d", n, resp.StatusCode)
		}
	}
	eventually(t, "cảnh báo dò mật khẩu siem-go", 3*time.Minute, func() bool {
		in.sql(t, "UPDATE siem.rule_state SET next_run_at = now() WHERE next_run_at > now()") // không khoá dòng đã tới hạn
		var n int
		in.sql(t, "SELECT count(*) FROM siem.alerts WHERE rule_id = 'do-mat-khau-siem-go' AND entity_values = '{127.0.0.1}' AND source_ids = '{audit}'", &n)
		return n == 1
	})
	var ssh int
	in.sql(t, "SELECT count(*) FROM siem.alerts WHERE rule_id = 'do-mat-khau'", &ssh)
	if ssh != 0 {
		t.Errorf("luật SSH kêu %d lần vì đăng nhập siem-go", ssh)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+run.api+"/v1/alerts", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+in.apiKey)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || strings.Contains(string(body), "do-mat-khau-siem-go") {
		t.Errorf("người trực đọc cảnh báo = %d %s, %v; không được thấy cảnh báo mang nguồn audit", resp.StatusCode, body, err)
	}
}
