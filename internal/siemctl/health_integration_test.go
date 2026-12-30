//go:build integration

package siemctl_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestSourceHealth: ngưỡng có ba trạng thái qua dòng lệnh (không gõ, rỗng, một số), ngưỡng quá ngắn hay không phải thời gian bị từ chối, và bảng nói rõ nguồn nào không canh, nguồn nào chưa gửi, bao nhiêu log hỏng vì gì, bao nhiêu log chưa có lớp, định dạng có đổi không (LLD 11e), kèm lệnh nới ngưỡng cho nguồn từng im lâu hơn ngưỡng của nó.
func TestSourceHealth(t *testing.T) {
	t.Parallel()
	pg, db := testkit.MigratedPostgres(t), chtest.Database(t)
	env := append(sourceEnv(pg), "SIEM_CLICKHOUSE_ADDR="+testkit.ClickHouseAddr()[0], "SIEM_CLICKHOUSE_DATABASE="+db, "SIEM_PASSWORD_SIEM_READER="+chtest.Password.Reveal())
	must := func(args ...string) string {
		t.Helper()
		out, stderr, err := ctl(t, env, args...)
		if err != nil {
			t.Fatalf("siemctl %v: %v\n%s", args, err, stderr)
		}
		return out
	}
	must("source", "create", "bastion", "-parser", "sshd")
	must("source", "create", "may-in", "-parser", "sshd", "-silent-after", "30m")
	must("source", "create", "kho-cu", "-parser", "sshd", "-silent-after", "")
	must("source", "create", "thu-hoi", "-parser", "sshd")
	for _, name := range []string{"bastion", "may-in", "kho-cu"} {
		must("token", "create", name)
	}
	for _, bad := range [][]string{{"-silent-after", "1m"}, {"-silent-after", "0"}, {"-silent-after", "tám phút"}, {"-silent-after", "-5m"}} {
		if _, _, err := ctl(t, env, append([]string{"source", "update", "bastion"}, bad...)...); siemctl.ExitCode(err) != 2 {
			t.Errorf("source update %v: %v, muốn mã 2", bad, err)
		}
	}
	// Đổi thứ khác thì ngưỡng đứng yên.
	must("source", "update", "may-in", "-tz", "Asia/Ho_Chi_Minh")

	conn := connectPostgres(t, pg)
	if _, err := conn.Exec(t.Context(), `INSERT INTO siem.source_seen VALUES ('bastion', now() - interval '90 seconds'), ('may-in', now() - interval '125 minutes');
		INSERT INTO siem.source_gaps VALUES ('bastion', current_date, '3 minutes'), ('may-in', current_date, '19 hours')`); err != nil {
		t.Fatal(err)
	}
	// Trạng thái định dạng là do việc format-check của jobs ghi; bài ghi thẳng một nguồn đang đổi.
	if _, err := conn.Exec(t.Context(), `INSERT INTO siem.source_format_state (source_id, parser, thin, drifting, skewed, findings)
		VALUES ('may-in', 'sshd@1', false, true, false, '{"unparsed": {"now": 0.9, "base": 0}}')`); err != nil {
		t.Fatal(err)
	}
	// 12 dòng: 3 hỏng, 6 đọc được mà chưa có lớp, 3 có lớp.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (source_id, time, received_at, expires_at, parse_error, class_uid) SELECT 'may-in', now64(3), now64(3), now() + 864000, if(number < 3, 'syntax', ''), if(number < 9, 0, 3002) FROM numbers(12)")

	out := must("source", "health")
	rows := map[string]string{}
	for line := range strings.Lines(out) {
		name, rest, _ := strings.Cut(line, " ")
		rows[name] = strings.Join(strings.Fields(rest), " ")
	}
	for name, want := range map[string]string{
		"bastion": "1 phút 3 phút 8 phút 0/0 0/0 -",
		"may-in":  "2 giờ 19 giờ 30 phút 3/12 (25,0%, parser không đọc được) 6/12 (50,0%) đã đổi: dòng không hiểu",
		"kho-cu":  "chưa gửi lần nào - không canh 0/0 0/0 -",
		"thu-hoi": "chưa gửi lần nào - đã thu hồi 0/0 0/0 -",
	} {
		if rows[name] != want {
			t.Errorf("%s: %q, muốn %q", name, rows[name], want)
		}
	}
	if !strings.Contains(out, "siemctl source update may-in -silent-after 38h") || strings.Contains(out, "update bastion") {
		t.Errorf("gợi ý:\n%s", out)
	}

	must("source", "update", "may-in", "-silent-after", "38h")
	must("source", "update", "bastion", "-silent-after", "")
	out = must("source", "health")
	if strings.Contains(out, "Gợi ý") || strings.Count(out, "không canh") != 2 || !strings.Contains(out, "38 giờ") {
		t.Errorf("sau khi nới một nguồn và thôi canh một nguồn:\n%s", out)
	}
}
