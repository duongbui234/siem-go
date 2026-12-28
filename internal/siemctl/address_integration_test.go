//go:build integration

package siemctl_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestSourceAddress_AddListRemove_T35: khai, liệt kê, bỏ khai một địa chỉ syslog không mã hoá. Địa chỉ trần thành /32,
// mỗi lần đổi để lại một dòng kiểm toán; khai trùng, nguồn lạ và bỏ khai thứ không có là lỗi (mã 1), không để dòng
// kiểm toán nào; lời báo nhắc rằng đây là danh tính yếu.
func TestSourceAddress_AddListRemove_T35(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	if _, stderr, err := ctl(t, env, "source", "create", "fw", "-parser", "sshd"); err != nil {
		t.Fatalf("source create: %v\n%s", err, stderr)
	}

	_, stderr, err := ctl(t, env, "source", "address", "add", "fw", "-channel", "udp", "-cidr", "192.168.1.1")
	if err != nil {
		t.Fatalf("address add: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "192.168.1.1/32") || !strings.Contains(stderr, "weak") {
		t.Errorf("lời báo %q muốn có dải đã khai và nói đây là danh tính yếu", stderr)
	}
	if _, stderr, err = ctl(t, env, "source", "address", "add", "fw", "-channel", "tcp", "-cidr", "10.0.0.0/8"); err != nil {
		t.Fatalf("address add tcp: %v\n%s", err, stderr)
	}

	for _, args := range [][]string{
		{"add", "fw", "-channel", "udp", "-cidr", "192.168.1.1/32"}, // đã khai
		{"add", "nobody", "-channel", "udp", "-cidr", "192.168.9.9"},
		{"remove", "fw", "-channel", "tcp", "-cidr", "192.168.1.1"}, // dải chỉ khai cho cổng UDP
	} {
		_, _, err := ctl(t, env, append([]string{"source", "address"}, args...)...)
		if _, usage := errors.AsType[*siemctl.UsageError](err); err == nil || usage {
			t.Errorf("%v: lỗi = %v, muốn lỗi thường (mã 1)", args, err)
		}
	}

	stdout, stderr, err := ctl(t, env, "source", "address", "list")
	if err != nil {
		t.Fatalf("address list: %v\n%s", err, stderr)
	}
	var rows []string
	for line := range strings.SplitSeq(strings.TrimSpace(stdout), "\n") {
		f := strings.Fields(line)
		rows = append(rows, strings.Join(f[:3], " "))
	}
	want := []string{"SOURCE CHANNEL CIDR", "fw syslog_tcp 10.0.0.0/8", "fw syslog_udp 192.168.1.1/32"}
	if diff := cmp.Diff(want, rows); diff != "" {
		t.Errorf("address list (-muốn +nhận):\n%s", diff)
	}

	if _, stderr, err = ctl(t, env, "source", "address", "remove", "fw", "-channel", "udp", "-cidr", "192.168.1.1"); err != nil {
		t.Fatalf("address remove: %v\n%s", err, stderr)
	}
	rowsOf, err := connectPostgres(t, pg).Query(t.Context(), `SELECT action || ' ' || object || ' ' ||
		(detail::jsonb->>'channel') || ' ' || (detail::jsonb->>'cidr') FROM siem.audit_log WHERE action LIKE 'address.%' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := pgx.CollectRows(rowsOf, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	wantAudit := []string{
		"address.add fw syslog_udp 192.168.1.1/32",
		"address.add fw syslog_tcp 10.0.0.0/8",
		"address.remove fw syslog_udp 192.168.1.1/32",
	}
	if diff := cmp.Diff(wantAudit, audit); diff != "" {
		t.Errorf("kiểm toán (-muốn +nhận):\n%s", diff)
	}
}
