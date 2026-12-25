//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestBackupStatus: PostgreSQL của lab không đẩy WAL đi đâu, nên lệnh phải nói thẳng là chưa bật, và `backup run` từ chối trước khi
// gọi Docker. Một bản đã ghi thì hiện ra; lần hỏng sau đó hiện ra cạnh nó chứ không thay nó.
func TestBackupStatus(t *testing.T) {
	t.Parallel()
	dsn := testkit.MigratedPostgres(t)
	env := []string{"SIEM_POSTGRES_ADMIN_DSN=" + dsn.Reveal(), "SIEM_RECOVERY_POSTGRES_CONTAINER=khong-co-container-nay"}
	// ctl chạy một lệnh backup và trả mọi thứ người vận hành thấy.
	ctl := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := siemctl.Run(t.Context(), append([]string{"backup"}, args...), env, siemctl.Stdin{}, &out, &errOut)
		return out.String(), err
	}
	out, err := ctl("status")
	if err != nil || !strings.Contains(out, "chưa có bản nào") || !strings.Contains(out, "archive_mode tắt") || strings.Contains(out, "SỰ CỐ") {
		t.Errorf("status khi chưa bật (%v):\n%s", err, out)
	}
	if _, err := ctl("run"); err == nil || !strings.Contains(err.Error(), "archive_mode is off") {
		t.Errorf("run khi chưa bật: %v", err)
	}

	db, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	if err := recovery.RecordBackup(t.Context(), db, recovery.Backup{Label: "20261225-124005F", Bytes: 3856544, Count: 14}, nil); err != nil {
		t.Fatal(err)
	}
	if err := recovery.RecordBackup(t.Context(), db, recovery.Backup{}, context.DeadlineExceeded); err != nil {
		t.Fatal(err)
	}
	out, err = ctl("status")
	for _, want := range []string{"20261225-124005F", "3.9 MB", "đang giữ 14 bản", "lần chạy sau đó hỏng"} {
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("status (%v) thiếu %q:\n%s", err, want, out)
		}
	}
}
