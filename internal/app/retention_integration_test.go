//go:build integration

package app_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/retention"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestRetention_NewLogsOnly_Nano6: `retention set` tới được normalizer đang chạy trong 10 giây, không
// khởi động lại, và chỉ áp cho log nhận sau đó. Bài gửi một log mỗi 200 ms qua lúc đổi hạn: các log đầu
// giữ 90 ngày, rồi từ một log nào đó trở đi giữ 30 ngày, và không bao giờ quay lại. Lệnh chỉ cầm DSN
// của PostgreSQL nên không thể chạm tới log đã nằm trong kho.
func TestRetention_NewLogsOnly_Nano6(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	seedSource(t, db, web01)
	prefix := testkit.Name(t, "ret") + "-"
	names := kafkax.NewNames(prefix)
	createTopics(t, identity.Profile, names, nil, names.IngestRaw, names.EventsNorm, names.IngestRawDLQ)
	t.Cleanup(func() {
		if _, err := testkit.Admin(t).DeleteGroups(context.Background(), kafkax.Group(prefix, "normalizer")); err != nil {
			t.Logf("xoá nhóm đọc: %v", err)
		}
	})
	dsn := testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal()
	_, _, stop := startNormalizer(t, normalizerEnv(t, identity, prefix, dsn))
	defer stop()

	// next gửi một log rồi trả số ngày mà normalizer cho nó giữ. Gửi xong mới đọc nên kết quả thứ n luôn
	// là của log thứ n.
	reader := testkit.Consumer(t, names.EventsNorm)
	var seq uint64
	next := func() int {
		t.Helper()
		putRaw(t, identity, names.IngestRaw, web01.ID, seq)
		seq++
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		fetches := reader.PollRecords(ctx, 1)
		if err := fetches.Err(); err != nil {
			t.Fatalf("đọc %s: %v", names.EventsNorm, err)
		}
		var ev eventv1.NormalizedEvent
		if err := proto.Unmarshal(fetches.Records()[0].Value, &ev); err != nil {
			t.Fatal(err)
		}
		return retention.Row{ReceivedAt: ev.GetReceivedAt().AsTime(), ExpiresAt: ev.GetExpiresAt().AsTime()}.Days()
	}
	if got := next(); got != 90 {
		t.Fatalf("trước khi đổi: giữ %d ngày, muốn 90", got)
	}

	var out bytes.Buffer
	if err := siemctl.Run(t.Context(), []string{"retention", "set", "0", "30", "-confirm", "30"},
		[]string{"SIEM_POSTGRES_ADMIN_DSN=" + db.Reveal()}, siemctl.Stdin{}, &out, &out); err != nil {
		t.Fatalf("retention set: %v\n%s", err, out.String())
	}
	changed := time.Now()
	for next() != 30 {
		if d := time.Since(changed); d > 10*time.Second {
			t.Fatalf("sau %s normalizer vẫn dùng hạn cũ, muốn trong 10 giây", d)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("nhận hạn mới sau %s", time.Since(changed).Round(time.Millisecond))
	for range 3 {
		if got := next(); got != 30 {
			t.Errorf("đã dùng 30 ngày rồi lại giữ %d ngày", got)
		}
	}
}
