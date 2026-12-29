//go:build integration

package app_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/source"
)

// Seam: tiến trình -target=normalizer thật, parser được thêm và sửa bằng content.ParserStore như siemctl làm, đầu ra đọc
// từ events.norm (LLD 11 mục 3.4).

// myParser trả parser "sshd-rieng" bản version, đọc được dòng mà putRaw ghi.
func myParser(version string) []byte {
	return []byte(fmt.Sprintf(`id: sshd-rieng
version: %s
author: test
license: MIT
read: [syslog]
cases:
  - name: hong
    when: {field: msg, regex: '^Failed password for (?P<user>\S+) '}
    class: 3002
    activity: 1
    set:
      status_id: {const: 2}
      user.name: {from: user}
`, version))
}

// withoutGates đứng thay sáu cổng ở bài này: bài thử việc đổi parser khi đang chạy, không thử cổng, nên chỉ cần tệp biên
// dịch được.
func withoutGates(src, _, _ []byte) (string, string, error) { return normalize.CheckParser(src) }

// TestNormalizer_PicksUpUserParser_INV11: nguồn khai parser vừa thêm được đọc bằng nó mà không phải khởi động lại gì; sửa
// parser giữa lúc log đang tới thì vài giây sau bản mới có hiệu lực, và số sự kiện ra đúng bằng số dòng đã đưa vào.
func TestNormalizer_PicksUpUserParser_INV11(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	conn, err := pgx.Connect(t.Context(), db.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	parsers := content.NewParserStore(conn, normalize.ParserNames(), withoutGates)
	if _, err := parsers.Add(t.Context(), myParser("1.0.0"), nil); err != nil {
		t.Fatalf("thêm parser: %v", err)
	}
	seedSource(t, db, source.Source{ID: "web-09", Parser: "sshd-rieng", Timezone: "UTC"})

	prefix := testkit.Name(t, "userp") + "-"
	names := kafkax.NewNames(prefix)
	createTopics(t, identity.Profile, names, nil, names.IngestRaw, names.EventsNorm, names.IngestRawDLQ)
	t.Cleanup(func() {
		if _, err := testkit.Admin(t).DeleteGroups(context.Background(), kafkax.Group(prefix, "normalizer")); err != nil {
			t.Logf("xoá nhóm đọc: %v", err)
		}
	})
	_, _, stop := startNormalizer(t, normalizerEnv(t, identity, prefix,
		testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal()))
	defer stop()

	consumer := testkit.Consumer(t, names.EventsNorm)
	var seen []string // parser_version của từng sự kiện, theo thứ tự đọc
	// read đọc events.norm tới khi có đủ n sự kiện.
	read := func(n int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		for len(seen) < n {
			fetches := consumer.PollFetches(ctx)
			if err := fetches.Err(); err != nil {
				t.Fatalf("đọc %s khi mới có %d/%d sự kiện: %v", names.EventsNorm, len(seen), n, err)
			}
			for _, r := range fetches.Records() {
				var ev eventv1.NormalizedEvent
				if err := proto.Unmarshal(r.Value, &ev); err != nil {
					t.Fatal(err)
				}
				if ev.GetParser() != "sshd-rieng" || ev.GetColumns().GetUserName() != "root" {
					t.Fatalf("sự kiện: parser %q, parse_error %q, user %q", ev.GetParser(), ev.GetParseError(), ev.GetColumns().GetUserName())
				}
				seen = append(seen, ev.GetParserVersion())
			}
		}
	}

	putRaw(t, identity, names.IngestRaw, "web-09", 0)
	read(1)
	if seen[0] != "1.0.0" {
		t.Fatalf("parser_version = %q, muốn 1.0.0", seen[0])
	}

	if _, err := parsers.Update(t.Context(), myParser("1.0.1"), nil); err != nil {
		t.Fatalf("sửa parser: %v", err)
	}
	sent := 1
	for deadline := time.Now().Add(30 * time.Second); seen[len(seen)-1] != "1.0.1"; time.Sleep(500 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("sau 30 giây vẫn chạy bản cũ: %v", seen)
		}
		putRaw(t, identity, names.IngestRaw, "web-09", uint64(sent))
		sent++
		read(sent)
	}
	if n := endOffsets(t, names.EventsNorm); n != int64(sent) {
		t.Errorf("events.norm có %d bản ghi, đã đưa vào %d dòng", n, sent)
	}
}
