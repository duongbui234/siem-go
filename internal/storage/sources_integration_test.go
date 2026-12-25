//go:build integration

package storage_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestLastReceived: giờ nhận mới nhất của từng nguồn, chỉ trong phần vào kho từ since; log cũ mà mới vào kho vẫn được thấy. Đếm log hỏng nhìn cùng một quãng và nêu loại hay gặp nhất.
func TestLastReceived(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	put := func(source, received, stored, broken string, n string) {
		testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (source_id, time, received_at, expires_at, ingest_time, parse_error) SELECT '"+source+"', now64(3), now64(3) - INTERVAL "+received+
			", now() + 864000, now64(3) - INTERVAL "+stored+", '"+broken+"' FROM numbers("+n+")")
	}
	put("bastion", "5 MINUTE", "4 MINUTE", "", "3")
	put("bastion", "1 MINUTE", "30 SECOND", "syntax", "1")
	put("tre", "3 HOUR", "1 MINUTE", "too_big", "1")
	put("tre", "3 HOUR", "1 MINUTE", "syntax", "2")
	put("cu", "2 HOUR", "2 HOUR", "", "1")

	last, until, err := e.LastReceived(t.Context(), time.Now().Add(-10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if ago := time.Since(until); ago < -time.Minute || ago > time.Minute {
		t.Errorf("until cách bây giờ %s", ago)
	}
	if len(last) != 2 {
		t.Fatalf("LastReceived = %v, muốn bastion và tre", last)
	}
	for source, want := range map[string]time.Duration{"bastion": time.Minute, "tre": 3 * time.Hour} {
		if ago := time.Since(last[source]); ago < want-time.Second || ago > want+time.Minute {
			t.Errorf("%s gửi lần cuối %s trước, muốn %s", source, ago, want)
		}
	}
	got, err := e.SourceErrors(t.Context(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]storage.SourceErrors{"bastion": {Events: 4, Broken: 1, Kind: "syntax"}, "tre": {Events: 3, Broken: 3, Kind: "syntax"}}, got); diff != "" {
		t.Errorf("SourceErrors (-muốn +được):\n%s", diff)
	}
}
