//go:build integration

package storage_test

import (
	"slices"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestEvents_FieldsSeen: mỗi nhóm (nguồn, parser, lớp, kênh) ra đúng các trường mà sự kiện của nó mang: cột đã chuẩn hoá
// có giá trị, khoá unmapped kể cả khoá rỗng giá trị, và kênh Windows. Sự kiện vào kho trước quãng, và tín hiệu, không
// được tính; trường mà sự kiện không mang (cổng 0, địa chỉ "::") không được ghi (ADR-0059).
func TestEvents_FieldsSeen(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	put := func(columns, values string) {
		testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (time, received_at, expires_at, "+columns+
			") VALUES (now64(3), now64(3), now() + 864000, "+values+")")
	}
	const cols = "source_id, parser, class_uid, ingest_time, user_name, src_ip, src_port, unmapped_json"
	put(cols, `'win', 'windows', 1007, now64(3), '', toIPv6('10.0.0.1'), 0, '{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":"1"}'`)
	put(cols, `'win', 'windows', 1007, now64(3), 'bob', toIPv6('::'), 51000, '{"Channel":"Microsoft-Windows-Sysmon/Operational","Image":"x"}'`)
	put(cols, `'win', 'windows', 0, now64(3), '', toIPv6('::'), 0, '{"Channel":"System"}'`)
	put(cols, `'bastion', 'sshd', 3002, now64(3), 'root', toIPv6('::'), 0, ''`)
	put(cols, `'cu', 'sshd', 3002, now64(3) - INTERVAL 2 HOUR, 'root', toIPv6('::'), 0, ''`)
	put(cols, `'findings', 'sshd', 2004, now64(3), 'root', toIPv6('::'), 0, ''`)

	now, err := e.Now(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	groups, err := e.FieldsSeen(t.Context(), query.TimeRange{From: now.Add(-time.Hour), To: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	type key struct {
		source, parser string
		class          uint32
		channel        string
	}
	got := map[key][]string{}
	for _, g := range groups {
		slices.Sort(g.Fields)
		got[key{g.SourceID, g.Parser, g.Class, g.Channel}] = g.Fields
		if ago := now.Sub(g.LastSeen); ago < -time.Minute || ago > 5*time.Minute {
			t.Errorf("LastSeen of %s cách giờ kho %s", g.SourceID, ago)
		}
	}
	want := map[key][]string{
		{"bastion", "sshd", 3002, ""}:   {"user.name"},
		{"win", "windows", 0, "System"}: {"unmapped.Channel"},
		{"win", "windows", 1007, "Microsoft-Windows-Sysmon/Operational"}: {
			"src_endpoint.ip", "src_endpoint.port",
			"unmapped.Channel", "unmapped.EventID", "unmapped.Image", "user.name",
		},
	}
	if len(got) != len(want) {
		t.Errorf("FieldsSeen ra %d nhóm, muốn %d: %v", len(got), len(want), got)
	}
	for k, fields := range want {
		if !slices.Equal(got[k], fields) {
			t.Errorf("nhóm %v = %q, muốn %q", k, got[k], fields)
		}
	}
}
