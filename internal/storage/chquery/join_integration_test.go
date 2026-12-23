//go:build integration

package chquery_test

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// stored là một dòng đọc lại từ bảng events: ba phần của sự kiện và địa chỉ nguồn.
type stored struct {
	raw, ocsf, unmapped string
	srcIP               netip.Addr
}

// insertRead ghi các dòng bằng bộ ghi, đọc lại bằng tài khoản đọc theo thứ tự event_id.
func insertRead(t *testing.T, ids []string, raw [][]byte, ocsf, unmapped []string, srcIP [][16]byte) []stored {
	t.Helper()
	db := chtest.Database(t)
	now := time.Now().UTC()
	n := len(ids)
	received, expires := make([]time.Time, n), make([]time.Time, n)
	for i := range n {
		received[i], expires[i] = now, now.Add(72*time.Hour)
	}
	err := inserter(t, writerConfig(db)).Insert(t.Context(), "events", "token", []chquery.Column{
		{Name: "event_id", Values: ids},
		{Name: "received_at", Values: received},
		{Name: "expires_at", Values: expires},
		{Name: "src_ip", Values: srcIP},
		{Name: "raw_data", Values: raw},
		{Name: "ocsf_json", Values: ocsf},
		{Name: "unmapped_json", Values: unmapped},
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}

	client, err := chquery.Open(t.Context(), chtest.Config(db, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	rows, err := client.Query(t.Context(), "SELECT raw_data, ocsf_json, unmapped_json, src_ip FROM events ORDER BY event_id", nil)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []stored
	for rows.Next() {
		var s stored
		if err := rows.Scan(&s.raw, &s.ocsf, &s.unmapped, &s.srcIP); err != nil {
			t.Fatalf("Scan: %v", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil || len(out) != n {
		t.Fatalf("đọc được %d dòng (err %v), muốn %d", len(out), err, n)
	}
	return out
}

// Dòng gốc có NUL và byte không phải UTF-8 đọc lại đúng từng byte từ cột raw_data; ghép với
// ocsf_json và unmapped_json thì ra sự kiện đầy đủ, byte hỏng thành U+FFFD.
func TestStorage_RawRoundTrip(t *testing.T) {
	t.Parallel()
	line := []byte("<38>Dec 22 08:00:01 web01 sshd[1]: Failed password for \x00\xff\xfe\"<x>& from 203.0.113.9")
	got := insertRead(t,
		[]string{"aaaaaaaaaaaaaaaa"}, [][]byte{line},
		[]string{`{"class_uid":3002,"type_uid":300201}`}, []string{`{"proc_id":"1"}`}, make([][16]byte, 1))[0]

	if got.raw != string(line) {
		t.Errorf("raw_data = %q, muốn đúng từng byte %q", got.raw, line)
	}
	full, err := chquery.JoinOCSF([]byte(got.ocsf), []byte(got.raw), []byte(got.unmapped))
	if err != nil {
		t.Fatalf("JoinOCSF: %v", err)
	}
	var ev struct {
		ClassUID int               `json:"class_uid"`
		RawData  string            `json:"raw_data"`
		Unmapped map[string]string `json:"unmapped"`
	}
	if err := json.Unmarshal(full, &ev); err != nil {
		t.Fatalf("sự kiện ghép không phải JSON: %v: %s", err, full)
	}
	want := "<38>Dec 22 08:00:01 web01 sshd[1]: Failed password for \x00\uFFFD\uFFFD\"<x>& from 203.0.113.9"
	if ev.ClassUID != 3002 || ev.RawData != want || ev.Unmapped["proc_id"] != "1" {
		t.Errorf("sự kiện ghép = %+v, muốn class_uid 3002, raw_data %q, proc_id 1", ev, want)
	}
}

// Không có địa chỉ thì chữ rỗng; địa chỉ IPv4 hiện dạng IPv4, kể cả 0.0.0.0 thật; IPv6 rút gọn.
func TestStorage_IPMissingVsMapped(t *testing.T) {
	t.Parallel()
	tests := []struct {
		id   string
		ip   [16]byte
		want string
	}{
		{"aaaaaaaaaaaaaaaa", [16]byte{}, ""},
		{"bbbbbbbbbbbbbbbb", netip.MustParseAddr("::ffff:203.0.113.9").As16(), "203.0.113.9"},
		{"cccccccccccccccc", netip.MustParseAddr("::ffff:0.0.0.0").As16(), "0.0.0.0"},
		{"dddddddddddddddd", netip.MustParseAddr("2001:db8::9").As16(), "2001:db8::9"},
	}
	n := len(tests)
	ids, ips, empty := make([]string, n), make([][16]byte, n), make([]string, n)
	for i, tc := range tests {
		ids[i], ips[i] = tc.id, tc.ip
	}
	got := insertRead(t, ids, make([][]byte, n), empty, empty, ips)
	for i, tc := range tests {
		if s := chquery.IPText(got[i].srcIP); s != tc.want {
			t.Errorf("IPText(%s) = %q, muốn %q", got[i].srcIP, s, tc.want)
		}
	}
}
