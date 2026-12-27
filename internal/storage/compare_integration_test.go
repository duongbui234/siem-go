//go:build integration

package storage_test

import (
	"slices"
	"testing"
)

// Phép so của ticket 18 chạy bằng Go trên kho thật: kho phải đọc đủ cột mà Go cần (log gốc, dns_query,
// unmapped_json, IP), đúng cả khi phép đó đứng trong OR hay NOT cạnh một phép đẩy được (INV-08).
func TestScan_NewComparisons_INV08(t *testing.T) {
	t.Parallel()
	_, events := kho(t, []event{
		{n: 1, user: "root", src: "10.1.1.1", raw: "Failed password for root from 10.1.1.1", class: 3002},
		{n: 2, user: "admin", src: "45.9.1.2", raw: "Accepted password for admin", class: 3002},
		{n: 3, host: "WEB-01", dns: "evil.example", raw: "query evil.example"},
		{n: 4, unmapped: `{"sig":"1010","tags":["web","prod"],"ok":false}`, raw: "đặng failed"},
	})
	for _, tc := range []struct {
		src  string
		want []byte // số thứ tự sự kiện khớp
	}{
		{"failed password", []byte{1}},
		{"failed", []byte{1, 4}},
		{"src_endpoint.ip=10.0.0.0/8", []byte{1}},
		{"src_endpoint.ip!=10.0.0.0/8", []byte{2, 3, 4}},
		{"ioc=45.9.1.2", []byte{2}},
		{"ioc=evil.example", []byte{3}},
		{"device.hostname=web*", []byte{3}},
		{"user.name IN (ROOT, admin)", []byte{1, 2}},
		{`user.name=~"^ad"`, []byte{2}},
		{"raw_data CONTAINS PASSWORD", []byte{1, 2}},
		{"user.name=*", []byte{1, 2}},
		{"unmapped.tags=prod", []byte{4}},
		{"unmapped.ok=false unmapped.sig=1010", []byte{4}},
		{"unmapped.tags!=prod", []byte{1, 2, 3}},
		{"class_uid=3002 OR unmapped.sig=*", []byte{1, 2, 4}},
		{"NOT (class_uid=3002 OR ioc=evil.example)", []byte{4}},
	} {
		t.Run(tc.src, func(t *testing.T) {
			t.Parallel()
			table, err := run(t, events, tc.src)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, row := range table.Rows {
				got = append(got, row[1]) // cột event_id
			}
			var want []string
			for _, n := range tc.want {
				want = append(want, id(n))
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("%q ra %q, muốn %q", tc.src, got, want)
			}
		})
	}
}
