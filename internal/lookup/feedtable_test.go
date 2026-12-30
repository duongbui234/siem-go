package lookup

import (
	"bytes"
	"compress/gzip"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Phần ghép bảng của danh sách tải là hàm thuần và không xuất khẩu, nên bài của nó ở trong gói.

// ipXau là khai của bảng đích, đúng dạng content/lookups/ip_xau.yaml.
var ipXau = Definition{Name: "ip_xau", Kind: KindIP, Key: "dia_chi", Columns: []string{FeedSourcesColumn, FeedAddedColumn}}

// prefixes đọc các dải viết bằng chữ, hỏng bài khi một dải sai.
func prefixes(t testing.TB, texts ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, len(texts))
	for i, s := range texts {
		p, err := parsePrefix(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		out[i] = p
	}
	return out
}

// rows trả mọi dòng của bảng, mỗi dòng nối bằng "|".
func rows(table *Table) []string {
	out := make([]string, table.Len())
	for i := range out {
		out[i] = strings.Join(table.Row(i), "|")
	}
	return out
}

// TestMergeLists: dải có ở hai danh sách ra một dòng mang cả hai tên đã xếp; khoá đã có giữ ngày cũ, khoá mới mang hôm nay
// (UTC); địa chỉ đơn không mang "/32"; thứ tự các danh sách không đổi byte nào; bảng cũ có cột khác thì không chép gì.
func TestMergeLists(t *testing.T) {
	t.Parallel()
	// 23:30 ở UTC-5 đã là ngày hôm sau theo UTC.
	today := time.Date(2026, 12, 30, 23, 30, 0, 0, time.FixedZone("x", -5*3600))
	a := namedRanges{name: "a", ranges: prefixes(t, "45.9.1.0/24", "45.9.2.7/32", "2001:db9::/32")}
	b := namedRanges{name: "b", ranges: prefixes(t, "45.9.1.0/24", "45.9.1.0/24")}

	first, err := mergeLists(ipXau, []namedRanges{b, a}, nil, today)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"2001:db9::/32|a|2026-12-31", "45.9.1.0/24|a,b|2026-12-31", "45.9.2.7|a|2026-12-31"}
	if got := rows(first); !slices.Equal(got, want) {
		t.Errorf("bảng ghép = %v, muốn %v", got, want)
	}
	again, err := mergeLists(ipXau, []namedRanges{a, b}, first, today.Add(72*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if again.Sum() != first.Sum() {
		t.Errorf("không có gì đổi mà băm đổi: %v so với %v", rows(again), rows(first))
	}

	next := namedRanges{name: "a", ranges: prefixes(t, "45.9.1.0/24", "45.9.3.0/24")}
	later, err := mergeLists(ipXau, []namedRanges{next}, first, time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"45.9.1.0/24|a|2026-12-31", "45.9.3.0/24|a|2027-01-05"}
	if got := rows(later); !slices.Equal(got, want) {
		t.Errorf("sau khi đổi danh sách = %v, muốn %v", got, want)
	}

	hand, err := ReadCSV(strings.NewReader("dia_chi,ghi_chu\n45.9.1.0/24,nap tay\n"), "ip_xau", KindIP)
	if err != nil {
		t.Fatal(err)
	}
	over, err := mergeLists(ipXau, []namedRanges{next}, hand, today)
	if err != nil {
		t.Fatal(err)
	}
	if got := rows(over); len(got) != 2 || got[0] != "45.9.1.0/24|a|2026-12-31" {
		t.Errorf("trên bảng nạp tay = %v", got)
	}

	empty, err := mergeLists(ipXau, nil, later, today)
	if err != nil {
		t.Fatal(err)
	}
	if empty.Len() != 0 || !slices.Equal(empty.Columns(), []string{"dia_chi", FeedSourcesColumn, FeedAddedColumn}) {
		t.Errorf("mọi danh sách đã tắt = %d dòng, cột %v", empty.Len(), empty.Columns())
	}
}

// TestFeedShape: chỉ bảng khoá địa chỉ với đúng hai cột của hợp đồng nhận được danh sách tải.
func TestFeedShape(t *testing.T) {
	t.Parallel()
	if err := feedShape(ipXau); err != nil {
		t.Errorf("bảng đúng dạng: %v", err)
	}
	for name, d := range map[string]Definition{
		"khoá không phải địa chỉ": {Name: "x", Kind: KindDomain, Key: "may", Columns: ipXau.Columns},
		"thiếu cột":               {Name: "x", Kind: KindIP, Key: "dia_chi", Columns: []string{FeedSourcesColumn}},
		"cột khác tên":            {Name: "x", Kind: KindIP, Key: "dia_chi", Columns: []string{"nguon", "ngay"}},
	} {
		if err := feedShape(d); err == nil {
			t.Errorf("%s: được nhận", name)
		}
	}
}

// TestEncodeRanges: cất rồi đọc lại ra đúng các dải, cả IPv4, IPv6 và địa chỉ đơn.
func TestEncodeRanges(t *testing.T) {
	t.Parallel()
	in := prefixes(t, "45.9.1.0/24", "45.9.2.7/32", "2001:db9::/32")
	blob, err := encodeRanges(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := decodeRanges(blob)
	if err != nil || !slices.Equal(out, in) {
		t.Errorf("decodeRanges = %v, %v; muốn %v", out, err, in)
	}
}

// TestDecodeRanges_Rejects: khối không phải gzip, dòng lạ, hay bung ra quá trần đều bị từ chối, và lời lỗi không chép chữ
// nào của khối.
func TestDecodeRanges_Rejects(t *testing.T) {
	t.Parallel()
	zipped := func(text string) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(text))
		_ = w.Close()
		return buf.Bytes()
	}
	for name, blob := range map[string][]byte{
		"không phải gzip": []byte("45.9.1.0/24\n"),
		"dòng lạ":         zipped("45.9.1.0/24\nBI-MAT\n"),
		"quá trần":        zipped(strings.Repeat("1.1.1.1\n", MaxSize/8+1)),
	} {
		if _, err := decodeRanges(blob); err == nil {
			t.Errorf("%s: được nhận", name)
		} else if strings.Contains(err.Error(), "BI-MAT") {
			t.Errorf("%s: lỗi chép nội dung: %v", name, err)
		}
	}
}

// FuzzDecodeRanges: khối do jobs ghi vào PostgreSQL có thể là bất cứ gì; đọc nó không được panic, và mọi dải đọc ra phải
// cất lại được thành đúng những dải đó.
func FuzzDecodeRanges(f *testing.F) {
	seed, err := encodeRanges(prefixes(f, "45.9.1.0/24", "2001:db9::1/128"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte("rác"))
	f.Fuzz(func(t *testing.T, blob []byte) {
		got, err := decodeRanges(blob)
		if err != nil {
			return
		}
		again, err := encodeRanges(got)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := decodeRanges(again); err != nil || !slices.Equal(back, got) {
			t.Fatalf("đọc lại khác: %v, %v", back, err)
		}
	})
}
