package lookup_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/lookup"
)

// v4 đổi một số 32 bit thành địa chỉ IPv4.
func v4(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

// read đọc csv thành một bảng loại kind, dừng bài khi tệp bị từ chối.
func read(t testing.TB, kind lookup.Kind, csv string) *lookup.Table {
	t.Helper()
	table, err := lookup.ReadCSV(strings.NewReader(csv), "thu", kind)
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// hit trả ô thứ hai của dòng mà value khớp, hay "-" khi không khớp.
func hit(table *lookup.Table, value string) string {
	row, ok := table.Find(value)
	if !ok {
		return "-"
	}
	return table.Row(row)[1]
}

// TestFind_IP: dải hẹp nhất thắng, kể cả khi lồng ba tầng, chạm mép trên của không gian địa chỉ, và ở IPv6; IPv4 viết ở
// dạng bọc IPv6 là cùng một địa chỉ; địa chỉ thiếu ("::", rỗng) không khớp gì.
func TestFind_IP(t *testing.T) {
	t.Parallel()
	table := read(t, lookup.KindIP, "dia_chi,nhan\n"+
		"10.0.0.0/8,rong\n"+
		"10.1.0.0/16,giua\n"+
		"10.1.2.3,mot\n"+
		"10.1.255.255,mep\n"+
		"255.255.255.255,cuoi4\n"+
		"2001:db8::/32,sau\n"+
		"2001:db8:0:1::/64,sau_hep\n"+
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,cuoi6\n")
	for value, want := range map[string]string{
		"9.255.255.255":   "-",
		"10.0.0.0":        "rong",
		"10.0.255.255":    "rong",
		"10.1.0.0":        "giua",
		"10.1.2.2":        "giua",
		"10.1.2.3":        "mot",
		"10.1.2.4":        "giua",
		"10.1.255.255":    "mep",
		"10.2.0.0":        "rong",
		"10.255.255.255":  "rong",
		"11.0.0.0":        "-",
		"::ffff:10.1.2.3": "mot",
		"255.255.255.255": "cuoi4",
		"2001:db8::1":     "sau",
		"2001:db8:0:1::9": "sau_hep",
		"2001:db8:0:2::9": "sau",
		"2001:db9::":      "-",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": "cuoi6",
		"::":         "-",
		"":           "-",
		"10.1.2.300": "-",
		"may-chu":    "-",
	} {
		if got := hit(table, value); got != want {
			t.Errorf("Find(%q) = %s, want %s", value, got, want)
		}
	}
}

// TestFind_Text: tên miền gập chữ và dấu chấm cuối; băm và chữ thường gập chữ ASCII, còn khoảng trắng và chữ ngoài ASCII
// thì so đúng từng byte.
func TestFind_Text(t *testing.T) {
	t.Parallel()
	tests := []struct {
		kind    lookup.Kind
		csv     string
		matches []string
		misses  []string
	}{
		{
			lookup.KindDomain, "ten,n\nEvil.Example.,x\n",
			[]string{"evil.example", "EVIL.example.", "evil.EXAMPLE"},
			[]string{"a.evil.example", "evil.exampl", "evil.example..", ""},
		},
		{lookup.KindHash, "bam,n\nABCDEF0123,x\n", []string{"abcdef0123", "AbCdEf0123"}, []string{"abcdef012", "abcdef0123."}},
		{
			lookup.KindText, "ten,n\nAdministrator,x\n",
			[]string{"Administrator", "administrator", "ADMINISTRATOR"},
			[]string{"Administrator ", "admin"},
		},
		{lookup.KindText, "ten,n\nĐức,x\n", []string{"Đức", "ĐứC"}, []string{"đức"}},
	}
	for _, tt := range tests {
		table := read(t, tt.kind, tt.csv)
		for _, v := range tt.matches {
			if hit(table, v) != "x" {
				t.Errorf("%s: %q should match", tt.kind, v)
			}
		}
		for _, v := range tt.misses {
			if hit(table, v) != "-" {
				t.Errorf("%s: %q should not match", tt.kind, v)
			}
		}
	}
}

// TestFind_AgainstBruteForce: trên hàng nghìn dải ngẫu nhiên lồng nhau dày (chọn trong một vùng hẹp để chúng đè nhau),
// phép tra bằng đoạn trải phẳng cho đúng dòng mà cách thử mọi dải cho ra.
func TestFind_AgainstBruteForce(t *testing.T) {
	t.Parallel()
	for seed := range uint64(20) {
		rng := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // G404: cần lặp lại được, không phải bí mật
		// Địa chỉ nằm trong 10.0.0.0/22, để hai trăm dải chạm và lồng nhau nhiều.
		addr := func() netip.Addr { return v4(10<<24 | rng.Uint32N(1<<10)) }
		var prefixes []netip.Prefix
		for range 200 {
			p := netip.PrefixFrom(addr(), 20+rng.IntN(13)).Masked()
			if !slices.Contains(prefixes, p) {
				prefixes = append(prefixes, p)
			}
		}
		var csv strings.Builder
		csv.WriteString("dia_chi,dai\n")
		for _, p := range prefixes {
			fmt.Fprintf(&csv, "%s,%s\n", p, p)
		}
		table := read(t, lookup.KindIP, csv.String())
		for range 2000 {
			a := addr()
			want := "-"
			best := -1
			for _, p := range prefixes {
				if p.Contains(a) && p.Bits() > best {
					best, want = p.Bits(), p.String()
				}
			}
			if got := hit(table, a.String()); got != want {
				t.Fatalf("seed %d: Find(%s) = %s, want %s", seed, a, got, want)
			}
		}
	}
}

// TestReadCSV_Rejects: mỗi lỗi của tệp được từ chối với lời nói đủ để sửa, và không trả về bảng nào.
func TestReadCSV_Rejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, csv string
		kind      lookup.Kind
		want      string
	}{
		{"rỗng", "", lookup.KindText, "the file is empty"},
		{"tên cột lạ", "Tên,n\n", lookup.KindText, `column "Tên"`},
		{"trùng cột", "a,a\n", lookup.KindText, "appears twice"},
		{"thiếu ô", "a,b\nx\n", lookup.KindText, "wrong number of fields"},
		{"trùng khoá", "a,b\nx,1\ny,2\nx,3\n", lookup.KindText, "lines 2 and 4 have the same key"},
		{"trùng sau chuẩn hoá", "a\nEvil.example\nevil.example.\n", lookup.KindDomain, "lines 2 and 3 have the same key"},
		{"trùng chỉ khác hoa thường", "a,b\nAn,1\nan,2\n", lookup.KindText, "lines 2 and 3 have the same key"},
		{"địa chỉ và dải một máy", "a\n10.0.0.1\n10.0.0.1/32\n", lookup.KindIP, "the same key"},
		{"bit thừa", "a\n10.0.0.1/8\n", lookup.KindIP, "write 10.0.0.0/8"},
		{"trùm IPv4", "a\n::/0\n", lookup.KindIP, "covers every IPv4 address"},
		{"trùm IPv4 ở 80 bit", "a\n::/80\n", lookup.KindIP, "covers every IPv4 address"},
		{"có vùng", "a\nfe80::1%eth0\n", lookup.KindIP, "zone"},
		{"không phải địa chỉ", "a\nmay-chu\n", lookup.KindIP, "line 2, column a: this is not an address"},
		{"tên miền ngoài ASCII", "a\nví.vn\n", lookup.KindDomain, "punycode"},
		{"ký tự đại diện", "a\n*.evil.example\n", lookup.KindDomain, "wildcards"},
		{"chấm đầu", "a\n.evil.example\n", lookup.KindDomain, "full name"},
		{"hai chấm cuối", "a\nevil.example..\n", lookup.KindDomain, "full name"},
		{"băm không phải hex", "a\nxyz\n", lookup.KindHash, "hex"},
		{"khoá rỗng", "a,b\n,1\n", lookup.KindText, "the key is empty"},
		{"xuống dòng trong ô", "a,b\nx,\"một\nhai\"\n", lookup.KindText, "control character"},
		{"tab trong ô", "a,b\nx,m\th\n", lookup.KindText, "control character"},
		{"không phải UTF-8", "a,b\nx,\xff\n", lookup.KindText, "UTF-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			table, err := lookup.ReadCSV(strings.NewReader(tt.csv), "thu", tt.kind)
			if err == nil || table != nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %v, want one that says %q and no table", err, tt.want)
			}
		})
	}
}

// TestReadCSV_Forms: dấu BOM của Excel, dòng ghi chú, xuống dòng kiểu Windows và cách viết địa chỉ khác nhau đều được
// đưa về một dạng; bản ra không phụ thuộc thứ tự dòng trong tệp.
func TestReadCSV_Forms(t *testing.T) {
	t.Parallel()
	a := read(t, lookup.KindIP, "\ufeffdia_chi,ghi_chu\r\n# máy quét\r\n::ffff:192.0.2.7,a\r\n10.0.0.0/24,b\r\n2001:DB8:0::/48,c\r\n")
	b := read(t, lookup.KindIP, "dia_chi,ghi_chu\n2001:db8::/48,c\n10.0.0.0/24,b\n192.0.2.7/32,a\n")
	if a.Sum() != b.Sum() {
		t.Error("the same table written two ways gives two versions")
	}
	var out bytes.Buffer
	if err := a.WriteCSV(&out); err != nil {
		t.Fatal(err)
	}
	if want := "dia_chi,ghi_chu\n10.0.0.0/24,b\n192.0.2.7,a\n2001:db8::/48,c\n"; out.String() != want {
		t.Errorf("stored as %q, want %q", out.String(), want)
	}
}

// TestWriteCSV_ReadsBack: thứ WriteCSV ghi ra được ReadCSV đọc lại thành đúng bản đó, kể cả khoá bắt đầu bằng "#", có
// dấu phẩy, ngoặc kép hay khoảng trắng đầu.
func TestWriteCSV_ReadsBack(t *testing.T) {
	t.Parallel()
	table := read(t, lookup.KindText, "khoa,n\n\"#1\",a\n\"x,y\",b\n\"nói \"\"ờ\"\"\",c\n\" đầu\",d\nthường,\n")
	var out bytes.Buffer
	if err := table.WriteCSV(&out); err != nil {
		t.Fatal(err)
	}
	again := read(t, lookup.KindText, out.String())
	if again.Sum() != table.Sum() || again.Len() != 5 {
		t.Errorf("read back %d rows of\n%s", again.Len(), out.String())
	}
}

// TestDecode: bản cất rồi dựng lại tra ra như cũ; băm sai, khối hỏng hay nội dung không đúng dạng đều bị từ chối.
func TestDecode(t *testing.T) {
	t.Parallel()
	table := read(t, lookup.KindIP, "a,b\n10.0.0.0/8,x\n")
	stored, err := table.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sum := table.Sum()
	again, err := lookup.Decode("thu", lookup.KindIP, stored, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if hit(again, "10.9.9.9") != "x" || !slices.Equal(again.Columns(), []string{"a", "b"}) {
		t.Errorf("decoded %v", again.Columns())
	}
	bad := sum
	bad[0] ^= 1
	if _, err := lookup.Decode("thu", lookup.KindIP, stored, bad[:]); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("wrong checksum: %v", err)
	}
	if _, err := lookup.Decode("thu", lookup.KindIP, stored[:len(stored)-4], sum[:]); err == nil {
		t.Error("a cut block was accepted")
	}
}

// TestDecode_KeyNotStoredForm: một bản cất có khoá chữ còn chữ hoa (ghi trước khi khoá text gập chữ) bị từ chối kèm
// cách sửa, thay vì nạp được mà dòng đó không bao giờ khớp.
func TestDecode_KeyNotStoredForm(t *testing.T) {
	t.Parallel()
	const body = "ten\tn\nAdministrator\tx\n"
	var stored bytes.Buffer
	w := gzip.NewWriter(&stored)
	if _, err := io.WriteString(w, body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	_, err := lookup.Decode("thu", lookup.KindText, stored.Bytes(), sum[:])
	if err == nil || !strings.Contains(err.Error(), "load the table again") {
		t.Errorf("Decode = %v, want an error that says to load the table again", err)
	}
}

// TestReadCSV_Limits_INV10: bản quá một triệu dòng, quá 20 cột, hay có ô quá 1 KB bị từ chối.
func TestReadCSV_Limits_INV10(t *testing.T) {
	t.Parallel()
	columns := make([]string, lookup.MaxColumns+1)
	for i := range columns {
		columns[i] = fmt.Sprintf("c%d", i)
	}
	var rows strings.Builder
	rows.WriteString("a\n")
	for i := range lookup.MaxRows + 1 {
		fmt.Fprintf(&rows, "%d\n", i)
	}
	for name, csv := range map[string]string{
		"cột":  strings.Join(columns, ",") + "\n",
		"ô":    "a\n" + strings.Repeat("x", lookup.MaxCell+1) + "\n",
		"dòng": rows.String(),
		"tệp":  "a\n" + strings.Repeat("#\n", lookup.MaxSize/2),
	} {
		if _, err := lookup.ReadCSV(strings.NewReader(csv), "thu", lookup.KindText); err == nil {
			t.Errorf("%s: a table over the limit was accepted", name)
		}
	}
}

// TestShipped: ba bảng đi kèm đọc được, đúng loại và cột khoá mà luật và tài liệu dựa vào.
func TestShipped(t *testing.T) {
	t.Parallel()
	definitions, err := lookup.Shipped(content.Lookups)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range definitions {
		got = append(got, fmt.Sprintf("%s:%s:%s", d.Name, d.Kind, d.Key))
	}
	want := []string{"dia_chi_mien:ip:dia_chi", "ip_xau:ip:dia_chi", "may_quan_trong:domain:may", "tai_khoan_quan_tri:text:tai_khoan"}
	if !slices.Equal(got, want) {
		t.Errorf("shipped tables %v, want %v", got, want)
	}
}

// FuzzReadCSV: tệp bất kỳ không làm panic; tệp được nhận thì cất rồi dựng lại cho cùng băm, và ghi ra CSV rồi đọc lại
// cũng cho cùng băm. Danh sách tải (ticket 32) đưa byte của người lạ vào đúng hàm này.
func FuzzReadCSV(f *testing.F) {
	f.Add("a,b\nx,1\n", uint8(0))
	f.Add("a\n10.0.0.0/8\n10.1.0.0/16\n::1\n", uint8(1))
	f.Add("\ufeffa\n# c\nEvil.Example.\n", uint8(2))
	f.Add("a\n\"#\"\n", uint8(0))
	f.Add("a\n/\n", uint8(0))
	kinds := []lookup.Kind{lookup.KindText, lookup.KindIP, lookup.KindDomain, lookup.KindHash}
	f.Fuzz(func(t *testing.T, csv string, k uint8) {
		kind := kinds[int(k)%len(kinds)]
		table, err := lookup.ReadCSV(strings.NewReader(csv), "thu", kind)
		if err != nil {
			return
		}
		stored, err := table.Encode()
		if err != nil {
			t.Fatal(err)
		}
		sum := table.Sum()
		if _, err := lookup.Decode("thu", kind, stored, sum[:]); err != nil {
			t.Fatalf("an accepted table cannot be decoded: %v", err)
		}
		var out bytes.Buffer
		if err := table.WriteCSV(&out); err != nil {
			t.Fatal(err)
		}
		again, err := lookup.ReadCSV(&out, "thu", kind)
		if err != nil || again.Sum() != sum {
			t.Fatalf("written as CSV and read back: %v\n%q", err, out.String())
		}
		for row := range table.Len() {
			// Khoá của một dòng luôn tra ra được chính nó; dải địa chỉ thì tra bằng địa chỉ đầu của nó.
			key := table.Row(row)[0]
			if kind == lookup.KindIP {
				if key, _, _ = strings.Cut(key, "/"); key == "::" {
					continue // "::" là dạng của địa chỉ thiếu, không bao giờ được tra
				}
			}
			if _, ok := table.Find(key); !ok {
				t.Fatalf("row %d: its own key %q is not found", row, key)
			}
		}
	})
}

// BenchmarkFind_IP đo một lần tra trong một triệu địa chỉ, kèm bộ nhớ để dựng bảng.
func BenchmarkFind_IP(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: cần lặp lại được
	var csv strings.Builder
	csv.WriteString("a\n")
	seen := map[uint32]bool{}
	for len(seen) < lookup.MaxRows {
		if n := rng.Uint32(); !seen[n] {
			seen[n] = true
			csv.WriteString(v4(n).String())
			csv.WriteByte('\n')
		}
	}
	table := read(b, lookup.KindIP, csv.String())
	probes := make([]string, 4096)
	for i := range probes {
		probes[i] = v4(rng.Uint32()).String()
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		table.Find(probes[i&4095])
		i++
	}
}
