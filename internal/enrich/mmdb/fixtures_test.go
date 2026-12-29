package mmdb

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// stage là bước mà một tệp thử phải dừng: mở, tra, giải mã, hay đi hết.
type stage string

const (
	stageOpen   stage = "open"
	stageLookup stage = "lookup"
	stageDecode stage = "decode"
	stageOK     stage = "ok"
)

// run mở tệp, tra ip và giải mã cả bản ghi, rồi trả bước đã dừng, lỗi của bước đó và giá trị giải mã được. Không tìm
// thấy địa chỉ thì là stageOK với giá trị nil.
func run(path, ip string) (stage, any, error) {
	r, err := Open(path)
	if err != nil {
		return stageOpen, nil, err
	}
	rec, found, err := r.Lookup(netip.MustParseAddr(ip))
	if err != nil {
		return stageLookup, nil, err
	}
	if !found {
		return stageOK, nil, nil
	}
	v, err := rec.Decode()
	if err != nil {
		return stageDecode, nil, err
	}
	return stageOK, v, nil
}

// TestMMDB_BadData chạy mọi tệp hỏng của MaxMind, mỗi tệp theo đúng điều README của bộ tệp đó nói về nó. Ngoài kết quả
// đúng, không tệp nào được làm panic; mọi lỗi phải bọc ErrCorrupt để người gọi phân biệt được tệp hỏng với đĩa hỏng.
func TestMMDB_BadData(t *testing.T) {
	cases := []struct {
		file string
		ip   string // mặc định 1.2.3.4
		want stage
		json string // giá trị giải mã khi stageOK và có bản ghi
	}{
		// Mở được, dữ liệu đúng: kết quả phải ra đúng, không được từ chối nhầm.
		{file: "libmaxminddb-data-section-empty.mmdb", want: stageOK},
		{file: "libmaxminddb-data-section-1-byte.mmdb", want: stageOK, json: `{}`},
		{file: "libmaxminddb-data-section-2-bytes.mmdb", want: stageOK, json: `"a"`},
		{file: "libmaxminddb-data-ends-at-metadata-marker.mmdb", want: stageOK, json: `"YWI="`},
		{file: "libmaxminddb-data-contains-metadata-marker.mmdb", want: stageOK, json: `"q83vTWF4TWluZC5jb20="`},
		{file: "libmaxminddb-pointers-to-scalars.mmdb", ip: "0.0.0.0", want: stageOK, json: `{"array":[0],"boolean":false,"uint16":0}`},
		{file: "libmaxminddb-pointers-to-scalars.mmdb", ip: "128.0.0.0", want: stageOK, json: `false`},
		{file: "libmaxminddb-pointers-to-scalars.mmdb", ip: "192.0.0.0", want: stageOK, json: `0`},
		{file: "libmaxminddb-pointers-to-scalars.mmdb", ip: "64.0.0.0", want: stageOK},
		{file: "libmaxminddb-uint64-max-epoch.mmdb", want: stageOK, json: `{"ip":"test"}`},
		{file: "libmaxminddb-empty-array-last-in-metadata.mmdb", want: stageOK, json: `{"ip":"test"}`},
		{file: "libmaxminddb-empty-map-last-in-metadata.mmdb", want: stageOK, json: `{"ip":"test"}`},
		{file: "libmaxminddb-corrupt-search-tree.mmdb", want: stageOK, json: `{"ip":"test"}`},
		// Không được mở.
		{file: "libmaxminddb-no-data-separator.mmdb", want: stageOpen},
		{file: "libmaxminddb-short-data-separator.mmdb", want: stageOpen},
		{file: "libmaxminddb-no-search-tree.mmdb", want: stageOpen},
		{file: "libmaxminddb-metadata-marker-only.mmdb", want: stageOpen},
		{file: "libmaxminddb-metadata-truncated-size.mmdb", want: stageOpen},
		{file: "libmaxminddb-major-version-3.mmdb", want: stageOpen},
		{file: "libmaxminddb-offset-integer-overflow.mmdb", want: stageOpen},
		{file: "libmaxminddb-repeated-metadata-key.mmdb", want: stageOpen},
		{file: "libmaxminddb-repeated-node-count.mmdb", want: stageOpen},
		{file: "libmaxminddb-repeated-pointer-key.mmdb", want: stageOpen},
		{file: "libmaxminddb-repeated-description-key.mmdb", want: stageOpen},
		{file: "libmaxminddb-non-string-description-key.mmdb", want: stageOpen},
		{file: "bad-unicode-in-map-key.mmdb", want: stageOpen},
		{file: "cyclic-data-structure.mmdb", want: stageOpen},
		{file: "invalid-bytes-length.mmdb", want: stageOpen},
		{file: "invalid-data-record-offset.mmdb", want: stageOpen},
		{file: "invalid-map-key-length.mmdb", want: stageOpen},
		{file: "invalid-string-length.mmdb", want: stageOpen},
		{file: "metadata-is-an-uint128.mmdb", want: stageOpen},
		{file: "unexpected-bytes.mmdb", want: stageOpen},
		// Tra phải lỗi: cây sai.
		{file: "libmaxminddb-record-points-at-metadata-marker.mmdb", ip: "128.0.0.1", want: stageLookup},
		{file: "libmaxminddb-search-tree-deeper-than-address.mmdb", want: stageLookup},
		{file: "libmaxminddb-separator-record-max-left.mmdb", want: stageLookup},
		{file: "libmaxminddb-separator-record-min-left.mmdb", want: stageLookup},
		{file: "libmaxminddb-separator-record-min-right.mmdb", ip: "128.0.0.1", want: stageLookup},
		// Tra được, giải mã phải lỗi.
		{file: "libmaxminddb-boolean-size-2.mmdb", want: stageDecode},
		{file: "libmaxminddb-container-type.mmdb", want: stageDecode},
		{file: "libmaxminddb-end-marker-type.mmdb", want: stageDecode},
		{file: "libmaxminddb-extended-type-0.mmdb", want: stageDecode},
		{file: "libmaxminddb-extended-type-9.mmdb", want: stageDecode},
		{file: "libmaxminddb-data-section-truncated-size.mmdb", want: stageDecode},
		{file: "libmaxminddb-data-extends-into-metadata-marker.mmdb", want: stageDecode},
		{file: "libmaxminddb-pointer-into-metadata.mmdb", want: stageDecode},
		{file: "libmaxminddb-deep-array-nesting.mmdb", want: stageDecode},
		{file: "libmaxminddb-deep-nesting.mmdb", want: stageDecode},
		{file: "libmaxminddb-oversized-array.mmdb", want: stageDecode},
		{file: "libmaxminddb-oversized-map.mmdb", want: stageDecode},
		{file: "libmaxminddb-non-string-map-key.mmdb", want: stageDecode},
		{file: "libmaxminddb-non-string-bytes-map-key.mmdb", want: stageDecode},
		{file: "libmaxminddb-non-string-nested-map-key.mmdb", want: stageDecode},
		{file: "libmaxminddb-non-string-pointer-map-key.mmdb", want: stageDecode},
	}

	covered := map[string]bool{}
	for _, c := range cases {
		covered[c.file] = true
		ip := c.ip
		if ip == "" {
			ip = "1.2.3.4"
		}
		t.Run(c.file+"/"+ip, func(t *testing.T) {
			got, value, err := run(filepath.Join("testdata", "maxmind", "bad-data", c.file), ip)
			if got != c.want {
				t.Fatalf("dừng ở %q (%v), muốn %q", got, err, c.want)
			}
			if c.want != stageOK {
				if !errors.Is(err, ErrCorrupt) {
					t.Errorf("err = %v, muốn ErrCorrupt", err)
				}
				return
			}
			if c.json == "" {
				if value != nil {
					t.Errorf("giá trị = %v, muốn không có bản ghi", value)
				}
				return
			}
			var want any
			if err := json.Unmarshal([]byte(c.json), &want); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, viaJSON(t, value)); diff != "" {
				t.Errorf("giá trị lệch (-muốn +nhận):\n%s", diff)
			}
		})
	}

	// Thêm một tệp vào testdata mà quên viết kỳ vọng thì bài đỏ.
	files, err := os.ReadDir(filepath.Join("testdata", "maxmind", "bad-data"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !covered[f.Name()] {
			t.Errorf("tệp %s chưa có kỳ vọng", f.Name())
		}
	}
}

// TestMMDB_Hostile chạy các tệp MaxMind dựng ra để làm bộ đọc nổ tung: con trỏ nhân đôi 40 tầng, chuỗi 64 KiB bị trỏ
// tới 8.192 lần, metadata phình. Mỗi tệp phải dừng ở trần, và nhanh: không có trần thì tệp đầu chạy 2^40 bước.
func TestMMDB_Hostile(t *testing.T) {
	cases := []struct {
		file string
		ip   string
		want stage
	}{
		{file: "MaxMind-DB-test-pointer-decoder-dos.mmdb", ip: "1.2.3.4", want: stageDecode},
		{file: "MaxMind-DB-test-pointer-decoder-dos-ipv6.mmdb", ip: "::1.1.1.0", want: stageDecode},
		{file: "MaxMind-DB-test-payload-amplification-dos-string.mmdb", ip: "1.2.3.4", want: stageDecode},
		{file: "MaxMind-DB-test-decoder-payload-limit-over.mmdb", ip: "1.2.3.4", want: stageDecode},
		{file: "MaxMind-DB-test-metadata-payload-limit.mmdb", ip: "1.2.3.4", want: stageOpen},
		{file: "MaxMind-DB-test-decoder-value-limit-pointer-heavy.mmdb", ip: "1.2.3.4", want: stageOK}, // đúng dưới trần
		{file: "GeoIP2-City-Test-Invalid-Node-Count.mmdb", ip: "1.2.3.4", want: stageOpen},
		{file: "GeoIP2-City-Test-Broken-Double-Format.mmdb", ip: "81.2.69.142", want: stageDecode},
		{file: "MaxMind-DB-test-broken-pointers-24.mmdb", ip: "1.1.1.16", want: stageDecode},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			start := time.Now()
			got, _, err := run(filepath.Join("testdata", "maxmind", c.file), c.ip)
			if got != c.want {
				t.Errorf("dừng ở %q (%v), muốn %q", got, err, c.want)
			}
			if c.want != stageOK && !errors.Is(err, ErrCorrupt) {
				t.Errorf("err = %v, muốn ErrCorrupt", err)
			}
			// Rộng rãi vì -race chậm; không có trần thì tính bằng giờ.
			if spent := time.Since(start); spent > 10*time.Second {
				t.Errorf("mất %v", spent)
			}
		})
	}
}
