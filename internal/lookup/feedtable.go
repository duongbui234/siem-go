package lookup

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Bảng của danh sách tải (LLD 12 mục 3.11.2, ADR-0056): bản được nhận gần nhất của mỗi danh sách được cất riêng, và
// bảng tra là phép ghép của mọi danh sách đang bật. Ghép lại từ đầu mỗi lần thay vì sửa bảng đang có, để tắt một danh
// sách là dải của nó biến mất mà không cần nhớ dải nào của ai.

// Hai cột của một bảng danh sách tải, đứng sau cột khoá. Luật và cảnh báo đọc chúng theo tên, nên đổi tên là đổi hợp
// đồng (ADR-0056).
const (
	FeedSourcesColumn = "nguon"     // tên các danh sách có dải này, cách nhau bằng dấu phẩy
	FeedAddedColumn   = "ngay_them" // ngày dải vào bảng lần đầu, UTC, dạng 2006-01-02
)

// namedRanges là bản được nhận của một danh sách đang bật.
type namedRanges struct {
	name   string
	ranges []netip.Prefix
}

// feedShape kiểm def nhận được dữ liệu của một danh sách tải: khoá là địa chỉ, và đúng hai cột của hợp đồng.
func feedShape(def Definition) error {
	if def.Kind != KindIP || !slices.Equal(def.Columns, []string{FeedSourcesColumn, FeedAddedColumn}) {
		return fmt.Errorf("table %s cannot take a download list: it must hold ip keys with the columns %s and %s",
			def.Name, FeedSourcesColumn, FeedAddedColumn)
	}
	return nil
}

// feedColumns trả tên cột của một bảng danh sách tải khai bởi def, cột khoá đứng đầu.
func feedColumns(def Definition) []string { return append([]string{def.Key}, def.Columns...) }

// keyOf viết một dải thành khoá của bảng IP, đúng dạng mà Kind.normalizeKey cho: địa chỉ đơn không mang "/32".
func keyOf(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// mergeLists ghép lists thành một bản của bảng def. Dải có ở nhiều danh sách ra một dòng mang tên mọi danh sách đó.
// ngay_them của một khoá chép từ previous khi khoá đã có ở đó, không thì là today; previous nil, hay là bảng nạp tay
// có cột khác, thì mọi khoá là today. Cùng đầu vào cho cùng byte, không theo thứ tự của lists: nhờ vậy lượt không có gì
// đổi ra đúng băm cũ và không phát hành bản mới.
//
// Hai dải lồng nhau là hai dòng, và phép tra lấy dải hẹp nhất, nên nguon của một địa chỉ chỉ kể các danh sách mang đúng
// dải đó.
func mergeLists(def Definition, lists []namedRanges, previous *Table, today time.Time) (*Table, error) {
	columns := feedColumns(def)
	added := map[string]string{}
	if previous != nil && slices.Equal(previous.columns, columns) {
		for i := range previous.Len() {
			row := previous.Row(i)
			added[row[0]] = row[2]
		}
	}
	sources := map[string][]string{}
	for _, list := range lists {
		for _, p := range list.ranges {
			key := keyOf(p)
			if !slices.Contains(sources[key], list.name) {
				sources[key] = append(sources[key], list.name)
			}
		}
	}
	if len(sources) > MaxRows {
		return nil, fmt.Errorf("the lists hold %d ranges together, the limit is %d", len(sources), MaxRows)
	}
	keys := make([]string, 0, len(sources))
	for key := range sources {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var body strings.Builder
	body.WriteString(strings.Join(columns, "\t"))
	body.WriteByte('\n')
	date := today.UTC().Format(time.DateOnly)
	for _, key := range keys {
		names := sources[key]
		slices.Sort(names)
		when, known := added[key]
		if !known {
			when = date
		}
		body.WriteString(key + "\t" + strings.Join(names, ",") + "\t" + when + "\n")
		if body.Len() > MaxSize {
			return nil, fmt.Errorf("the lists make a table larger than %d bytes", MaxSize)
		}
	}
	return build(def.Name, def.Kind, body.String())
}

// encodeRanges nén bản được nhận của một danh sách để cất: gzip, mỗi dòng một dải.
func encodeRanges(ranges []netip.Prefix) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	for _, p := range ranges {
		if _, err := io.WriteString(w, keyOf(p)+"\n"); err != nil {
			return nil, fmt.Errorf("compress a list: %w", err)
		}
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("compress a list: %w", err)
	}
	return buf.Bytes(), nil
}

// decodeRanges đọc lại một khối encodeRanges đã ghi, với cùng trần như lúc tải: khối nằm trong PostgreSQL nhưng do jobs
// ghi, nên vẫn không được làm hết bộ nhớ hay mang dạng lạ. Lỗi không chứa chữ nào của khối.
func decodeRanges(compressed []byte) ([]netip.Prefix, error) {
	r, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("stored list: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("stored list: decompress: %w", err)
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("stored list: larger than %d bytes", MaxSize)
	}
	var out []netip.Prefix
	for line := range strings.Lines(string(data)) {
		p, err := parsePrefix(strings.TrimSuffix(line, "\n"))
		if err != nil {
			return nil, errors.New("stored list: a line is not an address or a range")
		}
		if len(out) == MaxRows {
			return nil, fmt.Errorf("stored list: more than %d ranges", MaxRows)
		}
		out = append(out, p)
	}
	return out, nil
}
