package lookup

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Table là một bản của một bảng tra, đã nằm trong bộ nhớ và sẵn để tra. Không sửa sau khi dựng, nên nhiều goroutine
// dùng cùng lúc được.
//
// Cả bản là một chuỗi: dòng đầu là tên cột, sau đó mỗi dòng một khoá, ô cách nhau bằng tab, xếp theo khoá. Ô không được
// chứa ký tự điều khiển nên không cần thoát gì. Giữ nguyên một chuỗi thay vì cắt sẵn thành triệu slice: tốn ít bộ nhớ,
// và ô chỉ được cắt ra khi có dòng khớp.
type Table struct {
	name    string
	kind    Kind
	columns []string // columns[0] là cột khoá
	body    string
	rows    []uint32 // vị trí đầu mỗi dòng dữ liệu trong body; body không quá MaxSize nên vừa uint32
	ranges  ranges   // chỉ bảng IP
	sum     [sha256.Size]byte
}

// Name là tên bảng.
func (t *Table) Name() string { return t.name }

// Kind là loại khoá của bảng.
func (t *Table) Kind() Kind { return t.kind }

// Columns trả tên cột của bản này, cột khoá đứng đầu. Trả bản chép để người gọi không sửa được bảng.
func (t *Table) Columns() []string { return slices.Clone(t.columns) }

// Len là số dòng dữ liệu.
func (t *Table) Len() int { return len(t.rows) }

// Sum là SHA-256 của bản chưa nén: dấu để biết hai nơi đang dùng đúng một bản.
func (t *Table) Sum() [sha256.Size]byte { return t.sum }

// line trả dòng dữ liệu thứ i, không kèm dấu xuống dòng.
func (t *Table) line(i int) string {
	rest := t.body[t.rows[i]:]
	return rest[:strings.IndexByte(rest, '\n')]
}

// key trả khoá của dòng thứ i.
func (t *Table) key(i int) string {
	key, _, _ := strings.Cut(t.line(i), "\t")
	return key
}

// Row trả mọi ô của dòng thứ i, ô khoá đứng đầu, i từ 0 tới Len()-1. Mỗi lần gọi cấp một slice mới.
func (t *Table) Row(i int) []string { return strings.Split(t.line(i), "\t") }

// Find tra một giá trị lấy từ sự kiện và trả số dòng khớp. Bảng IP trả dòng của dải hẹp nhất chứa địa chỉ; bảng khác
// trả dòng có khoá bằng giá trị sau khi gập chữ theo loại khoá. Giá trị rỗng, chữ không phải địa chỉ ở bảng IP, và địa
// chỉ "::" (dạng kho ghi địa chỉ thiếu) không khớp gì. Không cấp bộ nhớ khi giá trị đã đúng dạng.
func (t *Table) Find(value string) (row int, ok bool) {
	if value == "" {
		return 0, false
	}
	if t.kind == KindIP {
		a, err := netip.ParseAddr(value)
		if err != nil || a == netip.IPv6Unspecified() {
			return 0, false
		}
		return t.ranges.find(toU128(a))
	}
	want := t.kind.probe(value)
	lo, hi := 0, len(t.rows)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		switch key := t.key(mid); {
		case key < want:
			lo = mid + 1
		case key > want:
			hi = mid
		default:
			return mid, true
		}
	}
	return 0, false
}

// Encode nén bản để cất: gzip của chuỗi mà Sum băm. Băm tính trên bản chưa nén, nên đổi thư viện nén không đổi băm.
func (t *Table) Encode() ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := io.WriteString(w, t.body); err != nil {
		return nil, fmt.Errorf("compress lookup %s: %w", t.name, err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("compress lookup %s: %w", t.name, err)
	}
	return buf.Bytes(), nil
}

// Decode dựng lại một bản từ khối đã cất. sum là băm đã ghi cạnh nó; khác băm, giải nén quá MaxSize, hay nội dung không
// đúng dạng đều là lỗi, và người gọi giữ bản đang có.
func Decode(name string, kind Kind, compressed, sum []byte) (*Table, error) {
	r, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", name, err)
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("lookup %s: decompress: %w", name, err)
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("lookup %s: the stored version is larger than %d bytes", name, MaxSize)
	}
	if got := sha256.Sum256(data); !bytes.Equal(got[:], sum) {
		return nil, fmt.Errorf("lookup %s: the stored version does not match its checksum", name)
	}
	t, err := build(name, kind, string(data))
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", name, err)
	}
	return t, nil
}

// build dựng Table từ chuỗi của một bản: tách tên cột, ghi vị trí từng dòng, kiểm khoá xếp tăng ngặt và số ô, rồi dựng
// bảng dải cho bảng IP. Cả ReadCSV lẫn Decode đi qua đây, nên chỉ có một chỗ quyết định bản nào dùng được.
func build(name string, kind Kind, body string) (*Table, error) {
	header, rest, found := strings.Cut(body, "\n")
	if !found {
		return nil, errors.New("the version has no header line")
	}
	t := &Table{name: name, kind: kind, body: body, columns: strings.Split(header, "\t"), sum: sha256.Sum256([]byte(body))}
	if err := checkColumns(t.columns); err != nil {
		return nil, err
	}
	n := strings.Count(rest, "\n")
	if n > MaxRows {
		return nil, fmt.Errorf("the version has %d rows, the limit is %d", n, MaxRows)
	}
	t.rows = make([]uint32, 0, n)
	var spans []span
	if kind == KindIP {
		spans = make([]span, 0, n)
	}
	previous := ""
	for at := len(header) + 1; at < len(body); {
		end := strings.IndexByte(body[at:], '\n')
		if end < 0 {
			return nil, errors.New("the last row has no end of line")
		}
		line := body[at : at+end]
		key, _, _ := strings.Cut(line, "\t")
		if strings.Count(line, "\t")+1 != len(t.columns) || key == "" {
			return nil, fmt.Errorf("row %d does not have %d cells and a key", len(t.rows)+1, len(t.columns))
		}
		// Find gập giá trị trước khi so, nên khoá cất chưa gập sẽ không bao giờ khớp. Báo lỗi thay vì để danh sách im lặng.
		if kind != KindIP && kind.probe(key) != key {
			return nil, fmt.Errorf("row %d: the key is not in its stored form; load the table again", len(t.rows)+1)
		}
		if len(t.rows) > 0 && key <= previous {
			return nil, fmt.Errorf("row %d is out of order", len(t.rows)+1)
		}
		previous = key
		if kind == KindIP {
			p, err := parsePrefix(key)
			if err != nil {
				return nil, fmt.Errorf("row %d: %w", len(t.rows)+1, err)
			}
			spans = append(spans, spanOf(p, len(t.rows)))
		}
		t.rows = append(t.rows, uint32(at)) //nolint:gosec // G115: at < len(body) <= MaxSize
		at += end + 1
	}
	if kind == KindIP {
		t.ranges = buildRanges(spans)
	}
	return t, nil
}

// checkColumns kiểm dòng tên cột: từ 1 tới MaxColumns tên đúng dạng, không trùng.
func checkColumns(columns []string) error {
	if len(columns) > MaxColumns {
		return fmt.Errorf("%d columns, the limit is %d", len(columns), MaxColumns)
	}
	for i, c := range columns {
		if !ValidName(c) {
			return fmt.Errorf("column %q: a name starts with a-z and holds only a-z, 0-9 and _", c)
		}
		if slices.Contains(columns[:i], c) {
			return fmt.Errorf("column %q appears twice", c)
		}
	}
	return nil
}

// utf8BOM là dấu mà Excel đặt đầu tệp CSV UTF-8; không bỏ đi thì tên cột đầu có một ký tự vô hình.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// record là một dòng CSV đã chuẩn hoá khoá, kèm số dòng trong tệp để báo lỗi trùng.
type record struct {
	cells []string
	line  int
}

// ReadCSV đọc một tệp CSV thành một bản của bảng name. Dòng đầu là tên cột, cột đầu là khoá; dòng bắt đầu bằng "#" bị
// bỏ qua. Khoá được chuẩn hoá theo kind, hai dòng cùng khoá là lỗi, ô không được chứa ký tự điều khiển. Vượt MaxSize,
// MaxRows, MaxColumns hay MaxCell là lỗi. Lỗi nêu số dòng trong tệp và không bao giờ chứa một phần bảng.
func ReadCSV(r io.Reader, name string, kind Kind) (*Table, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read the file: %w", err)
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("the file is larger than %d bytes", MaxSize)
	}
	reader := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, utf8BOM)))
	reader.Comment = '#'
	header, err := reader.Read()
	if errors.Is(err, io.EOF) {
		return nil, errors.New("the file is empty; its first line names the columns, the key column first")
	}
	if err != nil {
		return nil, err
	}
	if err := checkColumns(header); err != nil {
		return nil, err
	}
	records, size, err := readRecords(reader, header, kind)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(records, func(a, b record) int { return strings.Compare(a.cells[0], b.cells[0]) })
	var body strings.Builder
	body.Grow(size)
	body.WriteString(strings.Join(header, "\t"))
	body.WriteByte('\n')
	for i, rec := range records {
		if i > 0 && rec.cells[0] == records[i-1].cells[0] {
			first, second := min(rec.line, records[i-1].line), max(rec.line, records[i-1].line)
			return nil, fmt.Errorf("lines %d and %d have the same key", first, second)
		}
		for j, cell := range rec.cells {
			if j > 0 {
				body.WriteByte('\t')
			}
			body.WriteString(cell)
		}
		body.WriteByte('\n')
	}
	// Chuẩn hoá có thể làm khoá dài ra (địa chỉ IPv6 viết gọn hơn thì ngắn lại, nhưng không hứa được), nên kiểm lại.
	if body.Len() > MaxSize {
		return nil, fmt.Errorf("the table is larger than %d bytes", MaxSize)
	}
	return build(name, kind, body.String())
}

// readRecords đọc các dòng dữ liệu sau dòng tên cột, chuẩn hoá khoá và kiểm từng ô. size là số byte của bản sẽ dựng,
// để cấp bộ đệm một lần.
func readRecords(reader *csv.Reader, header []string, kind Kind) (records []record, size int, err error) {
	for _, h := range header {
		size += len(h) + 1
	}
	for {
		cells, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return records, size, nil
		}
		if err != nil {
			return nil, 0, err // lỗi của encoding/csv đã nêu số dòng
		}
		line, _ := reader.FieldPos(0)
		if len(records) == MaxRows {
			return nil, 0, fmt.Errorf("line %d: the table has more than %d rows", line, MaxRows)
		}
		for i, cell := range cells {
			if err := checkCell(cell); err != nil {
				return nil, 0, fmt.Errorf("line %d, column %s: %w", line, header[i], err)
			}
		}
		key, err := kind.normalizeKey(cells[0])
		if err != nil {
			return nil, 0, fmt.Errorf("line %d, column %s: %w", line, header[0], err)
		}
		cells[0] = key
		for _, cell := range cells {
			size += len(cell) + 1
		}
		records = append(records, record{cells: cells, line: line})
	}
}

// checkCell kiểm một ô: không quá MaxCell, là UTF-8 hợp lệ, không có ký tự điều khiển (tab, xuống dòng, NUL).
func checkCell(s string) error {
	switch {
	case len(s) > MaxCell:
		return fmt.Errorf("the value is longer than %d bytes", MaxCell)
	case !utf8.ValidString(s):
		return errors.New("the value is not valid UTF-8")
	case strings.ContainsFunc(s, unicode.IsControl):
		return errors.New("the value holds a control character such as a tab or a line break")
	}
	return nil
}

// WriteCSV ghi bản ra w dạng CSV mà ReadCSV đọc lại được thành đúng bản này.
func (t *Table) WriteCSV(w io.Writer) error {
	out := csv.NewWriter(w)
	if err := out.Write(t.columns); err != nil {
		return err
	}
	for i := range t.rows {
		cells := t.Row(i)
		// encoding/csv chỉ đặt ngoặc kép khi cần, và ReadCSV coi dòng mở đầu bằng "#" là ghi chú: khoá chữ bắt đầu
		// bằng "#" phải được tự đặt trong ngoặc.
		if strings.HasPrefix(cells[0], "#") {
			out.Flush()
			if err := writeQuoted(w, cells); err != nil {
				return err
			}
			continue
		}
		if err := out.Write(cells); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}

// writeQuoted ghi một dòng CSV mà mọi ô đều nằm trong ngoặc kép.
func writeQuoted(w io.Writer, cells []string) error {
	quoted := make([]string, len(cells))
	for i, c := range cells {
		quoted[i] = `"` + strings.ReplaceAll(c, `"`, `""`) + `"`
	}
	_, err := io.WriteString(w, strings.Join(quoted, ",")+"\n")
	return err
}
