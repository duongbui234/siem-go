package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Bản sao của nhật ký kiểm toán ngoài PostgreSQL (LLD 10 mục 3.13). Tệp này có dạng của một dòng trong bản sao, và phép
// so bảng với bản sao. Việc chép nằm ở export.go. Gói này không biết bản sao nằm ở đâu: người gọi đọc kho rồi đưa từng
// dòng vào Copies.

// RestoredAction là việc "đã khôi phục từ bản sao lưu" trong nhật ký; detail là một Restoration.
const RestoredAction = "audit.restored"

const (
	// arriveWithin là tuổi mà một dòng đã chép phải có mặt trong kho. Từ Kafka vào kho bình thường mất vài giây; một giờ
	// để kho vừa sống lại sau sự cố không bị đọc thành "mất dòng".
	arriveWithin = time.Hour
	// maxLost là số đầu nhánh nhiều nhất một lời khai được mang. Khôi phục thật để lại một nhánh; hàng trăm nhánh thì
	// không phải khôi phục.
	maxLost = 100
)

// copyRow là một dòng trong bản sao. Mọi trường của bảng đều có mặt, đúng từng byte, nên từ bản sao tính lại được băm mà
// không cần PostgreSQL. Tên trường là hợp đồng với mọi bản sao đã chép: thêm được, không đổi được.
type copyRow struct {
	Seq       int64     `json:"seq"`
	At        time.Time `json:"at"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Object    string    `json:"object"`
	Result    Result    `json:"result"`
	ClientIP  string    `json:"client_ip"`
	RequestID string    `json:"request_id"`
	Detail    string    `json:"detail"` // JSON trong chuỗi, không phải đối tượng: băm tính trên đúng từng byte của nó
	PrevHash  Hash      `json:"prev_hash"`
	Hash      Hash      `json:"hash"`
}

// Copy trả dạng của r trong bản sao: một đối tượng JSON trên một dòng. Cùng một dòng luôn ra cùng byte. Lỗi chỉ có khi
// giờ của dòng không viết được ở dạng RFC 3339 (năm quá 9999).
func (r Record) Copy() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // "<" và "&" ở lại nguyên chữ, để ô tìm kiếm tìm được
	if err := enc.Encode(copyRow{
		r.Seq, r.At.UTC(), r.Actor, r.Action, r.Object, r.Result, r.ClientIP, r.RequestID, r.Detail, r.Prev, r.Hash,
	}); err != nil {
		return nil, fmt.Errorf("encode audit row %d: %w", r.Seq, err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// ParseCopy đọc lại một dòng của bản sao. Lỗi khi không phải dạng Copy viết ra.
func ParseCopy(raw []byte) (Record, error) {
	var c copyRow
	if err := json.Unmarshal(raw, &c); err != nil {
		return Record{}, err
	}
	if c.Seq < 1 {
		return Record{}, errors.New("an audit row starts at 1")
	}
	return Record{Row: Row{c.Seq, c.At, c.Actor, c.Action, c.Object, c.Result, c.ClientIP, c.RequestID, c.Detail}, Prev: c.PrevHash, Hash: c.Hash}, nil
}

// copied là một dòng của bản sao, giữ vừa đủ để so và để in.
type copied struct {
	row   Row // không có Detail
	prev  Hash
	inLog bool // PostgreSQL đang giữ đúng dòng này
}

// Copies là những gì kho đang giữ của bản sao. Một số thứ tự có thể có nhiều nội dung: khôi phục PostgreSQL, hay viết lại
// nó, để lại cả bản cũ lẫn bản mới trong kho. Giá trị zero là chưa có dòng nào. Không dùng đồng thời được.
type Copies struct {
	rows    map[Mark]*copied
	first   int64 // số nhỏ nhất
	altered []int64
	broken  int
}

// Add thêm một dòng đọc từ kho; dòng trùng hẳn một dòng đã thêm thì không đổi gì, vì kho không tự bỏ dòng trùng. Dòng
// không đọc được, hay không khớp băm của chính nó, được ghi lại để Compare báo.
func (c *Copies) Add(raw []byte) {
	r, err := ParseCopy(raw)
	if err != nil {
		c.broken++
		return
	}
	if rowHash(r.Row, r.Prev[:]) != r.Hash {
		c.altered = append(c.altered, r.Seq)
		return
	}
	if c.rows == nil {
		c.rows = map[Mark]*copied{}
	}
	if c.first == 0 || r.Seq < c.first {
		c.first = r.Seq
	}
	r.Detail = ""
	c.rows[Mark{r.Seq, r.Hash}] = &copied{row: r.Row, prev: r.Prev}
}

// Restoration là lời khai "PostgreSQL vừa được khôi phục từ bản sao lưu": bảng đã lùi về AfterSeq, và những dòng chép ra
// trước đó mà bảng không còn giữ nằm ở các nhánh kết thúc tại Lost.
//
// Lost ghi băm chứ không chỉ ghi số: băm của dòng cuối một nhánh gói cả nhánh, nên lời khai chỉ tha đúng những dòng đã
// mất lúc khai. Chỉ ghi "sau dòng N" thì mọi lần viết lại sau này ở các dòng lớn hơn N cũng được tha theo (T-66).
type Restoration struct {
	AfterSeq int64  `json:"after_seq"`
	Lost     []Mark `json:"lost"`
}

// restorationSpace là không gian tên của Restoration.ID.
var restorationSpace = uuid.MustParse("6a0b7f5e-3a53-4c0e-9f0e-6f1f5b0f7f60")

// ID trả mã ổn định của lời khai, để dòng chép lại lần hai không thành tin thứ hai ở các kênh.
func (r Restoration) ID() uuid.UUID {
	b := strconv.AppendInt(nil, r.AfterSeq, 10)
	for _, m := range r.Lost {
		b = append(strconv.AppendInt(append(b, '/'), m.Seq, 10), m.Hash[:]...)
	}
	return uuid.NewSHA1(restorationSpace, b)
}

// restorationOf đọc lời khai trong một dòng của nhật ký; ok = false khi dòng đó không phải lời khai đọc được.
func restorationOf(r Row) (out Restoration, ok bool) {
	if r.Action != RestoredAction || r.Result != OK {
		return out, false
	}
	return out, json.Unmarshal([]byte(r.Detail), &out) == nil
}

// Declared là một lời khai đọc từ nhật ký, cùng những dòng nó giải thích được.
type Declared struct {
	Restoration
	By   string
	At   time.Time
	Rows []Row // chỉ còn ở bản sao; theo số thứ tự, không có Detail
}

// Comparison là kết quả so bảng với bản sao.
type Comparison struct {
	Report // chuỗi trong PostgreSQL; gãy thì không so gì, và các trường dưới trống

	First   int64 // dòng cũ nhất còn trong bản sao; 0 là bản sao không có dòng nào
	Matched int64 // dòng mới nhất có trong cả hai với cùng nội dung; 0 là không có
	// Gone là các dòng bản sao giữ mà bảng không còn, hay đã mang nội dung khác, và không lời khai nào giải thích. Theo số
	// thứ tự, không có Detail. Có một dòng ở đây là bảng đã bị sửa, bị cắt đuôi, hay được khôi phục mà chưa ai khai.
	Gone     []Row
	Restored []Declared // các lời khai giải thích được ít nhất một dòng, theo thứ tự được khai
	Missing  []int64    // dòng mốc nói đã chép quá arriveWithin mà bản sao không có
	Altered  []int64    // dòng trong bản sao không khớp băm của chính nó: có người sửa kho sự kiện
	Broken   int        // số dòng trong bản sao không đọc được
	Exported int64      // mốc của việc xuất
	// Stale: dòng ở mốc không còn trong bảng, nên việc xuất đang dừng.
	Stale bool

	lost Restoration // lời khai sẽ giải thích Gone; đọc bằng Undeclared
}

// OK cho biết bảng và bản sao nói cùng một chuyện, hay mọi chỗ khác nhau đã được khai.
func (c Comparison) OK() bool {
	return c.Report.Broken == 0 && len(c.Gone) == 0 && len(c.Missing) == 0 && len(c.Altered) == 0 && c.Broken == 0 && !c.Stale
}

// Undeclared trả lời khai sẽ giải thích mọi dòng trong Gone; ok = false khi không có gì để khai. Lỗi khi những dòng đó
// không thể là một lần khôi phục.
func (c Comparison) Undeclared() (r Restoration, ok bool, err error) {
	if c.Report.Broken != 0 {
		return r, false, fmt.Errorf("the audit log is broken at row %d: %s", c.Report.Broken, c.Reason)
	}
	if len(c.Gone) == 0 && !c.Stale {
		return r, false, nil
	}
	if len(c.lost.Lost) > maxLost {
		return r, false, fmt.Errorf("the copy holds %d separate branches the audit log lost: that is not one restore", len(c.lost.Lost))
	}
	return c.lost, true, nil
}

// selectExported đọc mốc của việc xuất và xem dòng ở mốc có còn đúng như lúc chép không.
const selectExported = `SELECT m.seq, m.seq = 0 OR EXISTS (SELECT FROM siem.audit_log AS a WHERE a.seq = m.seq AND a.hash = m.hash)
FROM siem.audit_export AS m`

// Compare kiểm chuỗi trong PostgreSQL rồi so từng dòng với copies. now là giờ hiện tại, keep là hạn giữ log của lớp mà
// bản sao thuộc về: dòng cũ hơn thế không còn trong kho là đúng, không phải mất.
//
// copies phải được đọc TRƯỚC khi gọi: mọi dòng trong bản sao đã có trong bảng từ trước đó, nên dòng nào bảng không có là
// mất thật. Đọc ngược lại thì dòng vừa ghi và vừa chép trong lúc so bị báo là mất.
//
// Bảng được đọc lần lượt; bộ nhớ theo số dòng còn trong bản sao. Lỗi là không đọc được PostgreSQL. Gọi một lần cho mỗi
// Copies.
func Compare(ctx context.Context, db Querier, copies *Copies, now time.Time, keep time.Duration) (Comparison, error) {
	out := Comparison{First: copies.first, Altered: slices.Sorted(slices.Values(copies.altered)), Broken: copies.broken}
	rows, err := db.Query(ctx, selectExported)
	if err != nil {
		return out, fmt.Errorf("read the audit export mark: %w", err)
	}
	var kept bool
	_, err = pgx.ForEachRow(rows, []any{&out.Exported, &kept}, func() error { out.Stale = !kept; return nil })
	if err != nil {
		return out, fmt.Errorf("read the audit export mark: %w", err)
	}

	var declared []Declared
	out.Report, err = walk(ctx, db, func(r Record) {
		if d, ok := restorationOf(r.Row); ok {
			declared = append(declared, Declared{Restoration: d, By: r.Actor, At: r.At})
		}
		if c := copies.rows[Mark{r.Seq, r.Hash}]; c != nil {
			c.inLog, out.Matched = true, r.Seq
			return
		}
		// Kho xoá theo thứ tự chép, nên dòng đứng trước dòng cũ nhất còn lại cũng đã hết hạn, dù hạn giữ vừa được nới.
		if r.Seq > copies.first && r.Seq <= out.Exported && r.At.Before(now.Add(-arriveWithin)) && r.At.After(now.Add(-keep)) {
			out.Missing = append(out.Missing, r.Seq)
		}
	})
	if err != nil || out.Report.Broken != 0 {
		return out, err
	}

	for _, d := range declared {
		for _, tip := range d.Lost {
			// Đi ngược một nhánh từ đầu của nó về chỗ bảng còn giữ, hay về chỗ kho đã hết hạn giữ.
			for at := tip; ; {
				c := copies.rows[at]
				if c == nil || c.inLog {
					break
				}
				d.Rows = append(d.Rows, c.row)
				delete(copies.rows, at)
				at = Mark{at.Seq - 1, c.prev}
			}
		}
		if len(d.Rows) > 0 {
			slices.SortFunc(d.Rows, func(a, b Row) int { return int(a.Seq - b.Seq) })
			out.Restored = append(out.Restored, d)
		}
	}
	out.gone(copies)
	return out, nil
}

// gone điền Gone và lời khai sẽ giải thích nó, từ những dòng của bản sao chưa khớp với gì.
func (c *Comparison) gone(copies *Copies) {
	tips := map[Mark]bool{}
	c.lost.Lost = []Mark{} // "không nhánh nào" là [] trong nhật ký, không phải null
	for at, r := range copies.rows {
		if !r.inLog {
			c.Gone = append(c.Gone, r.row)
			tips[at] = true
		}
	}
	for at, r := range copies.rows {
		if !r.inLog {
			delete(tips, Mark{at.Seq - 1, r.prev}) // còn dòng đứng sau thì không phải đầu nhánh
		}
	}
	slices.SortFunc(c.Gone, func(a, b Row) int { return int(a.Seq - b.Seq) })
	c.lost.AfterSeq = c.Matched
	if len(c.Gone) > 0 {
		c.lost.AfterSeq = min(c.Gone[0].Seq-1, c.Rows)
	}
	for at := range tips {
		c.lost.Lost = append(c.lost.Lost, at)
	}
	slices.SortFunc(c.lost.Lost, func(a, b Mark) int {
		if a.Seq != b.Seq {
			return int(a.Seq - b.Seq)
		}
		return bytes.Compare(a.Hash[:], b.Hash[:])
	})
}
