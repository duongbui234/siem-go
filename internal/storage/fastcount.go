package storage

import (
	"context"
	"slices"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là đường đếm nhanh của câu gom (LLD 08 mục 3.9, INV-11). Đếm đúng phải bỏ trùng theo event_id; ở những giờ đã
// biết là không có bản trùng thì mỗi dòng là một sự kiện, và kho đếm thẳng. Phần còn lại vẫn bỏ trùng như cũ. Không chắc
// điều gì thì cả khoảng đi đường bỏ trùng: chậm hơn, không bao giờ sai.

const (
	// marksStaleAfter: mốc đã xét cũ hơn thế thì không dùng. Phần sau mốc là phần mỗi câu tìm phải tự xét.
	marksStaleAfter = time.Hour
	// ingestSlack: ingest_time đóng dấu lúc INSERT bắt đầu còn dòng hiện ra lúc INSERT xong, tối đa 30 giây sau.
	ingestSlack = time.Minute
)

// Marks là những gì việc nền duplicate-scan đã biết; reconcile.Marks hiện thực nó.
type Marks interface {
	// DuplicateMarks trả mốc đã xét, zero khi chưa lượt nào xong, và các giờ đã đánh dấu có trùng trong [from, to]. Hai
	// thứ phải đọc từ cùng một ảnh: mốc mới hơn danh sách là sót giờ. Lỗi thì câu đi đường bỏ trùng cả khoảng và
	// người gọi không thấy lỗi đó, nên chính nơi hiện thực phải ghi log.
	DuplicateMarks(ctx context.Context, from, to time.Time) (scanned time.Time, hours []time.Time, err error)
}

// ForSearch trả một Events dùng chung client cho câu tìm của người dùng. Hai chỗ khác đường của luật:
//
//   - Câu gom đếm thẳng dòng ở những giờ marks chứng minh được là không trùng; marks nil thì luôn bỏ trùng cả khoảng.
//     Luật đếm trên cửa sổ hẹp nên không cần.
//   - Bằng chứng của mỗi nhóm chỉ còn số sự kiện, không có tập nguồn, giờ đầu, giờ cuối: chỉ cảnh báo đọc chúng, còn thu
//     chúng làm câu gom ở 86 triệu sự kiện chậm hơn tới hai lần (đo ngày 28/12/2026). Cái mất: query.Run không còn kiểm
//     lại được rằng kho gom đúng phạm vi nguồn của người hỏi; điều kiện nguồn trong câu SQL là chốt duy nhất, và test giữ
//     nó.
func (e *Events) ForSearch(marks Marks) *Events {
	return &Events{client: e.client, timeout: e.timeout, marks: marks, noEvidence: true}
}

// notSignal bỏ dòng tín hiệu. Tín hiệu được ghi lại nhiều lần với cùng event_id (số đếm lớn dần), nên nó luôn đi đường
// bỏ trùng, và những lần ghi lại không làm giờ của nó bị coi là "có trùng" cho mọi dòng khác (LLD 09 mục 3.4).
const notSignal = "source_id != '" + query.FindingsSource + "'"

// direct là phần của khoảng mà câu gom đếm thẳng dòng được: dòng có giờ sự kiện trước before, giờ đó không nằm trong
// dirty, giờ đó không nhận dòng log nào từ fresh, dòng log có ghi giờ, và dòng không phải tín hiệu.
type direct struct {
	before time.Time
	dirty  []time.Time
	// fresh: dòng kho nhận từ mốc này có thể chưa lượt xét nào thấy, kể cả lượt của chính câu tìm này.
	fresh time.Time
}

// directPart tính phần đếm thẳng được của khoảng r; nil khi không có marks, không đọc được mốc, hay mốc đã cũ. Dòng
// nhận sau mốc của việc nền được xét ngay tại đây, dưới trần của tài khoản tìm. Lỗi là của ClickHouse: câu bỏ trùng cả
// khoảng hỏi cùng kho đó và nặng hơn, nên không đổi sang đường đó.
func (e *Events) directPart(ctx context.Context, r query.TimeRange) (*direct, error) {
	if e.marks == nil {
		return nil, nil
	}
	// Đọc mốc trước khi hỏi giờ kho: mốc đọc sau có thể mới hơn mà vô hại, còn thứ tự này không bao giờ cho "tuổi" âm
	// do một lượt xét vừa xong.
	scanned, hours, err := e.marks.DuplicateMarks(ctx, r.From, r.To)
	if err != nil {
		// Không có mốc thì không chứng minh được giờ nào sạch: đường chậm vẫn đúng (LLD 08 mục 3.9).
		return nil, nil
	}
	now, err := e.Now(ctx)
	if err != nil {
		return nil, err
	}
	if scanned.IsZero() || now.Sub(scanned) > marksStaleAfter {
		return nil, nil
	}
	since := scanned.Add(-ingestSlack)
	found, checked, err := e.duplicateHours(ctx, since, &r, "")
	if err != nil {
		return nil, err
	}
	dirty := slices.Concat(hours, found)
	slices.SortFunc(dirty, time.Time.Compare)
	return &direct{
		before: since.Truncate(time.Hour),
		dirty:  slices.CompactFunc(dirty, time.Time.Equal),
		fresh:  checked.Add(-ingestSlack),
	}, nil
}

// condition viết điều kiện "dòng này đếm thẳng được" và đặt tham số của nó vào t.
//
// Vế fresh đóng khe hở giữa câu xét và câu gom: một bản gửi lại lọt vào đúng lúc đó làm giờ của nó đi phần bỏ trùng.
// Nó tính trong cùng câu với hai lần đọc bảng, nên cả ba thấy cùng một ảnh dữ liệu (xem sharedSnapshot). Bản gửi lại
// đúng lúc đó mà lại mang giờ sự kiện KHÁC giờ bản cũ (parser mới đọc khác) thì vế này không bắt được; lượt tìm sau bắt.
func (d *direct) condition(t *translator) string {
	const hour = "toStartOfHour(time)"
	at := make([]int64, len(d.dirty))
	for i, h := range d.dirty {
		at[i] = h.Unix()
	}
	t.params.Time("before", d.before)
	t.params.Time("fresh", d.fresh)
	return "(" + hour + " < toStartOfHour({before:DateTime64(3, 'UTC')})" +
		" AND toUnixTimestamp(" + hour + ") NOT IN " + t.ints(at) +
		" AND " + hour + " NOT IN (SELECT " + hour + " FROM events WHERE ingest_time >= {fresh:DateTime64(3, 'UTC')} AND " +
		notSignal + ") AND time != received_at AND " + notSignal + ")"
}

// sharedSnapshot buộc mọi chỗ đọc bảng trong một câu thấy cùng một tập mảnh. ClickHouse 26.8 bật sẵn; đặt tường minh vì
// phép đếm đúng dựa vào nó.
const sharedSnapshot = ", enable_shared_storage_snapshot_in_query = 1"
