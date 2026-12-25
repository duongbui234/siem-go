package storage

import (
	"context"
	"maps"
	"slices"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Tệp này là hai câu mà đối soát hỏi kho (LLD 05 mục 3.3): có bao nhiêu offset trong một tập, và thiếu
// những offset nào. Cả hai đếm offset khác nhau chứ không đếm dòng, vì gửi lại sau khi chết tạo dòng
// trùng: thừa một dòng và thiếu một dòng thì tổng số dòng vẫn đúng.

const (
	// chunk là số offset trong một khúc khi đi tìm chỗ thiếu.
	chunk = 1 << 16
	// maxOpenChunks là số khúc thiếu một phần được mở ra xem từng offset trong một lần gọi: hai triệu số,
	// khoảng một giây. Khúc thiếu trọn thì không cần mở.
	maxOpenChunks = 32
)

// inSets là phần FROM và WHERE chọn những dòng của topic có offset nằm trong sets. ASOF JOIN tìm cho mỗi
// dòng dải bắt đầu gần nhất phía trước nó bằng tìm nhị phân, rồi WHERE bỏ dòng nằm sau đuôi dải đó. Nhờ
// vậy một câu chịu được hàng chục nghìn dải, và một dải dài hàng chục triệu offset cũng chỉ là một dòng;
// dựng dải thành tập bit thì tốn bộ nhớ theo độ dài. Hai điều kiện theo biên chung đứng đó để idx_offset
// cắt được khối con trước khi ghép.
const inSets = ` FROM events ASOF JOIN (
	SELECT arrayJoin(arrayZip({p:Array(UInt16)}, {f:Array(UInt64)}, {e:Array(UInt64)})) AS r, r.1 AS partition, r.2 AS first, r.3 AS past
) AS wanted ON events.partition = wanted.partition AND events.offset >= wanted.first
WHERE topic_id = {t:UUID} AND offset >= {min:UInt64} AND offset < {max:UInt64} AND offset < wanted.past`

// setParams đặt các tham số mà inSets cần. ok = false khi mọi tập đều rỗng, tức không có gì để hỏi.
func setParams(topicID [16]byte, sets map[int32]offsets.Set) (p *chquery.Params, ok bool) {
	var partitions, first, past []uint64
	for _, id := range slices.Sorted(maps.Keys(sets)) {
		for _, r := range sets[id].Ranges() {
			partitions = append(partitions, uint64(id)) //nolint:gosec // G115: số partition và offset của Kafka không âm
			first = append(first, uint64(r.From))       //nolint:gosec // G115: như trên
			past = append(past, uint64(r.To))           //nolint:gosec // G115: như trên
		}
	}
	if len(first) == 0 {
		return nil, false
	}
	p = new(chquery.Params)
	p.UUID("t", topicID)
	p.Uints("p", partitions)
	p.Uints("f", first)
	p.Uints("e", past)
	p.Uint("min", slices.Min(first))
	p.Uint("max", slices.Max(past))
	return p, true
}

// CountOffsets đếm, cho từng partition, bao nhiêu offset của sets có ít nhất một dòng trong kho. Đếm
// chính xác, không ước lượng. Partition không có dòng nào thì vắng trong kết quả. Một câu cho mọi
// partition; đo với 30 triệu offset mất dưới một giây. Lỗi của kho như của Scan.
func (e *Events) CountOffsets(ctx context.Context, topicID [16]byte, sets map[int32]offsets.Set) (map[int32]int64, error) {
	out := map[int32]int64{}
	params, ok := setParams(topicID, sets)
	if !ok {
		return out, nil
	}
	var (
		partition uint16
		n         uint64
	)
	err := e.each(ctx, "SELECT partition, groupBitmap(offset)"+inSets+" GROUP BY partition", params, []any{&partition, &n},
		func() { out[int32(partition)] = int64(n) }) //nolint:gosec // G115: không vượt số offset đã hỏi
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MissingOffsets tìm những offset của want không có dòng nào trong kho. Bước một đếm theo khúc 65.536 để
// biết khúc nào thiếu; bước hai đọc từng offset, chỉ ở những khúc thiếu một phần.
//
// Quá maxOpenChunks khúc như vậy thì dừng ở đó: kết quả luôn đúng và gồm mọi chỗ thiếu từ thấp lên tới
// chỗ dừng, nhưng có thể chưa phải tất cả. Người gọi biết tổng số thiếu từ CountOffsets, và hỏi tiếp phần
// sau ở lượt kế. Lỗi của kho như của Scan.
func (e *Events) MissingOffsets(ctx context.Context, topicID [16]byte, partition int32, want offsets.Set) (offsets.Set, error) {
	params, ok := setParams(topicID, map[int32]offsets.Set{partition: want})
	if !ok {
		return offsets.Set{}, nil
	}
	params.Uint("chunk", chunk)
	var (
		id, n uint64
		have  = map[int64]int64{}
	)
	err := e.each(ctx, "SELECT intDiv(offset, {chunk:UInt64}) AS c, groupBitmap(offset)"+inSets+" GROUP BY c", params, []any{&id, &n},
		func() { have[int64(id)] = int64(n) }) //nolint:gosec // G115: offset của Kafka là int64
	if err != nil {
		return offsets.Set{}, err
	}

	var missing, open []offsets.Range
	opened := 0
	for _, c := range chunks(want) {
		part := want.Within(offsets.Range{From: c * chunk, To: (c + 1) * chunk})
		if have[c] == part.Len() {
			continue
		}
		if have[c] == 0 {
			missing = append(missing, part.Ranges()...)
			continue
		}
		if opened == maxOpenChunks {
			break
		}
		open = append(open, part.Ranges()...)
		opened++
	}
	look := offsets.NewSet(open...)
	present, err := e.present(ctx, topicID, partition, look)
	if err != nil {
		return offsets.Set{}, err
	}
	return offsets.NewSet(append(missing, look.Minus(present).Ranges()...)...), nil
}

// chunks trả số thứ tự các khúc mà want chạm tới, tăng dần, mỗi khúc một lần.
func chunks(want offsets.Set) []int64 {
	var out []int64
	for _, r := range want.Ranges() {
		for c := r.From / chunk; c <= (r.To-1)/chunk; c++ {
			if len(out) == 0 || out[len(out)-1] != c {
				out = append(out, c)
			}
		}
	}
	return out
}

// present trả những offset của look có trong kho. Số liền nhau được nối thành dải ngay lúc đọc, nên bộ
// nhớ theo số chỗ đứt chứ không theo số dòng. max_result_rows = 0 vì trần 200.000 của tài khoản đọc nhỏ
// hơn maxOpenChunks khúc; số dòng ở đây đã có trần của chính nó.
func (e *Events) present(ctx context.Context, topicID [16]byte, partition int32, look offsets.Set) (offsets.Set, error) {
	params, ok := setParams(topicID, map[int32]offsets.Set{partition: look})
	if !ok {
		return offsets.Set{}, nil
	}
	var (
		o   uint64
		out []offsets.Range
	)
	err := e.each(ctx, "SELECT DISTINCT offset"+inSets+" ORDER BY offset SETTINGS max_result_rows = 0", params, []any{&o}, func() {
		at := int64(o) //nolint:gosec // G115: offset của Kafka là int64
		if n := len(out); n > 0 && out[n-1].To == at {
			out[n-1].To++
			return
		}
		out = append(out, offsets.Range{From: at, To: at + 1})
	})
	if err != nil {
		return offsets.Set{}, err
	}
	return offsets.NewSet(out...), nil
}
