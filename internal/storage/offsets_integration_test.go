//go:build integration

package storage_test

import (
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Đếm và tìm offset trên bảng thật, bằng tài khoản siem_reader (LLD 05 mục 3.3).

// Hai mã topic: topic đang dùng, và topic cùng tên đã bị xoá, mà dòng của nó còn nằm trong kho.
var (
	topicNow = [16]byte{0x0b, 0x9d, 0x6c, 0x1e, 0x4a, 0x2f, 0x4c, 0x11, 0x9e, 0x55, 0x73, 0x0d, 0x12, 0x8a, 0xbb, 0x01}
	topicOld = [16]byte{0xff, 15: 0x02}
)

// chunkLen là độ dài một khúc của MissingOffsets, để các bài đặt chỗ thiếu ở đúng biên.
const chunkLen = 65536

// span viết gọn một tập một dải.
func span(from, to int64) offsets.Set { return offsets.NewSet(offsets.Range{From: from, To: to}) }

// union hợp nhiều tập.
func union(sets ...offsets.Set) offsets.Set {
	var rs []offsets.Range
	for _, s := range sets {
		rs = append(rs, s.Ranges()...)
	}
	return offsets.NewSet(rs...)
}

// fill ghi vào kho một dòng cho mỗi offset của set.
func fill(t *testing.T, db string, topic [16]byte, partition int, set offsets.Set) {
	t.Helper()
	for _, r := range set.Ranges() {
		testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (topic_id, partition, offset, time, received_at, expires_at)"+
			" SELECT '"+uuid.UUID(topic).String()+"', "+
			strconv.Itoa(partition)+", number, now64(3), now64(3), now() + 864000 FROM numbers("+strconv.FormatInt(r.From, 10)+", "+strconv.FormatInt(r.Len(), 10)+")")
	}
}

// count hỏi kho và đòi không lỗi.
func count(t *testing.T, e *storage.Events, sets map[int32]offsets.Set) map[int32]int64 {
	t.Helper()
	got, err := e.CountOffsets(t.Context(), topicNow, sets)
	if err != nil {
		t.Fatalf("CountOffsets: %v", err)
	}
	return got
}

// missing hỏi chỗ thiếu của partition 0 và đòi không lỗi.
func missing(t *testing.T, e *storage.Events, want offsets.Set) offsets.Set {
	t.Helper()
	got, err := e.MissingOffsets(t.Context(), topicNow, 0, want)
	if err != nil {
		t.Fatalf("MissingOffsets: %v", err)
	}
	return got
}

// TestCount_OverlapDoesNotHideLoss: năm offset có lý do, một trong đó lại có trong kho (dòng từng bị từ
// chối nay nhận được), và một offset khác thiếu thật. Trừ số thì ra 100 − 5 − 95 = 0, "đủ"; trừ tập hợp
// phải ra đúng một.
func TestCount_OverlapDoesNotHideLoss(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	all, excused, lost := span(0, 100), span(40, 45), span(70, 71)
	fill(t, db, topicNow, 0, all.Minus(union(span(41, 45), lost))) // offset 40 vừa có lý do vừa có trong kho

	if got := count(t, e, map[int32]offsets.Set{0: all})[0]; got != 95 {
		t.Fatalf("kho có %d offset, bài cần 95 để phép trừ số ra \"đủ\"", got)
	}
	want := all.Minus(excused)
	if got := want.Len() - count(t, e, map[int32]offsets.Set{0: want})[0]; got != 1 {
		t.Errorf("thiếu %d, muốn 1", got)
	}
	if diff := cmp.Diff(lost.Ranges(), missing(t, e, want).Ranges()); diff != "" {
		t.Errorf("chỗ thiếu (-muốn +được):\n%s", diff)
	}
}

// TestCount_ManyPartitions: mỗi partition một tập, đếm trong một câu. Dòng trùng không được đếm hai lần;
// dòng của topic cùng tên đã xoá, của partition khác, hay ngoài tập thì không được đếm. Partition không
// có dòng nào thì vắng.
func TestCount_ManyPartitions(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	fill(t, db, topicNow, 0, span(0, 50))
	fill(t, db, topicNow, 0, span(10, 30)) // gửi lại sau khi chết: 20 dòng trùng
	fill(t, db, topicOld, 0, span(50, 90))
	fill(t, db, topicNow, 1, span(0, 90))
	fill(t, db, topicNow, 3, span(1000, 1005))

	got := count(t, e, map[int32]offsets.Set{
		0: span(0, 90), 1: union(span(5, 10), span(80, 100)), 2: span(0, 90), 3: span(0, 1000), 4: {},
	})
	if diff := cmp.Diff(map[int32]int64{0: 50, 1: 15}, got); diff != "" {
		t.Errorf("CountOffsets (-muốn +được):\n%s", diff)
	}
	if got := count(t, e, map[int32]offsets.Set{0: {}}); len(got) != 0 {
		t.Errorf("tập rỗng = %v, muốn rỗng", got)
	}
}

// TestCount_TenThousandRanges: trần dải có lý do là 10.000 mỗi partition, mười hai partition. Câu phải
// chạy được bằng giới hạn của siem_reader, và đếm đúng ở cả hai mép của từng dải.
func TestCount_TenThousandRanges(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	fill(t, db, topicNow, 11, span(0, 200_000))
	sets := map[int32]offsets.Set{}
	for p := range int32(12) {
		var rs []offsets.Range
		for n := range int64(10_000) {
			rs = append(rs, offsets.Range{From: n * 20, To: n*20 + 13})
		}
		sets[p] = offsets.NewSet(rs...)
	}
	if diff := cmp.Diff(map[int32]int64{11: 130_000}, count(t, e, sets)); diff != "" {
		t.Errorf("CountOffsets (-muốn +được):\n%s", diff)
	}
}

// TestMissing_Chunks: chỗ thiếu nằm vắt qua biên khúc, trọn một khúc, ở hai đầu, và trong phần có lý do.
func TestMissing_Chunks(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	want := span(100, 5*chunkLen).Minus(span(4*chunkLen+10, 4*chunkLen+20))
	gone := union(
		span(100, 101),                    // offset đầu
		span(chunkLen-3, chunkLen+2),      // vắt qua biên
		span(2*chunkLen, 3*chunkLen),      // trọn khúc
		span(4*chunkLen+5, 4*chunkLen+10), // sát phần có lý do
		span(5*chunkLen-1, 5*chunkLen),    // offset cuối
	)
	if got := missing(t, e, want); got.Len() != want.Len() {
		t.Errorf("kho trống thiếu %d, muốn %d", got.Len(), want.Len())
	}
	fill(t, db, topicNow, 0, want.Minus(gone))
	if diff := cmp.Diff(gone.Ranges(), missing(t, e, want).Ranges()); diff != "" {
		t.Errorf("MissingOffsets (-muốn +được):\n%s", diff)
	}
	if got := missing(t, e, want.Minus(gone)); got.Len() != 0 {
		t.Errorf("không thiếu gì mà trả %v", got.Ranges())
	}
}

// TestMissing_StopsLowestFirst: quá 32 khúc thiếu một phần thì dừng, và phần trả về phải là phần thấp
// nhất, liền mạch: người gọi lấy offset thiếu đầu tiên làm mốc.
func TestMissing_StopsLowestFirst(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	var one []offsets.Range
	for c := range int64(40) {
		one = append(one, offsets.Range{From: c * chunkLen, To: c*chunkLen + 1})
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (topic_id, partition, offset, time, received_at, expires_at)"+
		" SELECT '0b9d6c1e-4a2f-4c11-9e55-730d128abb01', 0, number * 65536, now64(3), now64(3), now() + 864000 FROM numbers(40)")
	got := missing(t, e, span(0, 40*chunkLen))
	if diff := cmp.Diff(span(0, 32*chunkLen).Minus(offsets.NewSet(one...)).Ranges(), got.Ranges()); diff != "" {
		t.Errorf("MissingOffsets (-muốn +được):\n%s", diff)
	}
}
