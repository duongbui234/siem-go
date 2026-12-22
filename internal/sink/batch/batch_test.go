package batch_test

import (
	"math"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/mini-siem/internal/sink/batch"
)

// Giá trị tính độc lập: printf 'events.norm|3|100|149|0' | sha256sum (công thức ở 06-5 mục 3.1).
func TestToken_Fixture(t *testing.T) {
	t.Parallel()
	tests := []struct {
		partition int32
		r         batch.Range
		want      string
	}{
		{3, batch.Range{First: 100, Last: 149}, "7e133a8ad1f907638725b9108a08210cca312a72e1674ef964dc6293b3f61384"},
		{0, batch.Range{First: 0, Last: 0}, "2843d872b5e9169e879000c72b15a64376b3971e856ee1b3ebff305c3bce55df"},
	}
	for _, tt := range tests {
		if got := tt.r.Token("events.norm", tt.partition, 0); got != tt.want {
			t.Errorf("Token(%d, %+v) = %s, muốn %s", tt.partition, tt.r, got, tt.want)
		}
	}
}

func TestIntent(t *testing.T) {
	t.Parallel()
	r := batch.Range{First: 100, Last: 149}
	if got, want := r.Intent(), "siem-sink-batch/1|100|149"; got != want {
		t.Errorf("Intent = %q, muốn %q", got, want)
	}
	tests := []struct {
		name, metadata string
		want           batch.Range
		ok, wantErr    bool
	}{
		{"khai báo", "siem-sink-batch/1|100|149", r, true, false},
		{"một bản ghi", "siem-sink-batch/1|7|7", batch.Range{First: 7, Last: 7}, true, false},
		{"offset lớn nhất", "siem-sink-batch/1|0|9223372036854775807", batch.Range{First: 0, Last: math.MaxInt64}, true, false},
		{"rỗng", "", batch.Range{}, false, false},
		{"member ID mà client khác ghi", "event-sink-0f3c-41", batch.Range{}, false, false},
		// Đúng tiền tố mà không đọc được: bỏ qua là chấp nhận trùng, nên phải là lỗi.
		{"thiếu một số", "siem-sink-batch/1|100", batch.Range{}, false, true},
		{"không phải số", "siem-sink-batch/1|a|149", batch.Range{}, false, true},
		{"ngược", "siem-sink-batch/1|149|100", batch.Range{}, false, true},
		{"âm", "siem-sink-batch/1|-1|100", batch.Range{}, false, true},
		{"thừa phần", "siem-sink-batch/1|1|2|3", batch.Range{}, false, true},
		{"phiên bản lạ", "siem-sink-batch/2|1|2", batch.Range{}, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok, err := batch.ParseIntent(tt.metadata)
			if got != tt.want || ok != tt.ok || (err != nil) != tt.wantErr {
				t.Errorf("ParseIntent(%q) = %+v, %v, %v; muốn %+v, %v, lỗi %v", tt.metadata, got, ok, err, tt.want, tt.ok, tt.wantErr)
			}
		})
	}
}

// Chia đôi theo offset nên không phụ thuộc bản ghi nào còn tồn tại: chạy lại sau khi sập ra đúng
// các nửa cũ.
func TestHalves(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, a, b batch.Range }{
		{batch.Range{First: 100, Last: 149}, batch.Range{First: 100, Last: 124}, batch.Range{First: 125, Last: 149}},
		{batch.Range{First: 5, Last: 6}, batch.Range{First: 5, Last: 5}, batch.Range{First: 6, Last: 6}},
		{batch.Range{First: 5, Last: 7}, batch.Range{First: 5, Last: 6}, batch.Range{First: 7, Last: 7}},
		{batch.Range{First: math.MaxInt64 - 1, Last: math.MaxInt64}, batch.Range{First: math.MaxInt64 - 1, Last: math.MaxInt64 - 1}, batch.Range{First: math.MaxInt64, Last: math.MaxInt64}},
	}
	for _, tt := range tests {
		if a, b := tt.in.Halves(); a != tt.a || b != tt.b {
			t.Errorf("Halves(%+v) = %+v, %+v; muốn %+v, %+v", tt.in, a, b, tt.a, tt.b)
		}
	}
}

var t0 = time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)

// recs tạo bản ghi partition p có offset từ first tới last, mỗi bản ghi size byte.
func recs(p int32, first, last int64, size int) []*kgo.Record {
	var out []*kgo.Record
	for o := first; o <= last; o++ {
		out = append(out, &kgo.Record{Partition: p, Offset: o, Value: make([]byte, size)})
	}
	return out
}

// shape rút gọn một lô để so: partition, dải khai báo, offset các bản ghi.
type shape struct {
	Partition int32
	Range     batch.Range
	Offsets   []int64
}

func shapes(bs []batch.Batch) []shape {
	var out []shape
	for _, b := range bs {
		s := shape{Partition: b.Partition, Range: b.Range}
		for _, r := range b.Records {
			s.Offsets = append(s.Offsets, r.Offset)
		}
		out = append(out, s)
	}
	return out
}

func none(int32, int64) (batch.Range, bool, error) { return batch.Range{}, false, nil }

func add(t *testing.T, b *batch.Buffer, now time.Time, rs []*kgo.Record, declared func(int32, int64) (batch.Range, bool, error)) {
	t.Helper()
	if err := b.Add(now, rs, declared); err != nil {
		t.Fatalf("Add: %v", err)
	}
}

// Ít log: lô chờ đủ 2 s kể từ bản ghi đầu tiên rồi mọi partition cùng được cắt.
func TestBuffer_AgeCutsEveryPartition(t *testing.T) {
	t.Parallel()
	b := batch.NewBuffer(batch.Limits{Rows: 100, Bytes: 1 << 20, Age: 2 * time.Second, TotalBytes: 1 << 22})
	if !b.Empty() || b.Due(t0) {
		t.Fatalf("bộ đệm mới: Empty = %v, Due = %v; muốn rỗng, chưa tới hạn", b.Empty(), b.Due(t0))
	}
	add(t, b, t0, recs(1, 10, 11, 1), none)
	add(t, b, t0.Add(1500*time.Millisecond), recs(0, 7, 7, 1), none)
	if b.Due(t0.Add(1999 * time.Millisecond)) {
		t.Error("Due trước 2 s, muốn chưa")
	}
	if got := b.Wait(t0.Add(1500 * time.Millisecond)); got != 500*time.Millisecond {
		t.Errorf("Wait = %v, muốn 500ms tới hạn của bản ghi đầu", got)
	}
	if !b.Due(t0.Add(2 * time.Second)) {
		t.Error("chưa Due sau đúng 2 s, muốn tới hạn")
	}
	want := []shape{
		{0, batch.Range{First: 7, Last: 7}, []int64{7}},
		{1, batch.Range{First: 10, Last: 11}, []int64{10, 11}},
	}
	if diff := cmp.Diff(want, shapes(b.Cut())); diff != "" {
		t.Errorf("Cut (-muốn +nhận):\n%s", diff)
	}
	if !b.Empty() || b.Cut() != nil {
		t.Error("sau Cut còn bản ghi, muốn rỗng")
	}
}

// Nhiều log: đủ dòng hoặc đủ byte thì cắt ngay, lô không vượt ngưỡng, phần dư nằm ở lần cắt sau.
func TestBuffer_LimitsSplitBatches(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		limits batch.Limits
		recs   []*kgo.Record
		want   [][]int64
	}{
		{"đủ dòng", batch.Limits{Rows: 3, Bytes: 1 << 20, Age: time.Hour, TotalBytes: 1 << 22}, recs(0, 0, 6, 1), [][]int64{{0, 1, 2}, {3, 4, 5}, {6}}},
		{"đủ byte", batch.Limits{Rows: 100, Bytes: 25, Age: time.Hour, TotalBytes: 1 << 22}, recs(0, 0, 4, 10), [][]int64{{0, 1}, {2, 3}, {4}}},
		// Một bản ghi lớn hơn cả ngưỡng vẫn phải đi, một mình.
		{"bản ghi quá lớn", batch.Limits{Rows: 100, Bytes: 5, Age: time.Hour, TotalBytes: 1 << 22}, recs(0, 0, 1, 10), [][]int64{{0}, {1}}},
		{"tổng bộ đệm", batch.Limits{Rows: 100, Bytes: 1 << 20, Age: time.Hour, TotalBytes: 30}, recs(0, 0, 2, 10), [][]int64{{0, 1, 2}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := batch.NewBuffer(tt.limits)
			add(t, b, t0, tt.recs, none)
			if !b.Due(t0) {
				t.Fatal("chưa Due dù đã đủ ngưỡng")
			}
			var got [][]int64
			for bs := b.Cut(); bs != nil; bs = b.Cut() {
				got = append(got, shapes(bs)[0].Offsets)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("các lô (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Sau khi sập, partition có khai báo [100..149] phải ghi lại đúng dải đó dù trong Kafka đã có thêm
// log và ngưỡng dòng nhỏ hơn: khác dải là khác token, là trùng (LLD 06-5 mục 3.4).
func TestBuffer_DeclaredRangeIsReplayedExactly(t *testing.T) {
	t.Parallel()
	b := batch.NewBuffer(batch.Limits{Rows: 20, Bytes: 1 << 20, Age: 2 * time.Second, TotalBytes: 1 << 22})
	declared := func(p int32, first int64) (batch.Range, bool, error) {
		if p == 0 && first <= 149 {
			return batch.Range{First: 100, Last: 149}, true, nil
		}
		return batch.Range{}, false, nil
	}
	// Mới đọc được một phần: partition 0 chờ, partition 1 không bị giữ theo.
	add(t, b, t0, recs(0, 100, 130, 1), declared)
	if b.Due(t0.Add(time.Hour)) {
		t.Error("Due khi chỉ có partition đang chờ đủ dải, muốn chưa")
	}
	add(t, b, t0, recs(1, 5, 6, 1), declared)
	late := t0.Add(2 * time.Second)
	if !b.Due(late) {
		t.Error("partition 1 đủ 2 s mà chưa Due")
	}
	if diff := cmp.Diff([]shape{{1, batch.Range{First: 5, Last: 6}, []int64{5, 6}}}, shapes(b.Cut())); diff != "" {
		t.Errorf("lần cắt đầu (-muốn +nhận):\n%s", diff)
	}
	if b.Empty() || b.Cut() != nil {
		t.Error("partition 0 phải còn trong bộ đệm và chưa cắt được")
	}

	add(t, b, late, recs(0, 131, 155, 1), declared)
	if !b.Due(late) {
		t.Error("đã đọc qua cuối dải mà chưa Due: lô khai báo phải ghi ngay")
	}
	got := b.Cut()
	if len(got) != 1 || got[0].Range != (batch.Range{First: 100, Last: 149}) || len(got[0].Records) != 50 {
		t.Fatalf("lô ghi lại = %+v, muốn đúng [100..149] với 50 bản ghi", shapes(got))
	}
	if diff := cmp.Diff([]shape{{0, batch.Range{First: 150, Last: 155}, []int64{150, 151, 152, 153, 154, 155}}}, shapes(b.Cut())); diff != "" {
		t.Errorf("phần sau dải khai báo (-muốn +nhận):\n%s", diff)
	}
}

// Vài bản ghi đầu dải đã hết hạn lưu ở Kafka: dải khai báo, tức token, vẫn giữ nguyên.
func TestBuffer_DeclaredRangeSurvivesExpiredRecords(t *testing.T) {
	t.Parallel()
	b := batch.NewBuffer(batch.Limits{Rows: 100, Bytes: 1 << 20, Age: 2 * time.Second, TotalBytes: 1 << 22})
	declared := func(int32, int64) (batch.Range, bool, error) { return batch.Range{First: 100, Last: 104}, true, nil }
	add(t, b, t0, recs(0, 103, 104, 1), declared)
	want := []shape{{0, batch.Range{First: 100, Last: 104}, []int64{103, 104}}}
	if diff := cmp.Diff(want, shapes(b.Cut())); diff != "" {
		t.Errorf("Cut (-muốn +nhận):\n%s", diff)
	}
}

func TestBatch_Sub(t *testing.T) {
	t.Parallel()
	b := batch.Batch{Partition: 2, Range: batch.Range{First: 10, Last: 19}, Records: recs(2, 12, 17, 1)}
	first, second := b.Range.Halves()
	if diff := cmp.Diff([]shape{{2, first, []int64{12, 13, 14}}, {2, second, []int64{15, 16, 17}}}, shapes([]batch.Batch{b.Sub(first), b.Sub(second)})); diff != "" {
		t.Errorf("Sub (-muốn +nhận):\n%s", diff)
	}
}
