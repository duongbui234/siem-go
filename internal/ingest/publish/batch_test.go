package publish_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// admit giữ chỗ n byte cho source và bắt bài dừng nếu bị từ chối.
func admit(t *testing.T, p *publish.Publisher, source string, n int64) *publish.Batch {
	t.Helper()
	b, err := p.Admit(source, n)
	if err != nil {
		t.Fatalf("Admit(%s, %d): %v", source, n, err)
	}
	return b
}

// refused kiểm Admit(source, n) bị từ chối đúng bằng want.
func refused(t *testing.T, p *publish.Publisher, source string, n int64, want error) {
	t.Helper()
	b, err := p.Admit(source, n)
	if !errors.Is(err, want) {
		t.Errorf("Admit(%s, %d) = %v, muốn %v", source, n, err, want)
	}
	if b != nil {
		b.Close() // lỡ được nhận thì trả lại, để các bước sau không sai theo
	}
}

// waiting kiểm kênh kết quả chưa có giá trị nào.
func waiting(t *testing.T, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		t.Fatalf("đã có kết quả (%v) khi Kafka chưa trả lời bản ghi cuối", err)
	default:
	}
}

// result đọc giá trị của kênh kết quả, phải có sẵn rồi.
func result(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	default:
		t.Fatal("chưa có kết quả")
		return nil
	}
}

// Chỗ của tiến trình chỉ trả khi Kafka đã trả lời bản ghi cuối VÀ handler đã Close: handler thoát
// rồi thì producer vẫn cầm bộ nhớ. Chỗ của nguồn trả ngay khi Close, để Kafka đứng không biến
// thành lỗi "nguồn gửi quá nhiều" (429) (INV-10).
func TestBatch_ProcessQuotaHeldUntilKafkaAnswers_INV10(t *testing.T) {
	t.Parallel()
	const limit = 10_000
	tests := []struct {
		name string
		// closeFirst: handler thoát trước khi Kafka trả lời; ngược lại thì sau.
		closeFirst bool
	}{
		{name: "handler thoát trước khi Kafka trả lời", closeFirst: true},
		{name: "Kafka trả lời trước khi handler thoát"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			k := &fakeKafka{}
			p := newPublisher(t, k, publish.Limits{PerSource: limit, Total: limit})
			b := admit(t, p, "web-01", 8_000)
			ch := b.Send([]*ingestv1.RawRecord{rec("web-01", 100), rec("web-01", 100)})
			answer := func() {
				k.finish(t, "web-01", nil)
				waiting(t, ch)
				// Còn một bản chưa có kết quả: tiến trình vẫn giữ đủ 8.000 byte.
				refused(t, p, "db-01", 4_000, publish.ErrProcessFull)
				k.finish(t, "web-01", nil)
				if err := result(t, ch); err != nil {
					t.Errorf("kết quả = %v, muốn nil", err)
				}
			}
			if tt.closeFirst {
				b.Close()
				// Phần của nguồn đã trả, phần của tiến trình chưa: lỗi là của tiến trình.
				refused(t, p, "web-01", 4_000, publish.ErrProcessFull)
				answer()
			} else {
				answer()
				refused(t, p, "db-01", 4_000, publish.ErrProcessFull)
				b.Close()
			}
			b.Close() // Close hai lần không trả chỗ hai lần
			all := admit(t, p, "db-01", limit)
			defer all.Close()
			refused(t, p, "web-01", 1, publish.ErrProcessFull)
		})
	}
}

// Nguồn đang rảnh thì một lô to hơn trần của nó vẫn vào: 4 MiB với 10.000 dòng cần khoảng 8,9
// MiB, không có luật này thì nó bị 429 mãi mãi.
func TestBatch_IdleSourceTakesOneBigBatch(t *testing.T) {
	t.Parallel()
	p := newPublisher(t, &fakeKafka{}, publish.Limits{}) // mặc định: nguồn 8 MiB, tiến trình 64 MiB
	const body, lines = 4 << 20, 10_000
	big := admit(t, p, "bastion", body)
	defer big.Close()
	if err := big.Grow(lines * publish.LineOverhead); err != nil {
		t.Fatalf("Grow của lô duy nhất: %v", err)
	}
	refused(t, p, "bastion", 1, publish.ErrSourceBusy) // nguồn đã quá trần: lô thứ hai phải chờ
	admit(t, p, "db-01", body).Close()                 // nguồn khác không bị ảnh hưởng
}

// Hai lỗi phân biệt được: đầy phần của nguồn (429) và đầy cả tiến trình (503). Grow bị từ chối thì
// lô giữ nguyên phần đã xin, và Close trả đúng phần đó.
func TestBatch_Refusals_INV10(t *testing.T) {
	t.Parallel()
	p := newPublisher(t, &fakeKafka{}, publish.Limits{PerSource: 100, Total: 250})
	first := admit(t, p, "web-01", 60)
	second := admit(t, p, "web-01", 40)
	refused(t, p, "web-01", 1, publish.ErrSourceBusy)
	if err := second.Grow(1); !errors.Is(err, publish.ErrSourceBusy) {
		t.Errorf("Grow khi nguồn đầy = %v, muốn ErrSourceBusy", err)
	}
	db := admit(t, p, "db-01", 90)
	refused(t, p, "fw-01", 61, publish.ErrProcessFull)
	if err := db.Grow(61); !errors.Is(err, publish.ErrProcessFull) {
		t.Errorf("Grow khi tiến trình đầy = %v, muốn ErrProcessFull", err)
	}
	first.Close()
	second.Close()
	db.Close()
	if err := db.Grow(1); err == nil {
		t.Error("Grow sau Close = nil, muốn lỗi")
	}
	admit(t, p, "fw-01", 250).Close() // không còn byte nào bị giữ
	refusedAll := admit(t, p, "fw-01", 250)
	defer refusedAll.Close()
	refused(t, p, "web-01", 1, publish.ErrProcessFull)
}

// Một bản ghi hỏng là cả lô hỏng, nhưng chỉ sau khi Kafka trả lời bản ghi cuối; kênh nhận đúng một
// giá trị; chỉ bản đã xác nhận được đếm (F-04, INV-01).
func TestBatch_OneFailedRecordFailsBatch_INV01(t *testing.T) {
	t.Parallel()
	k := &fakeKafka{}
	p := newPublisher(t, k, publish.Limits{})
	b := admit(t, p, "web-01", 300)
	defer b.Close()
	ch := b.Send([]*ingestv1.RawRecord{rec("web-01", 100), rec("web-01", 100), rec("web-01", 100)})
	boom := errors.New("message too large")
	k.finish(t, "web-01", nil)
	k.finish(t, "web-01", boom)
	waiting(t, ch)
	k.finish(t, "web-01", nil)
	if err := result(t, ch); !errors.Is(err, boom) {
		t.Errorf("kết quả = %v, muốn %v", err, boom)
	}
	waiting(t, ch) // không có giá trị thứ hai
	want := map[publish.HourKey]uint64{{Source: "web-01", Hour: hour}: 2}
	if diff := cmp.Diff(want, p.Counter().Snapshot()); diff != "" {
		t.Errorf("Snapshot (-muốn +nhận):\n%s", diff)
	}
}

// Những đường kết thúc ngay của Send: lô rỗng, producer từ chối vì đầy bộ đệm, bản ghi không mã
// hoá được, và gọi Send sai cách. Đường nào cũng trả đúng một giá trị và không giữ lại chỗ.
func TestBatch_SendEndsAtOnce(t *testing.T) {
	t.Parallel()
	full := errors.New("buffer full")
	bad := rec("web-01", 10)
	bad.IdempotencyKey = "\xff" // proto3 không mã hoá được chuỗi không phải UTF-8
	two := []*ingestv1.RawRecord{rec("web-01", 10), rec("web-01", 10)}
	tests := []struct {
		name    string
		reject  error
		recs    []*ingestv1.RawRecord
		before  func(*publish.Batch) // chạy trước Send đang thử
		wantNil bool
		wantErr string
	}{
		{name: "không có bản ghi nào", wantNil: true},
		{name: "producer đầy bộ đệm", reject: full, recs: two, wantErr: "buffer full"},
		{name: "bản ghi không mã hoá được", recs: []*ingestv1.RawRecord{rec("web-01", 10), bad}, wantErr: "marshal raw record"},
		{name: "Send lần hai", recs: two, before: func(b *publish.Batch) { b.Send(nil) }, wantErr: "already"},
		{name: "Send sau Close", recs: two, before: func(b *publish.Batch) { b.Close() }, wantErr: "already"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			k := &fakeKafka{full: tt.reject}
			p := newPublisher(t, k, publish.Limits{PerSource: 100, Total: 100})
			b := admit(t, p, "web-01", 100)
			if tt.before != nil {
				tt.before(b)
			}
			err := result(t, b.Send(tt.recs))
			if tt.wantNil != (err == nil) || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("kết quả = %v, muốn nil=%v chứa %q", err, tt.wantNil, tt.wantErr)
			}
			if n := len(k.sent()); n != 0 {
				t.Errorf("Kafka đang giữ %d bản ghi, muốn 0", n)
			}
			b.Close()
			admit(t, p, "db-01", 100).Close() // chỗ đã trả hết
		})
	}
}

// Shrink trả phần thừa cho cả hai trần ngay, không trả quá số đang giữ, và không còn tác dụng sau Send hay Close:
// từ đó chỗ được trả theo câu trả lời của Kafka (INV-10). Mỗi ca hỏi lại bằng cách xin đúng phần còn trống.
func TestBatch_Shrink_INV10(t *testing.T) {
	t.Parallel()
	const limit = 10_000
	tests := []struct {
		name string
		// shrink là việc làm với lô đang giữ 8.000 byte.
		shrink func(*publish.Batch)
		// free là chỗ còn trống của mỗi trần sau đó, khi nguồn khác còn giữ 1.000 byte của trần chung.
		free int64
	}{
		{name: "không trả gì", shrink: func(*publish.Batch) {}, free: 1_000},
		{name: "trả một phần", shrink: func(b *publish.Batch) { b.Shrink(5_000) }, free: 6_000},
		{name: "trả quá số đang giữ", shrink: func(b *publish.Batch) { b.Shrink(50_000) }, free: 9_000},
		{name: "số âm không xin thêm được", shrink: func(b *publish.Batch) { b.Shrink(-5_000) }, free: 1_000},
		{name: "sau Send", shrink: func(b *publish.Batch) {
			b.Send([]*ingestv1.RawRecord{{SourceId: "web-01"}})
			b.Shrink(5_000)
		}, free: 1_000},
		{name: "trả rồi Close: không trả hai lần", shrink: func(b *publish.Batch) {
			b.Shrink(5_000)
			b.Close()
			b.Shrink(3_000)
		}, free: 9_000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPublisher(t, &fakeKafka{}, publish.Limits{PerSource: limit, Total: limit})
			other := admit(t, p, "db-01", 1_000)
			defer other.Close()
			b := admit(t, p, "web-01", 8_000)
			tt.shrink(b)
			if got := p.Held(); got != limit-tt.free {
				t.Errorf("đang giữ %d byte, muốn %d", got, limit-tt.free)
			}
			admit(t, p, "app-01", tt.free).Close()
			refused(t, p, "app-01", tt.free+1, publish.ErrProcessFull)
		})
	}
}

// Cửa syslog cũng tính thêm LineOverhead cho mỗi dòng: nhiều dòng ngắn tốn bộ nhớ hơn số byte
// của chúng nhiều.
func TestPublish_CountsLineOverhead_INV10(t *testing.T) {
	t.Parallel()
	encoded := size(rec("web-01", 50)) - publish.LineOverhead
	// Đủ cho hai bản ghi nếu chỉ tính giá trị Kafka, không đủ khi tính cả phần thêm.
	p := newPublisher(t, &fakeKafka{}, publish.Limits{PerSource: 2 * encoded, Total: 1 << 20})
	ctx := context.Background()
	if err := p.Publish(ctx, rec("web-01", 50), nil); err != nil {
		t.Fatalf("Publish 1: %v", err)
	}
	if err := p.Publish(ctx, rec("web-01", 50), nil); !errors.Is(err, publish.ErrBackpressure) {
		t.Errorf("Publish 2 = %v, muốn ErrBackpressure", err)
	}
}

// Chỗ đã giữ mà chưa giao cho Kafka không phải là Kafka treo: một handler đang đọc thân chậm
// không được làm /readyz nói kafka "down". Giao rồi mà không có kết quả thì mới tính.
func TestStalled_AdmittedButNotSent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKafka{}
		p := newPublisher(t, k, publish.Limits{})
		b := admit(t, p, "web-01", 1000)
		defer b.Close()
		time.Sleep(time.Minute)
		if p.Stalled(time.Now(), 30*time.Second) {
			t.Fatal("Stalled = true khi chưa bản ghi nào được giao")
		}
		ch := b.Send([]*ingestv1.RawRecord{rec("web-01", 10)})
		time.Sleep(20 * time.Second)
		if p.Stalled(time.Now(), 30*time.Second) {
			t.Error("Stalled = true sau 20 s kể từ lúc giao, muốn false")
		}
		time.Sleep(11 * time.Second)
		if !p.Stalled(time.Now(), 30*time.Second) {
			t.Error("Stalled = false sau 31 s không có kết quả, muốn true")
		}
		k.finish(t, "web-01", nil)
		if err := result(t, ch); err != nil || p.Stalled(time.Now(), 30*time.Second) {
			t.Errorf("sau khi Kafka trả lời: kết quả %v, Stalled %v", err, p.Stalled(time.Now(), 30*time.Second))
		}
	})
}
