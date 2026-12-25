package writer_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink/batch"
	"github.com/duongbui234/siem-go/internal/sink/writer"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// storeErr là lỗi của kho giả, tự khai nhóm như chquery.Error.
type storeErr struct{ class errclass.Class }

func (e storeErr) Error() string         { return "store " + e.class.String() }
func (e storeErr) Class() errclass.Class { return e.class }

// store giả đúng hai tính chất của ClickHouse mà writer dựa vào (đã kiểm trên máy thật ở
// chquery/insert_integration_test.go): token đã thấy thì không thêm dòng, và một dòng hỏng làm cả
// INSERT bị từ chối.
type store struct {
	mu       sync.Mutex
	tokens   map[string]bool
	events   []string        // event_id đã ghi, theo thứ tự
	poison   map[string]bool // event_id bị từ chối
	calls    []call
	fail     func(n int) error               // lỗi của lần gọi thứ n (từ 1), nil là theo luật trên
	duration func(ctx context.Context) error // thời gian một INSERT
}

type call struct {
	at    time.Time
	token string
	rows  int
}

func (s *store) Insert(ctx context.Context, _, token string, cols []chquery.Column) error {
	var ids []string
	for _, c := range cols {
		if c.Name == "event_id" {
			for _, id := range c.Values.([][]byte) {
				ids = append(ids, string(id))
			}
		}
	}
	s.mu.Lock()
	s.calls = append(s.calls, call{time.Now(), token, len(ids)})
	n := len(s.calls)
	s.mu.Unlock()
	if s.duration != nil {
		if err := s.duration(ctx); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		if err := s.fail(n); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(ids, func(id string) bool { return s.poison[id] }) {
		return storeErr{errclass.Data}
	}
	if !s.tokens[token] {
		s.tokens[token] = true
		s.events = append(s.events, ids...)
	}
	return nil
}

// producer giả topic DLQ.
type producer struct {
	mu      sync.Mutex
	letters []*dlqv1.DeadLetter // các thư đã nhận, theo thứ tự
	fail    func(n int) error   // lỗi của cả lần gọi thứ n
	// failOne là lỗi của riêng thư có offset nguồn đó ở lần gọi thứ n.
	failOne func(n int, offset int64) error
	limit   int   // thư dài hơn ngần này byte bị từ chối như quá trần; 0 là không trần
	sent    []int // số bản ghi của từng lần gọi
	calls   int
	onSend  func()
}

// ProduceEach nhận từng thư trừ những thư mà fail, failOne hay limit từ chối.
func (p *producer) ProduceEach(_ context.Context, recs ...*kgo.Record) []error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.sent = append(p.sent, len(recs))
	if p.onSend != nil {
		p.onSend()
	}
	errs := make([]error, len(recs))
	var all error
	if p.fail != nil {
		all = p.fail(p.calls)
	}
	for i, r := range recs {
		var d dlqv1.DeadLetter
		switch err := proto.Unmarshal(r.Value, &d); {
		case err != nil:
			errs[i] = err
		case all != nil:
			errs[i] = all
		case p.limit > 0 && len(r.Value) > p.limit:
			errs[i] = kafkax.ErrTooLarge
		case p.failOne != nil && p.failOne(p.calls, d.GetSourceOffset()) != nil:
			errs[i] = p.failOne(p.calls, d.GetSourceOffset())
		default:
			p.letters = append(p.letters, &d)
		}
	}
	return errs
}

func (p *producer) offsets() []int64 {
	var out []int64
	for _, d := range p.letters {
		out = append(out, d.GetSourceOffset())
	}
	return out
}

// fixture là writer nối với kho giả và DLQ giả.
type fixture struct {
	store *store
	dlq   *producer
	w     *writer.Writer
}

// newFixture dựng writer với kho giả nhận mọi thứ.
func newFixture() *fixture {
	f := &fixture{
		store: &store{tokens: map[string]bool{}, poison: map[string]bool{}},
		dlq:   &producer{},
	}
	f.w = writer.New(writer.Config{DLQTopic: "events.norm.dlq", Gate: testkit.InstallGate()}, f.store, f.dlq, writer.Hooks{})
	return f
}

// id là mã sự kiện giả của bản ghi ở offset.
func id(offset int64) string { return fmt.Sprintf("event-%010d", offset) } //nolint:forbidigo // chuỗi định danh trong test, không phải SQL

// topicID là mã topic giả của mọi lô trong bộ test này.
var topicID = [16]byte{0x11, 0x22, 0x33}

// lot tạo lô [first..last] của partition 3; broken là offset có bản ghi không giải mã được.
func lot(t *testing.T, first, last int64, broken ...int64) batch.Batch {
	t.Helper()
	b := batch.Batch{Partition: 3, Range: batch.Range{First: first, Last: last}}
	at := timestamppb.New(time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC))
	for o := first; o <= last; o++ {
		v, err := proto.Marshal(&eventv1.NormalizedEvent{
			EventId: []byte(id(o)), SourceId: "web01",
			Time: at, ReceivedAt: at, ExpiresAt: at,
			InstallId: testkit.InstallID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
		})
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(broken, o) {
			v = []byte{0xff, 0xff}
		}
		b.Records = append(b.Records, &kgo.Record{Topic: "events.norm", Partition: 3, Offset: o, Value: v})
	}
	return b
}

// eventIDs trả mã sự kiện của các offset [first..last], trừ except.
func eventIDs(first, last int64, except ...int64) []string {
	var out []string
	for o := first; o <= last; o++ {
		if !slices.Contains(except, o) {
			out = append(out, id(o))
		}
	}
	return out
}

// check so want với got và báo phần khác nhau dưới tên what.
func check(t *testing.T, what string, want, got any) {
	t.Helper()
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("%s (-muốn +nhận):\n%s", what, diff)
	}
}

// Kho chết một lúc: thử lại cùng token có backoff, và cuối cùng mỗi sự kiện vào kho đúng một lần.
func TestWrite_RetriesTransientWithSameToken(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.store.fail = func(n int) error {
			if n <= 12 {
				return storeErr{errclass.Transient}
			}
			return nil
		}
		if err := f.w.Write(t.Context(), topicID, lot(t, 100, 149)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		check(t, "sự kiện trong kho", eventIDs(100, 149), f.store.events)
		if len(f.store.calls) != 13 {
			t.Fatalf("%d lần INSERT, muốn 13", len(f.store.calls))
		}
		for i, c := range f.store.calls {
			// Công thức có bài golden riêng ở gói ids; ở đây kiểm writer đưa đúng mã topic, partition và dải.
			if c.token != ids.BlockToken(topicID, 3, 100, 149, 0, 0) {
				t.Errorf("lần %d dùng token %s, muốn token của dải [100..149]", i, c.token)
			}
			if i == 0 {
				continue
			}
			// Backoff 100 ms nhân đôi tới 30 s, jitter lấy từ nửa tới đủ.
			full := min(100*time.Millisecond<<(i-1), 30*time.Second)
			if gap := c.at.Sub(f.store.calls[i-1].at); gap < full/2 || gap > full {
				t.Errorf("chờ trước lần %d là %v, muốn trong [%v, %v]", i, gap, full/2, full)
			}
		}
	})
}

// Một dòng bị kho từ chối: chia đôi tới đúng dòng đó, một bản DLQ có toạ độ, mọi dòng khác vào kho.
// Chạy lại cả lô như sau khi sập trước commit: không thêm dòng nào vì mọi nửa ra đúng token cũ.
func TestWrite_BisectsRejectedRow(t *testing.T) {
	t.Parallel()
	for _, bad := range [][]int64{{100}, {117}, {149}, {110, 111}, {100, 125, 149}} {
		t.Run(fmt.Sprint(bad), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newFixture()
				for _, o := range bad {
					f.store.poison[id(o)] = true
				}
				if err := f.w.Write(t.Context(), topicID, lot(t, 100, 149)); err != nil {
					t.Fatalf("Write: %v", err)
				}
				check(t, "sự kiện trong kho", eventIDs(100, 149, bad...), f.store.events)
				check(t, "offset trong DLQ", bad, f.dlq.offsets())
				d := f.dlq.letters[0]
				if d.GetSourceTopic() != "events.norm" || d.GetSourcePartition() != 3 || d.GetStage() != "sink" ||
					len(d.GetValue()) == 0 || d.GetFailedAt() == nil {
					t.Errorf("bản DLQ thiếu toạ độ hoặc bản gốc: %v", d)
				}
				if got, want := d.GetError(), "clickhouse rejected row"; got != want {
					t.Errorf("lý do = %q, muốn %q", got, want)
				}

				if err := f.w.Write(t.Context(), topicID, lot(t, 100, 149)); err != nil {
					t.Fatalf("Write lần hai: %v", err)
				}
				check(t, "sự kiện sau khi ghi lại cả lô", eventIDs(100, 149, bad...), f.store.events)
			})
		})
	}
}

// Bản ghi hỏng mà sink tự thấy: vào DLQ xong rồi mới INSERT phần còn lại, và không tốn lần chia nào.
func TestWrite_RejectsBeforeInsert(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.dlq.onSend = func() {
			if len(f.store.calls) != 0 {
				t.Error("INSERT chạy trước khi bản ghi hỏng đã vào DLQ")
			}
		}
		if err := f.w.Write(t.Context(), topicID, lot(t, 10, 19, 12, 15)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		check(t, "offset trong DLQ", []int64{12, 15}, f.dlq.offsets())
		check(t, "lý do", "event not decodable", f.dlq.letters[0].GetError())
		// Thư lỗi chỉ ngược về đúng bản ghi: mã topic, partition, offset.
		check(t, "vị trí của thư lỗi", topicID[:], f.dlq.letters[0].GetSourceTopicId())
		check(t, "partition", int32(3), f.dlq.letters[0].GetSourcePartition())
		check(t, "sự kiện trong kho", eventIDs(10, 19, 12, 15), f.store.events)
		if len(f.store.calls) != 1 {
			t.Errorf("%d lần INSERT, muốn 1", len(f.store.calls))
		}
	})
}

// Cả lô hỏng: không gửi INSERT rỗng.
func TestWrite_AllRejected(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		if err := f.w.Write(t.Context(), topicID, lot(t, 10, 11, 10, 11)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if len(f.store.calls) != 0 || len(f.dlq.letters) != 2 {
			t.Errorf("%d INSERT, %d bản DLQ; muốn 0 và 2", len(f.store.calls), len(f.dlq.letters))
		}
	})
}

// Lược đồ lệch hay sai quyền: dừng ngay, không thử lại, trả lỗi để người gọi không commit.
func TestWrite_BugStopsAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.store.fail = func(int) error { return storeErr{errclass.Bug} }
		err := f.w.Write(t.Context(), topicID, lot(t, 1, 5))
		if errclass.Of(err) != errclass.Bug || errors.Is(err, writer.ErrStopped) {
			t.Errorf("Write = %v, muốn lỗi Bug của kho", err)
		}
		if len(f.store.calls) != 1 || len(f.dlq.letters) != 0 {
			t.Errorf("%d INSERT, %d bản DLQ; muốn 1 và 0", len(f.store.calls), len(f.dlq.letters))
		}
	})
}

// DLQ không ghi được thì lô chưa xong: thử lại tới khi được, INSERT chưa chạy.
func TestWrite_RetriesDeadLetter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.dlq.fail = func(n int) error {
			if len(f.store.calls) != 0 {
				t.Error("INSERT chạy khi DLQ chưa nhận bản ghi hỏng")
			}
			if n <= 3 {
				return context.DeadlineExceeded
			}
			return nil
		}
		if err := f.w.Write(t.Context(), topicID, lot(t, 1, 3, 2)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		check(t, "offset trong DLQ", []int64{2}, f.dlq.offsets())
		check(t, "sự kiện trong kho", eventIDs(1, 3, 2), f.store.events)
	})
}

// Thư lỗi của một bản ghi quá to cho Kafka: gửi lại nó không kèm nội dung, chỉ nó thôi. Không làm vậy
// thì target dừng, khởi động lại đọc đúng bản ghi đó và dừng tiếp, partition kẹt mãi.
func TestWrite_DeadLetterTooLarge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.dlq.limit = 1000
		b := lot(t, 1, 3, 1, 2)
		b.Records[1].Value = bytes.Repeat([]byte{0xff}, 2000) // offset 2
		if err := f.w.Write(t.Context(), topicID, b); err != nil {
			t.Fatalf("Write: %v", err)
		}
		check(t, "offset trong DLQ", []int64{1, 2}, f.dlq.offsets())
		check(t, "số bản của từng lần gửi", []int{2, 1}, f.dlq.sent)
		small, big := f.dlq.letters[0], f.dlq.letters[1]
		check(t, "giá trị của thư vừa trần", []byte{0xff, 0xff}, small.GetValue())
		check(t, "nội dung của thư quá to", 0, len(big.GetValue())+len(big.GetKey()))
		check(t, "lý do của thư quá to", "event not decodable (content omitted: too_large)", big.GetError())
		check(t, "vị trí còn nguyên", topicID[:], big.GetSourceTopicId())
		check(t, "sự kiện trong kho", eventIDs(3, 3), f.store.events)
	})
}

// Một thư lỗi ghi được, một thư không: lần sau chỉ gửi thư chưa bền.
func TestWrite_ResendsOnlyFailedDeadLetters(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.dlq.failOne = func(n int, offset int64) error {
			if n == 1 && offset == 2 {
				return context.DeadlineExceeded
			}
			return nil
		}
		if err := f.w.Write(t.Context(), topicID, lot(t, 1, 3, 1, 2)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		check(t, "offset trong DLQ", []int64{1, 2}, f.dlq.offsets())
		check(t, "số bản của từng lần gửi", []int{2, 1}, f.dlq.sent)
	})
}

// Tắt khi INSERT đang chạy: INSERT chạy nốt và lô được tính là xong, để commit được.
func TestWrite_StopLetsRunningInsertFinish(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.store.duration = func(ctx context.Context) error { return sleep(ctx, 10*time.Second) }
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		if err := f.w.Write(ctx, topicID, lot(t, 1, 5)); err != nil {
			t.Errorf("Write = %v, muốn nil vì INSERT đang chạy đã xong", err)
		}
		check(t, "sự kiện trong kho", eventIDs(1, 5), f.store.events)
	})
}

// INSERT treo lúc tắt: bỏ sau 18 s kể từ tín hiệu tắt, trả ErrStopped vì không biết kho đã ghi chưa.
func TestWrite_StopGivesUpHungInsert(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.store.duration = func(ctx context.Context) error { return sleep(ctx, time.Hour) }
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(5*time.Second, cancel)
		begin := time.Now()
		if err := f.w.Write(ctx, topicID, lot(t, 1, 5)); !errors.Is(err, writer.ErrStopped) {
			t.Errorf("Write = %v, muốn ErrStopped", err)
		}
		if took := time.Since(begin); took != 23*time.Second {
			t.Errorf("Write trả về sau %v, muốn 5 s + 18 s", took)
		}
		if len(f.store.calls) != 1 {
			t.Errorf("%d lần INSERT, muốn không thử lại khi đang tắt", len(f.store.calls))
		}
	})
}

// Một INSERT treo khi đang chạy bình thường bị cắt sau 30 s rồi thử lại.
func TestWrite_InsertTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.store.duration = func(ctx context.Context) error {
			if len(f.store.calls) == 1 {
				return sleep(ctx, time.Hour)
			}
			return nil
		}
		begin := time.Now()
		if err := f.w.Write(t.Context(), topicID, lot(t, 1, 5)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if took := time.Since(begin); took < 30*time.Second || took > 31*time.Second {
			t.Errorf("Write mất %v, muốn hơn 30 s một chút", took)
		}
	})
}

// Tắt khi đang chờ thử lại: thôi ngay, không gửi thêm INSERT nào, kể cả nửa sau của lô bị chia.
func TestWrite_StopDuringBackoff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture()
		f.store.fail = func(int) error { return storeErr{errclass.Transient} }
		ctx, cancel := context.WithCancel(t.Context())
		stop := time.Now().Add(20 * time.Second)
		time.AfterFunc(20*time.Second, cancel)
		if err := f.w.Write(ctx, topicID, lot(t, 1, 5)); !errors.Is(err, writer.ErrStopped) {
			t.Errorf("Write = %v, muốn ErrStopped", err)
		}
		if !time.Now().Equal(stop) {
			t.Errorf("Write trả về muộn %v sau tín hiệu tắt", time.Since(stop))
		}
		if last := f.store.calls[len(f.store.calls)-1].at; last.After(stop) {
			t.Error("còn INSERT sau tín hiệu tắt")
		}
	})
}

// sleep chờ d hoặc tới khi ctx kết thúc, cho kho giả chạy lâu.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// TestWrite_ForeignInstallStops: một bản ghi của bản cài khác giữa lô thì không ghi dòng nào và
// không đẩy gì vào DLQ: ghi nửa lô rồi mới dừng là thêm dòng trùng mỗi lần khởi động lại.
func TestWrite_ForeignInstallStops(t *testing.T) {
	t.Parallel()
	f := newFixture()
	b := lot(t, 0, 4)
	ev := &eventv1.NormalizedEvent{}
	if err := proto.Unmarshal(b.Records[2].Value, ev); err != nil {
		t.Fatal(err)
	}
	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	ev.InstallId = other[:]
	v, err := proto.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	b.Records[2].Value = v

	err = f.w.Write(t.Context(), topicID, b)
	var mismatch *install.MismatchError
	if !errors.As(err, &mismatch) || !strings.Contains(err.Error(), "offset 2") {
		t.Fatalf("Write = %v, muốn *MismatchError nêu offset 2", err)
	}
	if errclass.Of(err) != errclass.Bug {
		t.Errorf("errclass = %v, muốn bug để target dừng", errclass.Of(err))
	}
	if len(f.store.calls) != 0 || len(f.dlq.letters) != 0 {
		t.Errorf("đã gọi INSERT %d lần, DLQ %d bản; muốn không gì", len(f.store.calls), len(f.dlq.letters))
	}
}

// TestRefill_NewTokenPerNumber: đọc bù ghi lại đúng dải đã ghi mà vẫn được kho nhận, vì token mang số lần
// đọc bù. Cùng số thì kho bỏ lần thứ hai, nên thử lại trong một lượt không nhân đôi. Lô có dòng hỏng thì
// mọi nửa của nó cũng mang số đó.
func TestRefill_NewTokenPerNumber(t *testing.T) {
	t.Parallel()
	f := newFixture()
	b := lot(t, 100, 103)
	if err := f.w.Write(t.Context(), topicID, b); err != nil {
		t.Fatalf("Write: %v", err)
	}
	f.store.events = nil // khối đã mất khỏi kho, token thì còn
	if err := f.w.Write(t.Context(), topicID, b); err != nil || len(f.store.events) != 0 {
		t.Fatalf("ghi lại bằng đường thường: %v, kho nhận %v; muốn bị bỏ vì token cũ", err, f.store.events)
	}
	for range 2 {
		if err := f.w.Refill(t.Context(), topicID, 3, 7, b.Records); err != nil {
			t.Fatalf("Refill: %v", err)
		}
	}
	check(t, "sự kiện sau hai lần đọc bù cùng số", eventIDs(100, 103), f.store.events)
	check(t, "token đọc bù", ids.BlockToken(topicID, 3, 100, 103, 0, 7), f.store.calls[2].token)

	f.store.events, f.store.calls = nil, nil
	f.store.poison[id(102)] = true
	if err := f.w.Refill(t.Context(), topicID, 3, 8, b.Records); err != nil {
		t.Fatalf("Refill lô có dòng hỏng: %v", err)
	}
	check(t, "sự kiện của lô có dòng hỏng", eventIDs(100, 103, 102), f.store.events)
	check(t, "thư lỗi", []int64{102}, f.dlq.offsets())
	want := map[string]bool{}
	for _, r := range [][2]int64{{100, 103}, {100, 101}, {102, 103}, {102, 102}, {103, 103}} {
		want[ids.BlockToken(topicID, 3, r[0], r[1], 0, 8)] = true
	}
	for i, c := range f.store.calls {
		if !want[c.token] {
			t.Errorf("lần INSERT %d dùng token không mang số đọc bù 8", i)
		}
	}
}

// TestRefill_Edges: số 0 là token của đường thường nên bị từ chối, không ghi gì; không có bản ghi nào thì
// không làm gì.
func TestRefill_Edges(t *testing.T) {
	t.Parallel()
	f := newFixture()
	if err := f.w.Refill(t.Context(), topicID, 3, 0, lot(t, 1, 2).Records); !errors.Is(err, writer.ErrNoRefillNumber) {
		t.Errorf("Refill số 0 = %v, muốn ErrNoRefillNumber", err)
	}
	if err := f.w.Refill(t.Context(), topicID, 3, 1, nil); err != nil {
		t.Errorf("Refill không bản ghi = %v", err)
	}
	if len(f.store.calls) != 0 {
		t.Errorf("kho bị gọi %d lần, muốn 0", len(f.store.calls))
	}
}
