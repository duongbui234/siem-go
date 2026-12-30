//go:build integration

package normalize_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// splitService dựng một normalizer trên bộ topic của r, có nguồn aws01 đọc bằng cloudParser, ghi mỗi khúc chunk sự kiện
// tách rồi gọi after. Chưa chạy.
func splitService(t *testing.T, r rig, chunk int, after func() error) *normalize.Service {
	t.Helper()
	table := newFakeTable(t)
	table.sources["aws01"] = normalize.Source{Parser: "cloud", Location: time.UTC}
	svc, err := normalize.New(normalize.Config{
		Kafka:   kafkax.Config{Brokers: testkit.KafkaBrokers()},
		Gate:    testkit.InstallGate(),
		Table:   table,
		Parsers: newFakeParsers(cloudParser),
		Fill:    queueFill(t, r.out),
		Group:   r.group, InputTopic: r.in, OutputTopic: r.out, DLQTopic: r.dlq,
	}, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("normalize.New: %v", err)
	}
	normalize.SetSplitChunk(svc, chunk, after)
	return svc
}

// run chạy svc tới khi nó tự dừng hay ctx bị huỷ, đóng nó, và trả lỗi của Run qua kênh.
func run(ctx context.Context, svc *normalize.Service) <-chan error {
	done := make(chan error, 1)
	go func() {
		err := svc.Run(ctx, health.NewChecker(nil).Probe("normalizer"))
		// Đóng vẫn phải chạy khi ctx đã huỷ, nên bỏ tín hiệu huỷ nhưng giữ giá trị.
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = svc.Close(closeCtx)
		done <- err
	}()
	return done
}

// TestService_SplitArray_ResumeNoLoss: tiến trình chết sau khúc đầu thì chưa commit gì; tiến trình kế đọc lại cả lô, và
// events.norm có đủ mọi sự kiện với đúng mã cũ, không thiếu và không mã lạ.
func TestService_SplitArray_ResumeNoLoss(t *testing.T) {
	const lines, elements = 3, 4
	r := rig{in: testkit.Topic(t, 1), out: testkit.Topic(t, 1), dlq: testkit.Topic(t, 1), group: testkit.Name(t, "normalizer")}
	want := map[string]bool{}
	var values [][]byte
	for i := range uint64(lines) {
		parts := make([]string, elements)
		for n := range parts {
			parts[n] = fmt.Sprintf(`{"eventName":"A","seq":%d}`, n)
		}
		env := envelope(t, "aws01", i, []byte(`{"Records":[`+strings.Join(parts, ",")+`]}`))
		b, err := proto.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, b)
		for n := range uint64(elements) {
			want[ids.SplitEventID(ids.EventID(env.GetEventId()), n).String()] = true
		}
	}
	r.put(t, 0, values...)

	died := errors.New("chết giữa hai khúc")
	first := run(t.Context(), splitService(t, r, 2, func() error { return died }))
	select {
	case err := <-first:
		if !errors.Is(err, died) {
			t.Fatalf("Run lần đầu = %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("lần chạy đầu không dừng ở khúc đầu")
	}
	before := written(t, r.out)
	if before == 0 || before >= lines*elements {
		t.Fatalf("lần đầu ghi %d sự kiện, muốn một phần của %d", before, lines*elements)
	}

	ctx, cancel := context.WithCancel(context.Background())
	second := run(ctx, splitService(t, r, 2, nil))
	defer func() {
		cancel()
		if err := <-second; err != nil {
			t.Errorf("Run khi tắt = %v", err)
		}
	}()
	r.waitCommitted(t, 0, lines)
	total := written(t, r.out)
	got := map[string]int{}
	for _, record := range readN(t, testkit.Name(t, "reader"), r.out, int(total)) {
		var ev eventv1.NormalizedEvent
		if err := proto.Unmarshal(record.Value, &ev); err != nil {
			t.Fatal(err)
		}
		got[hex.EncodeToString(ev.GetEventId())]++
	}
	for id := range want {
		if got[id] == 0 {
			t.Errorf("mất sự kiện %s", id)
		}
	}
	if len(got) != len(want) {
		t.Errorf("có %d mã khác nhau, muốn %d", len(got), len(want))
	}
	if total != before+lines*elements {
		t.Errorf("events.norm có %d bản ghi, muốn %d của lần đầu cộng %d của lần đọc lại", total, before, lines*elements)
	}
}
