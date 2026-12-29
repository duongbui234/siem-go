//go:build integration

package normalize_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: target normalizer trên Kafka thật của lab:
// vào là ingest.raw, ra là events.norm và DLQ. Test tự produce envelope như cửa nhận.

func readN(t *testing.T, group, topic string, n int) []*kgo.Record {
	t.Helper()
	c, err := kafkax.NewConsumer(kafkax.Config{Brokers: testkit.KafkaBrokers()}, group, topic)
	if err != nil {
		t.Fatalf("NewConsumer: %v", err)
	}
	defer c.Close(context.Background())
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	var got []*kgo.Record
	for len(got) < n {
		recs, err := c.Poll(ctx)
		if err != nil {
			t.Fatalf("đọc %s sau %d/%d bản ghi: %v", topic, len(got), n, err)
		}
		got = append(got, recs...)
		c.AllowRebalance()
	}
	return got
}

// queueFill trả phép đo hàng đợi mà normalize.New đòi, cho topic đầu ra out. Nhóm đọc là một tên không có
// thật: các bài ở gói này không thử mức đầy.
func queueFill(t *testing.T, out string) *kafkax.Fill {
	t.Helper()
	f, err := kafkax.NewFill(kafkax.FillConfig{
		Kafka: kafkax.Config{Brokers: testkit.KafkaBrokers()}, Topic: out, Readers: []string{testkit.Name(t, "event-sink")},
	}, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("NewFill: %v", err)
	}
	return f
}

// TestService_IngestRawToEventsNorm: ba dòng log và một bản ghi hỏng đi vào ingest.raw, ra ba sự
// kiện ở events.norm (không khoá, giữ event_id) và một bản ở DLQ; nhóm đọc commit hết cả bốn.
func TestService_IngestRawToEventsNorm(t *testing.T) {
	t.Parallel()
	in, out, dlq := testkit.Topic(t, 2), testkit.Topic(t, 2), testkit.Topic(t, 1)
	group := testkit.Name(t, "normalizer")

	lines := []string{
		`<86>1 2026-11-25T09:15:02.123+07:00 acme-bastion-01 sshd 2211 sshd [siem@32473 source="db-01"] Failed password for root from 45.9.1.2 port 51234 ssh2`,
		`<86>Nov 25 09:15:12 acme-bastion-01 sshd[2211]: Accepted publickey for deploy from 10.0.1.5 port 51514 ssh2`,
		`<86>1 2026-11-25T02:15:15Z acme-bastion-01 sshd 2217 - - pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)`,
	}
	var recs []*kgo.Record
	wantIDs := map[string]bool{}
	for i, l := range lines {
		env := envelope(t, "web01", uint64(i), []byte(l))
		wantIDs[hex.EncodeToString(env.GetEventId())] = true
		b, err := proto.Marshal(env)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		recs = append(recs, &kgo.Record{Topic: in, Value: b})
	}
	// Envelope không giải mã được: phải vào DLQ, không chặn các bản ghi khác.
	recs = append(recs, &kgo.Record{Topic: in, Value: []byte{0xff, 0xff}})

	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), recs...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}

	svc, err := normalize.New(normalize.Config{
		Kafka:   kafkax.Config{Brokers: testkit.KafkaBrokers()},
		Gate:    testkit.InstallGate(),
		Table:   newFakeTable(t),
		Parsers: newFakeParsers(),
		Fill:    queueFill(t, out),
		Group:   group, InputTopic: in, OutputTopic: out, DLQTopic: dlq,
	}, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("normalize.New: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx, health.NewChecker(nil).Probe("normalizer")) }()

	events := readN(t, testkit.Name(t, "reader"), out, 3)
	dead := readN(t, testkit.Name(t, "reader"), dlq, 1)

	gotIDs := map[string]bool{}
	classes := map[uint32]int{}
	for _, r := range events {
		if r.Key != nil {
			t.Errorf("khoá events.norm = %q, muốn không khoá", r.Key)
		}
		var ev eventv1.NormalizedEvent
		if err := proto.Unmarshal(r.Value, &ev); err != nil {
			t.Fatalf("events.norm không phải NormalizedEvent: %v", err)
		}
		gotIDs[hex.EncodeToString(ev.GetEventId())] = true
		classes[ev.GetClassUid()]++
		var o struct {
			Metadata struct{ Version string }
		}
		if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil || o.Metadata.Version != "1.10.0" || ev.GetSourceId() != "web01" {
			t.Errorf("sự kiện %x: nguồn %q, ocsf %q (err %v), muốn web01, 1.10.0", ev.GetEventId(), ev.GetSourceId(), o.Metadata.Version, err)
		}
	}
	if diff := cmp.Diff(wantIDs, gotIDs); diff != "" {
		t.Errorf("event_id trên events.norm (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[uint32]int{3002: 2, 0: 1}, classes); diff != "" {
		t.Errorf("số sự kiện theo class_uid (-muốn +nhận):\n%s", diff)
	}
	var d dlqv1.DeadLetter
	if err := proto.Unmarshal(dead[0].Value, &d); err != nil || d.GetStage() != "normalize" || d.GetSourceTopic() != in || !bytes.Equal(d.GetValue(), []byte{0xff, 0xff}) {
		t.Errorf("DLQ = %v (err %v), muốn stage normalize, toạ độ %s, giá trị gốc", &d, err, in)
	}

	// Commit chỉ sau khi events.norm và DLQ xác nhận: offset của nhóm phải tới hết 4 bản ghi.
	// Chờ có hạn vì commit đi sau produce một chút.
	adm := testkit.Admin(t)
	deadline := time.Now().Add(30 * time.Second)
	var committed int64
	for time.Now().Before(deadline) {
		offs, err := adm.FetchOffsets(t.Context(), group)
		if err == nil {
			committed = 0
			offs.Each(func(o kadm.OffsetResponse) { committed += o.At })
			if committed == 4 {
				break
			}
		}
		select {
		case <-t.Context().Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
	if committed != 4 {
		t.Errorf("offset đã commit = %d, muốn 4", committed)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v, muốn nil khi tắt", err)
	}
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer closeCancel()
	if err := svc.Close(closeCtx); err != nil {
		t.Errorf("Close = %v", err)
	}
}

// Chưa có bản chụp nào thì normalizer không đọc: đọc sớm thì mọi nguồn đều lạ và cả hàng đợi thành
// Base Event không parser. Có bản rồi thì xử lý đúng những bản ghi đang chờ (LLD 03 mục 3.5).
func TestNormalize_WaitsForFirstSnapshot_INV04(t *testing.T) {
	t.Parallel()
	in, out, dlq := testkit.Topic(t, 1), testkit.Topic(t, 1), testkit.Topic(t, 1)
	group := testkit.Name(t, "normalizer")
	table := newFakeTable(t)
	table.loaded = make(chan struct{}) // chưa có bản chụp

	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	for i := range uint64(3) {
		b, err := proto.Marshal(envelope(t, "web01", i, []byte("<86>Nov 25 09:15:12 web01 sshd[1]: Failed password for root from 45.9.1.2 port 1 ssh2")))
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		if err := p.ProduceSync(t.Context(), &kgo.Record{Topic: in, Value: b}); err != nil {
			t.Fatalf("ProduceSync: %v", err)
		}
	}

	svc, err := normalize.New(normalize.Config{
		Kafka:   kafkax.Config{Brokers: testkit.KafkaBrokers()},
		Gate:    testkit.InstallGate(),
		Table:   table,
		Parsers: newFakeParsers(),
		Fill:    queueFill(t, out),
		Group:   group, InputTopic: in, OutputTopic: out, DLQTopic: dlq,
	}, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("normalize.New: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx, health.NewChecker(nil).Probe("normalizer")) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run khi tắt = %v", err)
		}
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer closeCancel()
		_ = svc.Close(closeCtx)
	})

	// Đủ lâu cho một consumer đang đọc ghi xong ba sự kiện.
	select {
	case err := <-done:
		t.Fatalf("Run = %v khi đang chờ bản chụp", err)
	case <-time.After(5 * time.Second):
	}
	if n := written(t, out); n != 0 {
		t.Fatalf("events.norm có %d bản ghi khi chưa có bản chụp, muốn 0", n)
	}

	close(table.loaded)
	for _, r := range readN(t, testkit.Name(t, "reader"), out, 3) {
		var ev eventv1.NormalizedEvent
		if err := proto.Unmarshal(r.Value, &ev); err != nil {
			t.Fatalf("events.norm không phải NormalizedEvent: %v", err)
		}
		if ev.GetClassUid() != 3002 || ev.GetParseError() != "" {
			t.Errorf("class_uid, parse_error = %d, %q; muốn 3002 của web01", ev.GetClassUid(), ev.GetParseError())
		}
	}
}

// events.norm bị xoá rồi tạo lại lúc normalizer đang chạy: lần ghi kế tiếp bị từ chối, target dừng
// với lỗi nêu topic đích và không commit lô đó, nên không bản ghi nào mất.
func TestNormalizer_OutputTopicRecreated(t *testing.T) {
	t.Parallel()
	in, out, dlq := testkit.Topic(t, 1), testkit.Topic(t, 1), testkit.Topic(t, 1)
	group := testkit.Name(t, "normalizer")
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	produce := func(i uint64) {
		b, err := proto.Marshal(envelope(t, "web01", i, []byte("<86>Nov 25 09:15:12 web01 sshd[1]: session opened")))
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		if err := p.ProduceSync(t.Context(), &kgo.Record{Topic: in, Value: b}); err != nil {
			t.Fatalf("ProduceSync: %v", err)
		}
	}
	produce(0)

	svc, err := normalize.New(normalize.Config{
		Kafka:   kafkax.Config{Brokers: testkit.KafkaBrokers()},
		Gate:    testkit.InstallGate(),
		Table:   newFakeTable(t),
		Parsers: newFakeParsers(),
		Fill:    queueFill(t, out),
		Group:   group, InputTopic: in, OutputTopic: out, DLQTopic: dlq,
	}, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("normalize.New: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx, health.NewChecker(nil).Probe("normalizer")) }()
	t.Cleanup(func() {
		cancel()
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer closeCancel()
		_ = svc.Close(closeCtx)
	})
	readN(t, testkit.Name(t, "reader"), out, 1)
	adm := testkit.Admin(t)
	committed := func() int64 {
		o, _ := testkit.FetchOffsets(t, adm, group).Lookup(in, 0)
		return o.At
	}
	for deadline := time.Now().Add(30 * time.Second); committed() != 1; {
		if time.Now().After(deadline) {
			t.Fatalf("offset đã commit = %d, muốn 1", committed())
		}
		time.Sleep(100 * time.Millisecond)
	}

	testkit.DeleteTopic(t, out)
	testkit.CreateTopic(t, out, 1)
	produce(1)
	select {
	case err := <-done:
		if !errors.Is(err, kafkax.ErrTopicRecreated) || !strings.Contains(err.Error(), out) {
			t.Fatalf("Run = %v, muốn ErrTopicRecreated nêu topic %s", err, out)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("normalizer vẫn chạy sau 60 s")
	}
	if at := committed(); at != 1 {
		t.Errorf("offset đã commit = %d, muốn 1: lô chưa ghi được không được commit", at)
	}
}

// TestService_DroppedLines_INV11: dòng bị parser bỏ không ra events.norm, offset của nó vẫn được commit (không đọc lại
// mãi), và số đếm theo nguồn chờ app lấy ra ghi.
func TestService_DroppedLines_INV11(t *testing.T) {
	t.Parallel()
	in, out, dlq := testkit.Topic(t, 1), testkit.Topic(t, 1), testkit.Topic(t, 1)
	group := testkit.Name(t, "normalizer")
	program, err := decl.Compile([]byte(thinned))
	if err != nil {
		t.Fatal(err)
	}

	lines := []string{"health a", "noisy b", "health c"}
	var recs []*kgo.Record
	for i, l := range lines {
		env := envelope(t, "web01", uint64(i), []byte(l))
		env.EventId = []byte("0000-giu-0000000") // 4 byte đầu "0000" = 0x30303030, chia hết cho 4: bước sample giữ
		b, err := proto.Marshal(env)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		recs = append(recs, &kgo.Record{Topic: in, Value: b})
	}
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), recs...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}

	svc, err := normalize.New(normalize.Config{
		Kafka:   kafkax.Config{Brokers: testkit.KafkaBrokers()},
		Gate:    testkit.InstallGate(),
		Table:   newFakeTable(t),
		Parsers: newFakeParsers(),
		Fill:    queueFill(t, out),
		Group:   group, InputTopic: in, OutputTopic: out, DLQTopic: dlq,
	}, slog.New(slog.DiscardHandler), nil, normalize.WithParser(renamed{Program: program, name: "sshd"}))
	if err != nil {
		t.Fatalf("normalize.New: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx, health.NewChecker(nil).Probe("normalizer")) }()

	adm := testkit.Admin(t)
	for deadline := time.Now().Add(60 * time.Second); ; {
		if o, ok := testkit.FetchOffsets(t, adm, group).Lookup(in, 0); ok && o.At == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("offset của nhóm không tới 3")
		}
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v, muốn nil khi tắt", err)
	}
	if n := written(t, out); n != 1 {
		t.Errorf("events.norm có %d bản ghi, muốn 1", n)
	}
	if diff := cmp.Diff(map[string]normalize.SkipCount{"web01": {Dropped: 2}}, svc.TakeSkips()); diff != "" {
		t.Errorf("số dòng bỏ (-muốn +nhận):\n%s", diff)
	}
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer closeCancel()
	if err := svc.Close(closeCtx); err != nil {
		t.Errorf("Close = %v", err)
	}
}
