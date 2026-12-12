//go:build integration

package normalize_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	dlqv1 "github.com/duongbui234/mini-siem/gen/siem/dlq/v1"
	eventv1 "github.com/duongbui234/mini-siem/gen/siem/event/v1"
	"github.com/duongbui234/mini-siem/internal/normalize"
	"github.com/duongbui234/mini-siem/internal/platform/health"
	"github.com/duongbui234/mini-siem/internal/platform/kafkax"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
)

// Seam: target normalizer trên Kafka thật của lab (spec Phase 1, Testing Decisions tầng 2):
// vào là ingest.raw, ra là events.norm và DLQ. Test tự produce envelope như Ingest Gateway.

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

func TestService_IngestRawToEventsNorm(t *testing.T) {
	t.Parallel()
	in, out, dlq := testkit.Topic(t, 2), testkit.Topic(t, 2), testkit.Topic(t, 1)
	group := testkit.Name(t, "normalizer")
	registry := filepath.Join(t.TempDir(), "registry.yaml")
	if err := os.WriteFile(registry, []byte(registryYAML), 0o600); err != nil {
		t.Fatalf("ghi registry: %v", err)
	}

	lines := []string{
		`<86>1 2026-11-25T09:15:02.123+07:00 acme-bastion-01 sshd 2211 sshd [siem@32473 tenant="globex"] Failed password for root from 45.9.1.2 port 51234 ssh2`,
		`<86>Nov 25 09:15:12 acme-bastion-01 sshd[2211]: Accepted publickey for deploy from 10.0.1.5 port 51514 ssh2`,
		`<86>1 2026-11-25T02:15:15Z acme-bastion-01 sshd 2217 - - pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)`,
	}
	var recs []*kgo.Record
	wantIDs := map[string]bool{}
	for i, l := range lines {
		env := envelope(t, "acme", "web01", uint64(i), []byte(l))
		wantIDs[hex.EncodeToString(env.GetEventId())] = true
		b, err := proto.Marshal(env)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		recs = append(recs, &kgo.Record{Topic: in, Key: []byte("acme|web01"), Value: b})
	}
	// Envelope không giải mã được: phải vào DLQ, không chặn các bản ghi khác.
	recs = append(recs, &kgo.Record{Topic: in, Key: []byte("acme|web01"), Value: []byte{0xff, 0xff}})

	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), recs...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}

	svc, err := normalize.New(normalize.Config{
		Kafka:        kafkax.Config{Brokers: testkit.KafkaBrokers()},
		RegistryFile: registry,
		Group:        group, InputTopic: in, OutputTopic: out, DLQTopic: dlq,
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
		if !bytes.Equal(r.Key, []byte("acme|web01")) {
			t.Errorf("khoá events.norm = %q, muốn giữ acme|web01", r.Key)
		}
		var ev eventv1.NormalizedEvent
		if err := proto.Unmarshal(r.Value, &ev); err != nil {
			t.Fatalf("events.norm không phải NormalizedEvent: %v", err)
		}
		gotIDs[hex.EncodeToString(ev.GetEventId())] = true
		classes[ev.GetClassUid()]++
		var o struct {
			Metadata struct {
				TenantUID string `json:"tenant_uid"`
				Version   string
			}
		}
		if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil || o.Metadata.TenantUID != "acme" || o.Metadata.Version != "1.10.0" || ev.GetTenantId() != "acme" {
			t.Errorf("sự kiện %x: tenant %q/%q, ocsf %q (err %v), muốn acme, 1.10.0", ev.GetEventId(), ev.GetTenantId(), o.Metadata.TenantUID, o.Metadata.Version, err)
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
	adm := kadm.NewClient(mustClient(t))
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

func mustClient(t *testing.T) *kgo.Client {
	t.Helper()
	cl, err := kgo.NewClient(kgo.SeedBrokers(testkit.KafkaBrokers()...))
	if err != nil {
		t.Fatalf("kgo.NewClient: %v", err)
	}
	t.Cleanup(cl.Close)
	return cl
}
