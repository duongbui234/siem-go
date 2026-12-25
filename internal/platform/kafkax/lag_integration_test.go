//go:build integration

package kafkax_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

const lagMetric = "siem_kafka_consumer_lag_records"

// lagSamples trả lag theo partition của (group, topic) trong một lần scrape reg.
func lagSamples(t *testing.T, reg *prometheus.Registry, group, topic string) map[int]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	out := map[int]float64{}
	for _, f := range families {
		if f.GetName() != lagMetric {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["group"] != group || labels["topic"] != topic {
				continue
			}
			p, err := strconv.Atoi(labels["partition"])
			if err != nil {
				t.Fatalf("nhãn partition = %q", labels["partition"])
			}
			out[p] = m.GetGauge().GetValue()
		}
	}
	return out
}

// Lag lấy từ broker nên tăng khi topic dài thêm dù consumer đứng yên: đó là lúc cần thấy nó nhất.
func TestRegisterLag(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 2)
	group := testkit.Name(t, "lag")
	cfg := kafkax.Config{Brokers: testkit.KafkaBrokers()}
	reg := prometheus.NewRegistry()
	insp := inspector(t, cfg)
	stop, err := kafkax.RegisterLag(reg, insp, group, topic)
	if err != nil {
		t.Fatalf("RegisterLag: %v", err)
	}
	t.Cleanup(stop)
	// -target=all: mỗi target một group, cùng một registry.
	stopOther, err := kafkax.RegisterLag(reg, insp, testkit.Name(t, "lag"), topic)
	if err != nil {
		t.Fatalf("RegisterLag group thứ hai: %v", err)
	}
	t.Cleanup(stopOther)

	p, err := kafkax.NewProducer(cfg)
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	t.Cleanup(p.Close)
	recs := records(topic, 5) // cùng khoá nên cùng một partition
	if err := p.ProduceSync(t.Context(), recs...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	busy := int(recs[0].Partition)

	c := newConsumer(t, group, topic)
	t.Cleanup(func() { c.Close(t.Context()) })
	got := pollN(t, c, 5)
	if err := c.Commit(t.Context(), got[:3]...); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if diff := cmp.Diff(map[int]float64{busy: 2, 1 - busy: 0}, lagSamples(t, reg, group, topic)); diff != "" {
		t.Errorf("lag sau commit 3/5 (-muốn +nhận):\n%s", diff)
	}
	if err := p.ProduceSync(t.Context(), &kgo.Record{Topic: topic, Key: []byte("acme|web01"), Value: []byte("x")}); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	if got := lagSamples(t, reg, group, topic)[busy]; got != 3 {
		t.Errorf("lag sau khi topic thêm một bản ghi = %v, muốn 3", got)
	}
}

// Kafka chết thì lần scrape chỉ thiếu lag, không hỏng: các metric khác là thứ dùng để chẩn đoán.
func TestRegisterLag_BrokerDown(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	up := prometheus.NewGauge(prometheus.GaugeOpts{Name: "siem_test_other", Help: "other"})
	reg.MustRegister(up)
	stop, err := kafkax.RegisterLag(reg, inspector(t, kafkax.Config{Brokers: []string{"127.0.0.1:1"}}), "g", "t")
	if err != nil {
		t.Fatalf("RegisterLag: %v", err)
	}
	t.Cleanup(stop)
	start := time.Now()
	families, err := reg.Gather()
	if err != nil || len(families) != 1 || families[0].GetName() != "siem_test_other" {
		t.Errorf("Gather = %v, %v; muốn đúng metric còn lại, không lỗi", families, err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("scrape mất %s khi Kafka chết, muốn dưới hạn 5 s", d)
	}
}
