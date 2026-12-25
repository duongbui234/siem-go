//go:build integration

package app_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// sampleOf đọc giá trị của đúng một chuỗi số trong thân /metrics, ví dụ `siem_queue_stopped{topic="t"}`;
// ok = false khi chuỗi đó vắng.
func sampleOf(body, series string) (v float64, ok bool) {
	for line := range strings.Lines(body) {
		if rest, found := strings.CutPrefix(line, series+" "); found {
			v, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
			return v, err == nil
		}
	}
	return 0, false
}

// Cả chương trình: ingest và normalizer trong một tiến trình cùng phơi số đo hàng đợi của topic mình ghi,
// không trùng tên nhau. PostgreSQL chết thì log vẫn vào kho và phép đo vẫn chạy: đường nhận chỉ phụ thuộc
// Kafka (INV-15). Bài cũng canh chỗ ghép của từng target: producer mang Hook của đúng phép đo, và phép đo
// hỏi đúng nhóm đọc.
func TestFill_PostgresDown_INV15(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	seedSource(t, db, web01)
	dsn, postgres := behind(t, testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal())
	names := kafkax.NewNames(testkit.Name(t, "fill") + "-")
	createTopics(t, identity.Profile, names, nil,
		names.IngestRaw, names.EventsNorm, names.IngestRawDLQ, names.EventsNormDLQ)
	a := newAllTargets(t,
		"SIEM_INSTALL_ID="+identity.ID.String(),
		"SIEM_INSTALL_PROFILE="+string(identity.Profile),
		"SIEM_KAFKA_TOPIC_PREFIX="+strings.TrimSuffix(names.IngestRaw, "ingest.raw"),
		"SIEM_CLICKHOUSE_ADDR="+strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_POSTGRES_DSN="+dsn,
		"SIEM_API_POSTGRES_DSN="+dsn)
	seedCert(t, db, "web-01", a.web)
	adm, logs, stop := a.run(t)
	waitUntil(t, "/readyz 200", func() bool { code, _ := adm.get("/readyz"); return code == http.StatusOK })

	topics := []string{names.IngestRaw, names.EventsNorm}
	series := func(name, topic string) string { return "siem_queue_" + name + `{topic="` + topic + `"}` }
	empty := func() bool { // cả hai hàng đợi trống hẳn
		_, body := adm.get("/metrics")
		for _, topic := range topics {
			if v, ok := sampleOf(body, series("fill_ratio", topic)); !ok || v != 0 {
				return false
			}
		}
		return true
	}
	waitUntil(t, "cả hai topic đã đo xong lần đầu", func() bool {
		_, body := adm.get("/metrics")
		for _, topic := range topics {
			if stopped, ok := sampleOf(body, series("stopped", topic)); !ok || stopped != 0 {
				return false
			}
		}
		return true
	})
	if _, body := adm.get("/metrics"); !empty() {
		t.Errorf("chưa có log nào mà mức đầy khác 0:\n%s", grep(body, "siem_queue_fill_ratio"))
	}
	_, body := adm.get("/metrics")
	if v, ok := sampleOf(body, "siem_disk_usable_bytes"); !ok || v <= 0 {
		t.Errorf("siem_disk_usable_bytes = %v, %v; muốn chỗ trống của ổ Kafka:\n%s", v, ok, grep(body, "siem_disk"))
	}

	postgres.Cut()
	cut := time.Now()
	waitUntil(t, `/readyz nói postgres "down"`, func() bool {
		_, body := adm.get("/readyz")
		return strings.Contains(body, `"postgres":"down"`)
	})
	conn := dialSyslog(t, logValue(logs, "syslog tls listening", "addr"), a.pki, a.web)
	// Mỗi vòng gửi một dòng lúc cả hai hàng đợi trống. Mức đầy lên trên 0 mà chưa có lần đo nào mới thì chỉ
	// có thể do producer tự báo; một lần đo chen vào giữa thì thử vòng nữa.
	counted := map[string]bool{}
	lines := 0
	for ; len(counted) < len(topics); lines++ {
		if lines == 6 {
			t.Fatalf("sau %d dòng, chỉ các topic %v có mức đầy tăng trước lần đo kế: producer của target không báo cho phép đo", lines, counted)
		}
		waitUntil(t, "hai nhóm đọc hết thì mức đầy về 0", empty)
		sent := time.Now()
		sendLine(t, conn, lines)
		waitUntil(t, "mức đầy tăng, hay một lần đo mới", func() bool {
			_, body := adm.get("/metrics")
			measured := false
			for _, topic := range topics {
				age, _ := sampleOf(body, series("measure_age_seconds", topic))
				if age < time.Since(sent).Seconds() {
					measured = true
				} else if v, _ := sampleOf(body, series("fill_ratio", topic)); v > 0 {
					counted[topic] = true
				}
			}
			return measured || len(counted) == len(topics)
		})
	}
	waitUntil(t, "hai nhóm đọc hết thì mức đầy về 0", empty)
	waitUntil(t, "mọi dòng thành sự kiện khi PostgreSQL chết", func() bool { return endOffsets(t, names.EventsNorm) == int64(lines) })
	waitUntil(t, "một lần đo mới sau khi PostgreSQL chết, có giờ của bản ghi vừa ghi", func() bool {
		_, body := adm.get("/metrics")
		for _, topic := range topics {
			age, ok := sampleOf(body, series("measure_age_seconds", topic))
			held, kept := sampleOf(body, series("held_hours", topic))
			if !ok || age >= time.Since(cut).Seconds() || !kept || held > 0.1 {
				return false
			}
		}
		return true
	})
	if err := stop(); err != nil {
		t.Errorf("Run khi tắt = %v, muốn nil", err)
	}
}
