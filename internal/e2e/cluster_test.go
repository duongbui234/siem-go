//go:build integration

package e2e_test

// Cụm năm tiến trình: một bản cài mà mỗi target chạy riêng, như bản cài nhiều máy. Dùng cho các bài của
// `make e2e` và cho các bài giết tiến trình.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// cluster là một bản cài chạy bằng năm tiến trình thật, mỗi target một tiến trình.
type cluster struct {
	in                                  *install
	ingest, normalizer, sink, jobs, api *child
	ingestState                         string   // thư mục trạng thái riêng của ingest, giữ qua lần khởi động lại
	reader                              *running // chỉ dùng để đếm trong kho, nối thẳng, không bị cắt
}

// startCluster bật năm tiến trình của bản cài in, tiến trình nào cũng có tên cố định. readerEnv đi
// riêng vào normalizer và event-sink, hai tiến trình đọc Kafka.
func startCluster(t *testing.T, in *install, readerEnv ...string) *cluster {
	t.Helper()
	search, err := chquery.Open(t.Context(), chtest.Config(in.chDB, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = search.Close() })
	c := &cluster{in: in, ingestState: t.TempDir(), reader: &running{in: in, search: search}}
	c.ingest = c.startIngest(t)
	readers := append([]string{instanceEnv}, readerEnv...)
	c.normalizer = in.startChild(t, "normalizer", readers...)
	c.sink = in.startChild(t, "event-sink", readers...)
	c.jobs = in.startChild(t, "jobs", instanceEnv)
	c.api = in.startChild(t, "api", instanceEnv)
	return c
}

// startIngest bật tiến trình ingest với thư mục trạng thái riêng của nó. Riêng, để bản khởi động lại
// lúc PostgreSQL chết chỉ có đúng tệp bản chụp mà chính ingest đã ghi, như trên một máy của nó.
func (c *cluster) startIngest(t *testing.T, env ...string) *child {
	t.Helper()
	return c.in.startChild(t, "ingest", append([]string{instanceEnv, "SIEM_STATE_DIR=" + c.ingestState}, env...)...)
}

// apiAlert là phần của một cảnh báo trả về từ REST mà bài cần so.
type apiAlert struct {
	ID         string `json:"alert_id"`
	RuleID     string `json:"rule_id"`
	EventCount int    `json:"event_count"`
	Entity     []struct {
		Field string `json:"field"`
		Value string `json:"value"`
	} `json:"entity"`
}

// alerts gọi GET /v1/alerts như người trực, trả mã HTTP và, khi 200, danh sách cảnh báo.
func (c *cluster) alerts(t *testing.T) (int, []apiAlert) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.api.api+"/v1/alerts", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/alerts: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Alerts []apiAlert `json:"alerts"`
	}
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("đọc thân /v1/alerts: %v", err)
		}
	}
	return resp.StatusCode, body.Alerts
}
