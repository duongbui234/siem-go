//go:build integration

package e2e_test

// Cụm năm tiến trình: một bản cài mà mỗi target chạy riêng, như bản cài nhiều máy. Dùng cho các bài của
// `make e2e` và cho các bài giết tiến trình.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// labReachable thử mở một kết nối TCP tới Kafka, ClickHouse và PostgreSQL của lab, một lần cho cả
// lượt. Chỉ để phân biệt "không có lab" với "bài hỏng"; lab dựng dở thì các bài tự báo.
var labReachable = sync.OnceValue(func() error {
	pg, err := url.Parse(testkit.PostgresDSN().Reveal())
	if err != nil {
		return errors.New("postgres dsn: not a URL") // không bọc err: nó chép cả DSN có mật khẩu
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var d net.Dialer
	for _, addr := range []string{testkit.KafkaBrokers()[0], testkit.ClickHouseAddr()[0], pg.Host} {
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("dial %s: %w", addr, err)
		}
		_ = conn.Close()
	}
	return nil
})

// cluster là một bản cài chạy bằng năm tiến trình thật, mỗi target một tiến trình.
type cluster struct {
	in                                  *install
	ingest, normalizer, sink, jobs, api *child
	ingestState                         string       // thư mục trạng thái riêng của ingest, giữ qua lần khởi động lại
	reader                              *running     // chỉ dùng để đếm trong kho, nối thẳng, không bị cắt
	client                              *http.Client // dùng lại cho mọi lô gửi vào
	single                              bool         // một tiến trình -target=all: năm trường trên cùng trỏ vào nó
}

// newCluster dựng phần chung của cụm: đường đọc kho và client gửi log.
func newCluster(t *testing.T, in *install) *cluster {
	t.Helper()
	search, err := chquery.Open(t.Context(), chtest.Config(in.chDB, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = search.Close() })
	return &cluster{in: in, reader: &running{in: in, search: search}, client: in.httpsClient(t, 4)}
}

// startAllInOne bật bản cài kiểu một máy: một tiến trình chạy mọi target, nên giết nó là giết mọi thứ
// cùng lúc.
func startAllInOne(t *testing.T, in *install) *cluster {
	t.Helper()
	c := newCluster(t, in)
	c.single, c.ingestState = true, t.TempDir()
	c.restart(t, "all")
	return c
}

// startCluster bật năm tiến trình của bản cài in, tiến trình nào cũng có tên cố định. readerEnv đi
// riêng vào normalizer và event-sink, hai tiến trình đọc Kafka.
func startCluster(t *testing.T, in *install, readerEnv ...string) *cluster {
	t.Helper()
	c := newCluster(t, in)
	c.ingestState = t.TempDir()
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
	req.Header.Set("Authorization", "Bearer "+c.in.apiKey)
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
