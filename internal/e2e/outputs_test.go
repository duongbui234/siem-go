//go:build integration && e2e

package e2e_test

// Quét đầu ra (LLD 04 mục 3.13): chuỗi mồi đi vào siem-go qua log, token và cấu hình, rồi bài đẩy
// từng đường lỗi và tìm chúng ở mọi nơi chúng không được có mặt. Kho sự kiện, cảnh báo, và bản ghi
// gốc trong topic lỗi giữ nội dung log là đúng việc của chúng, nên không quét; câu lỗi ghi kèm bản
// tin lỗi thì có.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Chuỗi mồi. Mỗi cái khác hẳn mọi chữ mà siem-go tự viết ra, và chỉ gồm chữ thường, số, gạch và
// chấm để JSON không thoát ký tự nào. IP lấy từ TEST-NET-3. Đuôi toàn số 0 ở hai mồi để gitleaks
// thấy rõ đó là chuỗi giả; gosec nhìn tên hằng nên vẫn phải tắt ở từng dòng.
const (
	canaryUser      = "moi-user-9f3ac1"          // tên đăng nhập trong dòng log
	canaryStoreUser = "moi-kho-4471ab"           // tên mà kho sự kiện từ chối
	canaryIP        = "203.0.113.77"             // ra cảnh báo
	canaryPGIP      = "203.0.113.88"             // cảnh báo mà PostgreSQL từ chối
	canaryStoreIP   = "203.0.113.99"             // đi cùng dòng kho từ chối
	canaryPassword  = "moi-pass-000000"          //nolint:gosec // G101: mồi giả, nằm trong dòng log
	canaryWrongPG   = "moi-dsn-77e1c4a9"         // mật khẩu sai trong DSN
	canaryWrongCH   = "moi-ch-c04d19f2"          // mật khẩu ClickHouse sai
	canaryBadToken  = "sgo_moi-token-sai-5e1d8a" //nolint:gosec // G101: mồi giả
	// Đúng dạng khoá API để đi qua phần lọc dạng mà tới câu tra trong PostgreSQL.
	canaryBadAPI = "sgk_moiApiSai0000000000000000000000000000000000"
)

// scanner tìm chuỗi mồi trong một đoạn chữ.
type scanner struct {
	values map[string]string // tên mồi → giá trị
}

// forms trả các dạng một chuỗi có thể hiện ra: nguyên văn, và base64 ở cả ba độ lệch. slog viết
// []byte ra JSON thành base64, nên một lệnh log nhầm cả bản ghi không để lại chữ nào đọc được; tìm
// nguyên văn thôi thì lọt. Độ lệch là vị trí của chuỗi trong khối 3 byte của base64; mỗi độ lệch bỏ
// các ký tự dính byte đứng trước và đứng sau.
func forms(value string) []string {
	out := []string{value}
	for pad := range 3 {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, pad), value...))
		out = append(out, enc[(8*pad+5)/6:8*(pad+len(value))/6])
	}
	return out
}

// find trả tên các mồi thấy trong text, mỗi cái kèm đoạn quanh chỗ thấy, xếp theo tên.
func (s scanner) find(text string) []string {
	var found []string
	for _, name := range slices.Sorted(maps.Keys(s.values)) {
		for _, form := range forms(s.values[name]) {
			if i := strings.Index(text, form); i >= 0 {
				found = append(found, fmt.Sprintf("%s: …%s…", name, text[max(0, i-120):min(len(text), i+len(form)+40)]))
				break
			}
		}
	}
	return found
}

// TestScanner_FindsBase64AtAnyOffset_T17: bộ quét nhận ra một mồi đã bị mã hoá base64 dù đứng sau
// bao nhiêu byte. Không có bài này thì bài quét xanh vì bộ quét mù cũng không ai biết.
func TestScanner_FindsBase64AtAnyOffset_T17(t *testing.T) {
	t.Parallel()
	s := scanner{values: map[string]string{"mật khẩu": canaryPassword}}
	for prefix := range 7 {
		for suffix := range 3 {
			text := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("<", prefix) + canaryPassword + strings.Repeat(">", suffix)))
			if len(s.find(text)) != 1 {
				t.Errorf("không thấy mồi sau %d byte, trước %d byte: %s", prefix, suffix, text)
			}
		}
	}
	if got := s.find("moi-pass khác hẳn"); len(got) != 0 {
		t.Errorf("báo nhầm: %v", got)
	}
}

// send gửi các dòng tới cửa HTTP bằng token của web-01 tới khi được 200.
func (c *cluster) send(t *testing.T, batch string, lines []string) {
	t.Helper()
	body := []byte(strings.Join(lines, "\n") + "\n")
	eventually(t, "lô "+batch+" được 200", time.Minute, func() bool {
		a, err := postBatch(t.Context(), c.client, "https://"+c.ingest.http+"/ingest", c.in.token, batch, body)
		return err == nil && a.status == http.StatusOK
	})
}

// search đặt câu query qua api p, chờ tới khi nó ở trạng thái want, rồi trả thân của POST và của GET cuối, đã bỏ bản
// chép của chính câu: trả lại câu cho người vừa đặt không phải là lộ, còn mọi chữ khác trong hai thân vẫn bị quét.
func (c *cluster) search(t *testing.T, p *child, query, want string) string {
	t.Helper()
	encoded, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + p.api + "/v1/searches"
	posted := request(t, http.DefaultClient, http.MethodPost, url, c.in.apiKey, "application/json",
		`{"query":`+string(encoded)+`,"earliest":"-24h","latest":"now"}`, http.StatusAccepted)
	var created struct {
		SearchID string `json:"search_id"`
	}
	if err := json.Unmarshal([]byte(posted), &created); err != nil {
		t.Fatalf("POST /v1/searches trả %q: %v", posted, err)
	}
	var last string
	eventually(t, "câu tìm thành "+want, time.Minute, func() bool {
		last = request(t, http.DefaultClient, http.MethodGet, url+"/"+created.SearchID, c.in.apiKey, "", "", http.StatusOK)
		return strings.Contains(last, `"state":"`+want+`"`)
	})
	return posted + strings.Replace(last, `"query":`+string(encoded), `"query":""`, 1)
}

// failedLogins sinh n dòng sshd đăng nhập hỏng của user từ ip, giờ nằm trong một cửa sổ 5 phút đã
// đóng, đuôi mỗi dòng là tail (parser sshd nhận phần sau "ssh2: ").
func failedLogins(n int, user, ip, tail string) []string {
	start := time.Now().UTC().Truncate(5 * time.Minute).Add(-9 * time.Minute)
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("<86>1 %s web01 sshd 1 - - Failed password for %s from %s port %d ssh2: %s",
			start.Add(time.Duration(i)*time.Second).Format(time.RFC3339), user, ip, 40000+i, tail)
	}
	return lines
}

// total cộng mọi chuỗi số của /metrics mà tên và nhãn bắt đầu bằng prefix; 0 khi chưa có chuỗi nào.
func (c *child) total(t *testing.T, prefix string) float64 {
	t.Helper()
	code, body := httpGet(t, "http://"+c.admin+"/metrics")
	if code != http.StatusOK {
		t.Fatalf("/metrics = %d", code)
	}
	var sum float64
	for line := range strings.SplitSeq(body, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		v, err := strconv.ParseFloat(line[strings.LastIndexByte(line, ' ')+1:], 64)
		if err != nil {
			t.Fatalf("số đo %q: %v", line, err)
		}
		sum += v
	}
	return sum
}

// attempt chạy một tiến trình target được cấu hình để hỏng, chờ tới khi đầu ra có until hay nó tự
// thoát, tắt nó rồi trả mọi thứ nó đã in. Khác startChild: không đòi nó sẵn sàng hay thoát mã 0.
// until không xuất hiện trong một phút thì bài hỏng, vì khi đó đường lỗi cần thử đã không chạy.
func (in *install) attempt(t *testing.T, target, until string, env ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAppHelper$") //nolint:gosec // G204: chính binary test này
	cmd.Env = append(append(append(os.Environ(), in.env...), env...), childEnv+"="+target)
	out := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait() // hỏng là điều bài muốn; thứ cần xem là đầu ra
	}()
	for deadline := time.Now().Add(time.Minute); !strings.Contains(out.String(), until); time.Sleep(50 * time.Millisecond) {
		exited := false
		select {
		case <-done:
			exited = true
		default:
		}
		if (exited && !strings.Contains(out.String(), until)) || time.Now().After(deadline) {
			t.Fatalf("%s: không thấy %q; đầu ra:\n%s", target, until, tail(out.String(), 40))
		}
	}
	_ = stdin.Close()
	<-done // ctx giết nó nếu không chịu tắt
	return out.String()
}

// deadLetterErrors đọc n bản tin đầu của một topic lỗi và trả stage cùng câu lỗi của chúng, mỗi bản
// một dòng. Chỉ hai trường đó: phần còn lại giữ nguyên bản ghi gốc, đúng việc của topic lỗi.
func deadLetterErrors(t *testing.T, topic string, n int) string {
	t.Helper()
	cl := testkit.Consumer(t, topic)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var lines []string
	for len(lines) < n {
		fetches := cl.PollFetches(ctx)
		if err := fetches.Err(); err != nil {
			t.Fatalf("đọc %s: %v (mới được %d/%d bản tin)", topic, err, len(lines), n)
		}
		for _, r := range fetches.Records() {
			var d dlqv1.DeadLetter
			if err := proto.Unmarshal(r.Value, &d); err != nil {
				t.Fatalf("giải bản tin của %s: %v", topic, err)
			}
			lines = append(lines, d.GetStage()+": "+d.GetError())
		}
	}
	return strings.Join(lines, "\n")
}

// request gửi một yêu cầu HTTP, đòi mã want rồi trả thân.
func request(t *testing.T, client *http.Client, method, url, token, contentType, body string, want int) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("đọc thân %s %s: %v", method, url, err)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d %s, muốn %d", method, url, resp.StatusCode, raw, want)
	}
	return string(raw)
}

// waitAnswers chờ api trả 200 cho GET url bằng khoá token, sau khi nối lại đường tới PostgreSQL. Request đầu tiên sau đó
// có thể vớ phải một kết nối đã chết còn nằm trong pool (pgx chỉ ping kết nối đã nghỉ quá một giây) và nhận 503 "thử
// lại". Đó là đúng hợp đồng, nên bài chờ thay vì đòi request đầu tiên phải được. Thân trả lời bị bỏ: nó chứa cảnh báo,
// là dữ liệu người gọi được xem, không phải đầu ra cần quét mồi.
func waitAnswers(t *testing.T, url, token string) {
	t.Helper()
	eventually(t, "api trả lời lại sau khi PostgreSQL về", time.Minute, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode == http.StatusOK
	})
}

// faultRules chép bộ luật đi kèm sang một thư mục tạm và thêm luật panicRule.
func faultRules(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	shipped, err := os.ReadFile("../../content/rules/do-mat-khau.yaml")
	if err != nil {
		t.Fatal(err)
	}
	broken := "id: " + panicRule + "\nversion: 1\nname: Luật cố ý panic\nseverity: low\nmode: alert\nevery: 10s\nwindow: 5m\n" +
		"entity: [src_endpoint.ip]\nquery: |\n  class_uid=3002 status_id=2\n  | stats count() as lan by src_endpoint.ip\n  | where lan >= 1000\n"
	for name, content := range map[string][]byte{"do-mat-khau.yaml": shipped, panicRule + ".yaml": []byte(broken)} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestOutputs_NoCanary_F11_T17 (bài thoát 8 của giai đoạn 1): tên đăng nhập, IP, mật khẩu trong dòng
// log, token nguồn, token API, mật khẩu DSN và mật khẩu ClickHouse không xuất hiện ở stdout, stderr
// (mức debug) của tiến trình nào, ở /metrics, ở thân phản hồi lỗi nào, ở rule_state.last_error,
// rule_gaps hay câu lỗi của bản tin lỗi — kể cả khi parser panic, luật panic, kho từ chối dòng, PostgreSQL từ chối cảnh báo hay
// chết, và khi mật khẩu sai. Mỗi đường lỗi phải để lại bằng chứng là đã chạy, không thì bài xanh mà
// chẳng thử gì. Cuối cùng bài cố ý ghi mồi ra, và bộ quét phải bắt được.
func TestOutputs_NoCanary_F11_T17(t *testing.T) {
	in := door(t, faultRules(t))
	secrets := scanner{values: map[string]string{
		"tên đăng nhập": canaryUser, "tên kho từ chối": canaryStoreUser,
		"IP": canaryIP, "IP PostgreSQL từ chối": canaryPGIP, "IP của dòng kho từ chối": canaryStoreIP,
		"mật khẩu trong log": canaryPassword, "token nguồn": in.token, "token API": in.apiKey,
		"mật khẩu PostgreSQL": testkit.PostgresServicePassword.Reveal(), "mật khẩu ClickHouse": chtest.Password.Reveal(),
		"mật khẩu PostgreSQL sai": canaryWrongPG, "mật khẩu ClickHouse sai": canaryWrongCH,
		"token nguồn sai": canaryBadToken, "token API sai": canaryBadAPI,
	}}
	in.env = append(in.env, "SIEM_LOG_LEVEL=debug", faultEnv+"="+faultParser+","+faultRule,
		canaryEnv+"="+strings.Join(slices.Sorted(maps.Values(secrets.values)), " "))
	c := startCluster(t, in)
	procs := map[string]*child{"ingest": c.ingest, "normalizer": c.normalizer, "event-sink": c.sink, "jobs": c.jobs, "api": c.api}
	seen := map[string]string{} // nơi → chữ cần quét

	// Đường thường, và parser panic ở một dòng của cùng lô.
	c.send(t, "moi-1", append(failedLogins(12, canaryUser, canaryIP, "password="+canaryPassword),
		failedLogins(1, canaryUser, canaryIP, panicTrigger+" password="+canaryPassword)...))
	c.waitRuleRan(t)
	c.settle(t)
	alerts := c.alertsByIP(t)[canaryIP]
	if len(alerts) != 1 {
		t.Fatalf("muốn một cảnh báo của %s, có %+v", canaryIP, alerts)
	}
	eventually(t, "parser panic", time.Minute, func() bool { return c.normalizer.total(t, "siem_record_panics_total{") > 0 })
	eventually(t, "luật panic", time.Minute, func() bool {
		return c.jobs.total(t, `siem_detect_runs_total{result="panic",rule="`+panicRule+`"}`) > 0
	})

	// Khoảng hở: kéo mốc lùi 80 giờ, luật ghi phần quá 72 giờ rồi chạy bù.
	c.database(t, func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `UPDATE siem.rule_state SET covered_until = now() - interval '80 hours', next_run_at = now() WHERE rule_id = 'do-mat-khau'`)
		return err
	})
	eventually(t, "luật ghi khoảng hở", time.Minute, func() bool {
		return c.jobs.total(t, `siem_detect_gaps_total{reason="catch_up_limit"`) > 0
	})
	c.settle(t)

	// Kho sự kiện từ chối dòng: lỗi của ClickHouse chép cả giá trị của dòng.
	testkit.ClickHouseExec(t, "ALTER TABLE "+in.chDB+".events ADD CONSTRAINT moi_kho CHECK user_name != '"+canaryStoreUser+"'")
	c.send(t, "moi-2", failedLogins(1, canaryStoreUser, canaryStoreIP, "password="+canaryPassword))
	eventually(t, "kho từ chối dòng", time.Minute, func() bool {
		return c.sink.total(t, `siem_dlq_records_total{stage="sink"`) > 0
	})

	// PostgreSQL từ chối cảnh báo: chi tiết lỗi của nó chép cả hàng.
	c.database(t, func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `ALTER TABLE siem.alerts ADD CONSTRAINT moi_pg CHECK (NOT entity_values @> ARRAY['`+canaryPGIP+`'])`)
		return err
	})
	c.send(t, "moi-3", failedLogins(12, canaryUser, canaryPGIP, "password="+canaryPassword))
	eventually(t, "PostgreSQL từ chối cảnh báo", 2*time.Minute, func() bool {
		if c.jobs.total(t, `siem_detect_runs_total{result="error",rule="do-mat-khau"}`) > 0 {
			return true
		}
		c.runDue(t)
		return false
	})

	// Thân phản hồi lỗi của hai cửa.
	ingest, api := "https://"+c.ingest.http+"/ingest", "http://"+c.api.api+"/v1/alerts"
	one := api + "/" + alerts[0].ID
	line := failedLogins(1, canaryUser, canaryIP, "password="+canaryPassword)[0]
	seen["ingest 401"] = request(t, c.client, http.MethodPost, ingest, canaryBadToken, "", line, http.StatusUnauthorized)
	seen["ingest 400"] = request(t, c.client, http.MethodPost, ingest, in.token, "application/json", `["`+line+`",`, http.StatusBadRequest)
	seen["api 401"] = request(t, http.DefaultClient, http.MethodGet, api, canaryBadAPI, "", "", http.StatusUnauthorized)
	seen["api 400 tham số lạ"] = request(t, http.DefaultClient, http.MethodGet, api+"?"+canaryUser+"="+canaryPassword, in.apiKey, "", "", http.StatusBadRequest)
	seen["api 400 giá trị sai"] = request(t, http.DefaultClient, http.MethodGet, api+"?limit="+canaryPassword, in.apiKey, "", "", http.StatusBadRequest)
	// Trường instance của problem+json chép đường dẫn mà chính người gọi vừa gửi. Đó không phải dữ liệu
	// của siem-go, nên bỏ đúng bản chép đó; chuỗi truy vấn hay chữ khác lọt vào trường này vẫn bị bắt.
	missing := request(t, http.DefaultClient, http.MethodGet, api+"/"+canaryUser, in.apiKey, "", "", http.StatusNotFound)
	seen["api 404"] = strings.Replace(missing, `"instance":"/v1/alerts/`+canaryUser+`"`, `"instance":""`, 1)
	seen["api 400 thân hỏng"] = request(t, http.DefaultClient, http.MethodPost, one+"/close", in.apiKey, "application/json",
		`{"`+canaryUser+`":"`+canaryPassword+`"`, http.StatusBadRequest)
	seen["api 400 kết luận lạ"] = request(t, http.DefaultClient, http.MethodPost, one+"/close", in.apiKey, "application/json",
		`{"verdict":"`+canaryPassword+`"}`, http.StatusBadRequest)
	request(t, http.DefaultClient, http.MethodPost, one+"/close", in.apiKey, "application/json", `{"verdict":"true_positive"}`, http.StatusOK)
	seen["api 409"] = request(t, http.DefaultClient, http.MethodPost, one+"/close", in.apiKey, "application/json",
		`{"verdict":"false_positive","note":"`+canaryPassword+`"}`, http.StatusConflict)
	c.api.tell(t, "cut postgres")
	seen["api 503"] = request(t, http.DefaultClient, http.MethodGet, api, in.apiKey, "", "", http.StatusServiceUnavailable)
	c.api.tell(t, "restore postgres")
	waitAnswers(t, api, in.apiKey)
	// Câu tìm mang mồi (LLD 08 mục 3.2): người trực tìm đúng tên, IP hay mật khẩu lộ trong log là chuyện thường.
	const search = `user.name="` + canaryUser + `" OR process.cmd_line="` + canaryPassword + `"`
	seen["api câu tìm"] = c.search(t, c.api, search, "done")

	for target, p := range procs {
		_, seen["/metrics của "+target] = httpGet(t, "http://"+p.admin+"/metrics")
	}

	// Mật khẩu sai: kho sự kiện với jobs và event-sink, PostgreSQL với api.
	c.jobs.kill(t)
	locked := in.startChild(t, "jobs", instanceEnv, "SIEM_JOBS_CLICKHOUSE_PASSWORD="+canaryWrongCH)
	eventually(t, "jobs bị kho từ chối mật khẩu", 2*time.Minute, func() bool {
		if locked.total(t, `siem_detect_store_errors_total{kind="authentication_failed"}`) > 0 {
			return true
		}
		c.runDue(t)
		return false
	})
	_, seen["/metrics của jobs sai mật khẩu"] = httpGet(t, "http://"+locked.admin+"/metrics")
	seen["đầu ra của jobs sai mật khẩu"] = locked.out.String()
	seen["đầu ra của event-sink sai mật khẩu"] = in.attempt(t, "event-sink", "AUTHENTICATION_FAILED",
		"SIEM_SINK_CLICKHOUSE_PASSWORD="+canaryWrongCH)
	seen["đầu ra của api sai mật khẩu"] = in.attempt(t, "api", "password authentication failed",
		"SIEM_API_POSTGRES_DSN="+testkit.PostgresDSNAs(t, in.pg, "siem_api", logging.Secret(canaryWrongPG)).Reveal())
	// api sai mật khẩu kho vẫn chạy (cảnh báo không cần kho); câu tìm của nó thì failed. Bản đúng mật khẩu phải tắt
	// trước, kẻo nó nhận mất câu.
	c.api.kill(t)
	denied := in.startChild(t, "api", instanceEnv, "SIEM_API_CLICKHOUSE_PASSWORD="+canaryWrongCH)
	c.api = denied
	c.waitServing(t) // /readyz 200 chưa có nghĩa api đã kiểm xong kho: câu gửi ngay lúc đó nhận 503
	seen["api câu tìm sai mật khẩu kho"] = c.search(t, denied, search, "failed")
	_, seen["/metrics của api sai mật khẩu kho"] = httpGet(t, "http://"+denied.admin+"/metrics")
	seen["đầu ra của api sai mật khẩu kho"] = denied.out.String()

	// Hai cột trạng thái mà người vận hành đọc bằng siemctl, và bảng kiểm toán: không ai xoá được dòng ở đó, nên
	// bí mật lọt vào là ở lại mãi.
	var errorsKept, gaps, audited []string
	c.database(t, func(ctx context.Context, conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `SELECT last_error FROM siem.rule_state WHERE last_error IS NOT NULL`)
		if err != nil {
			return err
		}
		if errorsKept, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		rows, err = conn.Query(ctx, `SELECT concat_ws(' ', rule_id, kind, reason) FROM siem.rule_gaps`)
		if err != nil {
			return err
		}
		if gaps, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		// Dòng events.search giữ nguyên câu tìm theo thiết kế, nên riêng trường đó được bỏ; mọi cột khác vẫn bị quét.
		rows, err = conn.Query(ctx, `SELECT a::text FROM siem.audit_log AS a WHERE a.action <> 'events.search'
UNION ALL
SELECT concat_ws(' ', to_jsonb(a) - 'detail', a.detail::jsonb - 'query') FROM siem.audit_log AS a WHERE a.action = 'events.search'`)
		if err != nil {
			return err
		}
		audited, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if len(errorsKept) == 0 || len(gaps) == 0 || len(audited) == 0 {
		t.Fatalf("last_error %v, rule_gaps %v, audit_log %d dòng: muốn cả ba có ít nhất một dòng để quét", errorsKept, gaps, len(audited))
	}
	seen["bảng kiểm toán"] = strings.Join(audited, "\n")
	seen["rule_state.last_error"], seen["rule_gaps"] = strings.Join(errorsKept, "\n"), strings.Join(gaps, "\n")
	names := kafkax.NewNames(in.prefix)
	seen["câu lỗi trong "+names.IngestRawDLQ] = deadLetterErrors(t, names.IngestRawDLQ, 1)   // parser panic
	seen["câu lỗi trong "+names.EventsNormDLQ] = deadLetterErrors(t, names.EventsNormDLQ, 1) // kho từ chối dòng

	for target, p := range procs {
		out := p.out.String()
		// Lệnh "cut" và dòng ack của nó không mang mồi; mọi mồi thấy ở đây là do siem-go ghi.
		seen["đầu ra của "+target] = out
	}
	for _, target := range []string{"ingest", "jobs"} { // chỉ hai target này có lệnh log DEBUG
		if !strings.Contains(seen["đầu ra của "+target], `"level":"DEBUG"`) {
			t.Errorf("%s không có dòng DEBUG nào: bài đang quét ở mức log sai", target)
		}
	}
	for _, where := range slices.Sorted(maps.Keys(seen)) {
		for _, leaked := range secrets.find(seen[where]) {
			t.Errorf("%s: lộ %s", where, leaked)
		}
	}

	// Đối chứng: cùng bộ quét, cùng đường đọc đầu ra, phải bắt được khi có mồi, ở cả hai dạng.
	before := len(c.ingest.out.String())
	c.ingest.tell(t, "leak")
	leaked := c.ingest.out.String()[before:]
	_, encoded, found := strings.Cut(leaked, `"content":"`)
	encoded, _, _ = strings.Cut(encoded, `"`)
	if !found {
		t.Fatalf("lệnh leak không ghi dòng nào: %q", leaked)
	}
	for name, text := range map[string]string{"nguyên văn": leaked, "base64": encoded} {
		if got := secrets.find(text); len(got) != len(secrets.values) {
			t.Errorf("đối chứng dạng %s: bắt được %d/%d mồi", name, len(got), len(secrets.values))
		}
	}
}
