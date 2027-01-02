//go:build integration && e2e

package e2e_test

// Bài thoát 8 của giai đoạn 3A (ticket 59, INV-01, LLD 10 mục 3.12): bốn collector thật, chạy đúng bốn tệp mẫu ở
// deploy/collectors, gửi vào siem-go trong lúc Kafka của bản cài bị dừng 5 phút. Đạt khi không dòng nào mất. Dòng
// trùng được phép (bên gửi gửi lại sau khi câu trả lời lạc, mà không collector nào đặt được Idempotency-Key) và được
// đếm ra log.
//
// "Kafka dừng" là cắt đường từ tiến trình siem-go tới broker (testkit.Dialer trong tiến trình con): container Kafka
// của lab dùng chung cho mọi bài đang chạy. Với collector thì không khác gì broker chết: cửa nhận trả 503.
//
// Mỗi dòng bài ghi mang một dấu `siemn=<tên>-<số>` không trùng. Đếm dấu khác nhau trong kho theo từng nguồn là biết
// mất bao nhiêu; dấu có ở nhiều dòng kho là trùng bao nhiêu.
//
// Cứ 37 dòng có một dòng mang byte không phải UTF-8, và 41 dòng một dòng tiếng Việt: mọi dòng phải tới, đúng dạng mà
// mẫu nói.
//
// Bài cần Docker và mạng của máy (collector nối vào 127.0.0.1) và chạy khoảng 8 phút, nên có target riêng
// `make collectors-test` và job CI riêng, không nằm trong `make e2e`.

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/deploy/collectors"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink"
)

const (
	// collectorsDowntimeEnv đổi thời gian Kafka bị dừng (dạng time.ParseDuration), cho lúc sửa mẫu và muốn vòng thử
	// ngắn. Lượt chính thức không đặt: bài thoát 8 đòi 5 phút.
	collectorsDowntimeEnv = "E2E_COLLECTORS_DOWNTIME"

	warmLines    = 500     // dòng đã có trong tệp trước khi collector chạy, cũng để chắc đường thông trước khi cắt
	backlogLines = 100_000 // dồn cho Fluent Bit lúc Kafka dừng: LLD 10 mục 3.12 đòi không lô nào bị 413
	outageRate   = 20      // dòng mỗi giây mỗi collector ghi thêm suốt lúc Kafka dừng
	bigLineBytes = 5 << 20 // một dòng 5 MB giữa lúc Kafka dừng: không được làm mất dòng nào khác
	afterRotate  = 50      // dòng ghi sau khi thu hồi token cũ
	// badBytesEvery: cứ bấy nhiêu dòng thì một dòng mang byte không phải UTF-8. Nhỏ hơn mọi lô của mọi mẫu (40 trở
	// lên), nên gần như lô nào cũng có một.
	badBytesEvery = 37
	utf8Every     = 41 // cứ bấy nhiêu dòng thì một dòng tiếng Việt: bộ lọc byte hỏng không được đụng tới nó

	badUser = "ren\xe9\xff" // tên có hai byte không phải UTF-8 (một chữ latin-1 và một byte rác)
	utfUser = "đức"         // tên có dấu, UTF-8 đúng
)

// collectorRun là một trong bốn collector mà bài chạy. Các trường đầu nói cách chạy image của nó; phần còn lại là
// trạng thái của bài. Chỉ goroutine của bài dùng.
type collectorRun struct {
	sample     collectors.Sample
	name       string   // đuôi của tên nguồn và của dấu trong dòng
	dest       string   // nơi tệp mẫu nằm trong container
	state      string   // thư mục trạng thái trong container: chỗ đọc dở và bộ đệm đĩa
	entrypoint string   // --entrypoint, rỗng là của image
	args       []string // lệnh đứng sau tên image
	envFile    bool     // tệp bí mật là tệp biến môi trường SIEM_GO_AUTHORIZATION=Bearer <token> (rsyslog)
	reload     reloadBy // làm sao để collector dùng token mới, đúng như mẫu và README nói
	badStored  string   // badUser tới kho dưới dạng nào qua collector này, đúng như README nói

	source  string
	dir     string // thư mục trên máy: conf/, etc/, log/, state/
	written int    // số dòng có dấu đã ghi vào tệp log
	bad     int    // trong số đó, số dòng mang badUser
	utf     int    // trong số đó, số dòng mang utfUser
	short   string // mã ngắn của token đang dùng, để thu hồi
	box     *container
}

// reloadBy là việc người vận hành phải làm sau khi ghi token mới vào tệp bí mật.
type reloadBy int

const (
	reloadByItself  reloadBy = iota // collector tự đọc lại tệp (OTel)
	reloadByHUP                     // gửi SIGHUP (Vector)
	reloadByRestart                 // khởi động lại (rsyslog, Fluent Bit)
)

// container là một container docker do bài chạy ở chế độ gắn, ra chuẩn và ra lỗi của nó gom vào out.
type container struct {
	name string
	out  *syncBuffer
	done chan struct{} // đóng khi lệnh `docker run` thoát
	err  error         // đọc sau khi done đóng
}

// newCollectorRuns trả bốn collector theo đúng bốn tệp mẫu. Thiếu hay thừa một mẫu thì bài hỏng, để mẫu mới không
// bao giờ nằm trên trang mà chưa được chạy.
func newCollectorRuns(t *testing.T) []*collectorRun {
	t.Helper()
	runs := map[string]*collectorRun{
		"rsyslog.conf": {
			name: "rsyslog", dest: "/etc/rsyslog.d/50-siem-go.conf", state: "/var/spool/rsyslog",
			// Image chạy rsyslogd bằng quyền của người dùng đang chạy bài, nên không ghi được tệp pid mặc định.
			args: []string{"rsyslogd", "-n", "-iNONE", "-f", "/etc/rsyslog.conf"}, envFile: true, reload: reloadByRestart, badStored: badUser,
		},
		"vector.yaml": {
			name: "vector", dest: "/etc/vector/vector.yaml", state: "/var/lib/vector",
			args: []string{"--config", "/etc/vector/vector.yaml"}, reload: reloadByHUP, badStored: badUser,
		},
		"fluent-bit.yaml": {
			name: "fluentbit", dest: "/etc/siem-go-conf/fluent-bit.yaml", state: "/var/lib/fluent-bit",
			args: []string{"-c", "/etc/siem-go-conf/fluent-bit.yaml"}, reload: reloadByRestart, badStored: "ren??",
		},
		"otelcol.yaml": {
			name: "otelcol", dest: "/etc/otelcol/otelcol.yaml", state: "/var/lib/otelcol",
			args: []string{"--config=/etc/otelcol/otelcol.yaml"}, reload: reloadByItself, badStored: "ren\uFFFD\uFFFD",
		},
	}
	var out []*collectorRun
	for _, s := range collectors.Samples() {
		c, ok := runs[s.File]
		if !ok {
			t.Fatalf("mẫu %s chưa có cách chạy trong bài", s.File)
		}
		if s.Image == "" {
			t.Fatalf("mẫu %s không ghi image đã thử", s.File)
		}
		c.sample, c.source = s, "col-"+c.name
		out = append(out, c)
		delete(runs, s.File)
	}
	if len(runs) != 0 {
		t.Fatalf("bài biết cách chạy %d tệp mà gói collectors không còn", len(runs))
	}
	return out
}

// requireDocker hỏng bài khi không gọi được Docker: bỏ qua (t.Skip) thì một lượt không thử gì lại hiện màu xanh.
func requireDocker(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		t.Fatalf("e2e: KHÔNG CHẠY: cần Docker: %v: %s", err, out)
	}
}

// docker chạy một lệnh docker ngắn (kiểm, kéo, dừng) và trả ra cả hai đầu. limit phải đủ cho lần kéo image đầu.
func docker(t *testing.T, limit time.Duration, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // G204: tham số do bài dựng, không từ người lạ
	return string(out), err
}

// pull kéo image của mẫu về trước khi bài bắt đầu đếm giờ, để lần kéo đầu (cả GB) không ăn vào hạn chờ.
func pull(t *testing.T, image string) {
	t.Helper()
	if _, err := docker(t, 30*time.Second, "image", "inspect", image); err == nil {
		return
	}
	if out, err := docker(t, 10*time.Minute, "pull", image); err != nil {
		t.Fatalf("docker pull %s: %v: %s", image, err, out)
	}
}

// render đổi đúng hai chỗ mà người dùng phải đổi trong tệp mẫu: tên máy và cổng. Chỉ đổi ở dòng không phải chú
// thích, và đòi mỗi chỗ xuất hiện đúng một lần: tệp chạy trong bài là tệp mẫu, không hơn.
func render(t *testing.T, s collectors.Sample, host, port string) string {
	t.Helper()
	var hosts, ports int
	lines := strings.Split(s.Content, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		hosts += strings.Count(line, collectors.Host)
		ports += strings.Count(line, collectors.Port)
		lines[i] = strings.ReplaceAll(strings.ReplaceAll(line, collectors.Host, host), collectors.Port, port)
	}
	if hosts != 1 || ports != 1 {
		t.Fatalf("%s: %d chỗ %s và %d chỗ %s ngoài chú thích, muốn mỗi thứ đúng một", s.File, hosts, collectors.Host, ports, collectors.Port)
	}
	return strings.Join(lines, "\n")
}

// prepare tạo thư mục làm việc của c: tệp mẫu đã đổi tên máy và cổng, CA của bản cài, token trong tệp 0600, tệp log
// rỗng và thư mục trạng thái. Tất cả thuộc người dùng đang chạy bài, và container chạy bằng đúng người dùng đó.
func (c *collectorRun) prepare(t *testing.T, in *install, port string) {
	t.Helper()
	c.dir = t.TempDir()
	for _, sub := range []string{"conf", "etc", "log", "state"} {
		if err := os.Mkdir(filepath.Join(c.dir, sub), 0o755); err != nil { //nolint:gosec // G301: thư mục tạm của bài
			t.Fatal(err)
		}
	}
	write := func(path, content string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(c.dir, path), []byte(content), mode); err != nil { //nolint:gosec // G703: thư mục tạm của bài, tên tệp là hằng hay của mẫu trong repo
			t.Fatal(err)
		}
	}
	write("conf/"+c.sample.File, render(t, c.sample, "127.0.0.1", port), 0o644)
	ca, err := os.ReadFile(in.pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	write("etc/ca.crt", string(ca), 0o644)
	write("log/auth.log", "", 0o644)
}

// setToken ghi token vào tệp bí mật mà mẫu đọc, ghi đè tại chỗ như người đổi token làm. Tệp giữ quyền 0600, và kết
// thúc bằng xuống dòng như `echo` hay trình soạn thảo ghi ra: mẫu nào cũng phải chịu được.
func (c *collectorRun) setToken(t *testing.T, token string) {
	t.Helper()
	content := token
	if c.envFile {
		content = "SIEM_GO_AUTHORIZATION=Bearer " + token
	}
	path := filepath.Join(c.dir, "etc", filepath.Base(c.sample.Secret))
	if err := os.WriteFile(path, []byte(content+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// start chạy container của c ở mạng của máy (nối vào siem-go ở 127.0.0.1), bằng người dùng của bài, có trần RAM để
// không lấn máy đang chạy việc khác. Tệp mẫu, etc và log gắn chỉ đọc; trạng thái gắn đọc ghi và giữ qua các lần
// start. Lỗi của chính collector đọc được ở box.out.
func (c *collectorRun) start(t *testing.T) {
	t.Helper()
	name := testkit.Name(t, "siem-go-col-"+c.name)
	args := []string{
		"run", "--rm", "--name", name, "--label", "siem-go.e2e=collectors",
		"--network", "host", "--memory", "512m",
		"--user", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
		"-v", filepath.Join(c.dir, "conf", c.sample.File) + ":" + c.dest + ":ro",
		"-v", filepath.Join(c.dir, "etc") + ":/etc/siem-go:ro",
		"-v", filepath.Join(c.dir, "log") + ":/var/log:ro",
		"-v", filepath.Join(c.dir, "state") + ":" + c.state,
	}
	if c.envFile {
		// systemd nạp tệp này cho rsyslog (EnvironmentFile=); docker đọc đúng dạng đó.
		args = append(args, "--env-file", filepath.Join(c.dir, "etc", filepath.Base(c.sample.Secret)))
	}
	if c.entrypoint != "" {
		args = append(args, "--entrypoint", c.entrypoint)
	}
	args = append(append(args, c.sample.Image), c.args...)
	cmd := exec.Command("docker", args...) //nolint:gosec,noctx // G204: tham số do bài dựng; vòng đời do stop và Cleanup
	box := &container{name: name, out: &syncBuffer{}, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = box.out, box.out
	if err := cmd.Start(); err != nil {
		t.Fatalf("docker run %s: %v", c.name, err)
	}
	go func() {
		defer close(box.done)
		box.err = cmd.Wait()
	}()
	c.box = box
}

// remove xoá hẳn container đang chạy, không chờ collector tắt êm: chỉ dùng lúc dọn.
func (c *collectorRun) remove(t *testing.T) {
	t.Helper()
	if c.box == nil {
		return
	}
	_, _ = docker(t, time.Minute, "rm", "--force", c.box.name)
	<-c.box.done
}

// stop dừng container bằng SIGTERM, như `systemctl stop`, và chờ nó thoát. Trạng thái ở state được giữ.
func (c *collectorRun) stop(t *testing.T) {
	t.Helper()
	if out, err := docker(t, time.Minute, "stop", "--time", "20", c.box.name); err != nil {
		t.Fatalf("docker stop %s: %v: %s", c.name, err, out)
	}
	<-c.box.done
}

// useNewToken làm đúng việc mà mẫu dặn sau khi tệp bí mật đã đổi, để bài thử luôn cả lời dặn đó: bên nào không dùng
// token mới sẽ gặp 401 ở các dòng ghi sau khi token cũ bị thu hồi.
func (c *collectorRun) useNewToken(t *testing.T) {
	t.Helper()
	switch c.reload {
	case reloadByItself:
	case reloadByHUP:
		if out, err := docker(t, time.Minute, "kill", "--signal", "HUP", c.box.name); err != nil {
			t.Fatalf("gửi SIGHUP cho %s: %v: %s", c.name, err, out)
		}
	case reloadByRestart:
		c.stop(t)
		c.start(t)
	}
}

// alive hỏng bài nếu container đã tự thoát: collector chết lúc Kafka dừng thì mọi dòng sau đó không ai đọc.
func (c *collectorRun) alive(t *testing.T) {
	t.Helper()
	select {
	case <-c.box.done:
		t.Fatalf("%s tự thoát: %v\n%s", c.name, c.box.err, tail(c.box.out.String(), 40))
	default:
	}
}

// appendLines ghi n dòng sshd vào tệp log của c, mỗi dòng mang một dấu mới. Giờ là giờ hiện tại: kho xoá sự kiện quá hạn
// giữ.
func (c *collectorRun) appendLines(t *testing.T, n int) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(c.dir, "log", "auth.log"), os.O_APPEND|os.O_WRONLY, 0o600) // tệp đã có: quyền không đổi
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	for range n {
		c.written++
		user := "deploy"
		switch {
		case c.written%badBytesEvery == 0:
			// Log thật có byte không phải UTF-8 (tên latin-1, rác trong ô người dùng). OTLP đòi chuỗi UTF-8, nên đây là
			// đường một collector có thể bị 400 và bỏ cả lô, gồm những dòng lành đứng cạnh.
			user = badUser
			c.bad++
		case c.written%utf8Every == 0:
			user = utfUser
			c.utf++
		}
		_, _ = fmt.Fprintf(w, "%s web01 sshd[2211]: Accepted publickey for %s from 10.0.0.5 port %d ssh2 siemn=%s-%d\n",
			time.Now().UTC().Format(time.Stamp), user, 20000+c.written%40000, c.name, c.written)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// appendBig ghi một dòng 5 MB không mang dấu, ở giữa hai dòng thường. Collector làm gì với nó thì tuỳ (cắt, bỏ,
// chia), nhưng không dòng nào khác được mất vì nó.
func (c *collectorRun) appendBig(t *testing.T) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(c.dir, "log", "auth.log"), os.O_APPEND|os.O_WRONLY, 0o600) // tệp đã có: quyền không đổi
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(time.Now().UTC().Format(time.Stamp) + " web01 sshd[2211]: " + strings.Repeat("A", bigLineBytes) + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// counts là số đếm của một nguồn trong kho.
type counts struct {
	rows, marked, unique uint64 // mọi dòng; dòng có dấu; số dấu khác nhau
	longRest, restBytes  uint64 // trong các dòng không dấu (dấu vết của dòng 5 MB): dòng dài nhất và tổng byte
}

// countMarks đếm theo từng nguồn col-*: số dòng, số dòng có dấu, số dấu khác nhau, và cỡ của các dòng không dấu.
// Dòng không dấu chỉ có thể là dòng 5 MB hay mảnh của nó, nên hai số sau nói collector và siem-go đã làm gì với nó.
func countMarks(t *testing.T, r *running) map[string]counts {
	t.Helper()
	res, err := r.search.Query(t.Context(),
		"SELECT source_id, count(), countIf(m != ''), uniqExactIf(m, m != ''), maxIf(n, m = ''), sumIf(n, m = '') FROM ("+
			"SELECT source_id, length(raw_data) AS n, extract(raw_data, 'siemn=[a-z]+-[0-9]+') AS m FROM events "+
			"WHERE source_id LIKE 'col-%') GROUP BY source_id", nil)
	if err != nil {
		t.Fatalf("đếm dấu trong kho: %v", err)
	}
	defer func() { _ = res.Close() }()
	out := map[string]counts{}
	for res.Next() {
		var source string
		var c counts
		if err := res.Scan(&source, &c.rows, &c.marked, &c.unique, &c.longRest, &c.restBytes); err != nil {
			t.Fatalf("đọc số đếm: %v", err)
		}
		out[source] = c
	}
	if err := res.Err(); err != nil {
		t.Fatalf("đếm dấu trong kho: %v", err)
	}
	return out
}

// checkContent kiểm nội dung của những dòng khó: mọi dòng tiếng Việt tới nguyên vẹn, và mọi dòng có byte hỏng tới
// đúng dạng mà mẫu nói (giữ nguyên byte qua /ingest; "??" qua bộ lọc của Fluent Bit; hai ký tự thay thế qua OTel).
// Đếm dấu khác nhau nên dòng gửi trùng không làm lệch.
func checkContent(t *testing.T, r *running, runs []*collectorRun) {
	t.Helper()
	for _, c := range runs {
		res, err := r.search.Query(t.Context(), fmt.Sprintf(
			"SELECT uniqExactIf(m, position(raw_data, unhex('%x')) > 0), uniqExactIf(m, position(raw_data, unhex('%x')) > 0) FROM ("+
				"SELECT raw_data, extract(raw_data, 'siemn=[a-z]+-[0-9]+') AS m FROM events WHERE source_id = '%s') WHERE m != ''",
			"for "+utfUser+" from", "for "+c.badStored+" from", c.source), nil)
		if err != nil {
			t.Fatalf("kiểm nội dung của %s: %v", c.name, err)
		}
		var utf, bad uint64
		if !res.Next() {
			t.Fatalf("kiểm nội dung của %s: không có dòng trả về: %v", c.name, res.Err())
		}
		if err := res.Scan(&utf, &bad); err != nil {
			t.Fatalf("kiểm nội dung của %s: %v", c.name, err)
		}
		if err := res.Close(); err != nil {
			t.Fatalf("kiểm nội dung của %s: %v", c.name, err)
		}
		if utf != uint64(c.utf) || bad != uint64(c.bad) { //nolint:gosec // G115: không âm
			t.Errorf("%s: %d/%d dòng tiếng Việt tới nguyên vẹn, %d/%d dòng byte hỏng tới dạng %q", c.name, utf, c.utf, bad, c.bad, c.badStored)
		}
	}
}

// waitArrived chờ kho có đủ mọi dấu đã ghi của mọi collector. Quá hạn thì bài hỏng, nói từng bên còn thiếu bao
// nhiêu. Collector chết giữa lúc chờ cũng là hỏng.
func waitArrived(t *testing.T, r *running, runs []*collectorRun, limit time.Duration, what string) {
	t.Helper()
	for deadline := time.Now().Add(limit); ; {
		got := countMarks(t, r)
		missing := slices.ContainsFunc(runs, func(c *collectorRun) bool { return got[c.source].unique < uint64(c.written) }) //nolint:gosec // G115: không âm
		if !missing {
			return
		}
		for _, c := range runs {
			c.alive(t)
		}
		if time.Now().After(deadline) {
			var report []string
			for _, c := range runs {
				n := got[c.source]
				report = append(report, fmt.Sprintf("%s: đã ghi %d, kho có %d (thiếu %d)", c.name, c.written, n.unique, c.written-int(n.unique))) //nolint:gosec // G115: nhỏ
				t.Logf("log của %s:\n%s", c.name, tail(c.box.out.String(), 40))
			}
			t.Fatalf("%s: sau %s vẫn thiếu dòng:\n%s", what, limit, strings.Join(report, "\n"))
		}
		select {
		case <-t.Context().Done():
			t.Fatalf("test bị huỷ khi đang chờ: %s", what)
		case <-time.After(time.Second):
		}
	}
}

// responses đọc số câu trả lời của cửa HTTP theo (mã, giao thức) từ /metrics của tiến trình p, khoá là "mã protocol".
func responses(t *testing.T, p *child) map[string]float64 {
	t.Helper()
	code, body := httpGet(t, "http://"+p.admin+"/metrics")
	if code != 200 {
		t.Fatalf("/metrics = %d", code)
	}
	re := regexp.MustCompile(`(?m)^siem_ingest_http_requests_total\{code="(\d+)",protocol="(\w+)"\} (\S+)$`)
	out := map[string]float64{}
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			t.Fatalf("số đo %q: %v", m[0], err)
		}
		out[m[1]+" "+m[2]] = v
	}
	return out
}

// noRefusals hỏng bài nếu cửa nhận đã từ chối hẳn một lô nào: mọi mã 4xx trừ 429 là lô mà ít nhất một collector bỏ.
// 413 ở đây là lỗi của mẫu (lô quá lớn), 401 và 403 là lỗi của bài hay của thứ tự đổi token.
func noRefusals(t *testing.T, p *child, when string) {
	t.Helper()
	for key, n := range responses(t, p) {
		if strings.HasPrefix(key, "4") && !strings.HasPrefix(key, "429 ") && n > 0 {
			t.Errorf("%s: cửa nhận đã trả %v lần mã %s; mẫu nào cũng không được làm sinh mã này", when, n, key)
		}
	}
}

// createCollectorSource tạo nguồn id cho một bộ gửi log, với hạn mức 50 MB mỗi giây. Lúc Kafka sống lại bộ gửi dồn khoảng 20 MB
// một lúc; bài thử việc không mất dòng nào qua lần Kafka chết, không thử hạn mức, nên không để 429 chen vào.
func (in *install) createCollectorSource(t *testing.T, id string) {
	t.Helper()
	in.siemctl(t, "source", "create", id, "-parser", "sshd")
	in.siemctl(t, "source", "limit", id, "50000000")
}

// issueToken cấp token mới cho source và trả token cùng mã ngắn để thu hồi.
func (in *install) issueToken(t *testing.T, source string) (token, short string) {
	t.Helper()
	token, note := in.siemctl(t, "token", "create", source)
	m := regexp.MustCompile(`token ([0-9a-f]{12}) of source`).FindStringSubmatch(note)
	if m == nil {
		t.Fatalf("siemctl token create không in mã ngắn: %q", note)
	}
	return token, m[1]
}

// downtimeCollectors trả thời gian dừng của bài này: 5 phút trừ khi đặt collectorsDowntimeEnv. Giá trị hỏng làm bài
// hỏng, không lặng lẽ dùng mặc định.
func downtimeCollectors(t *testing.T) time.Duration {
	t.Helper()
	v := os.Getenv(collectorsDowntimeEnv)
	if v == "" {
		return 5 * time.Minute
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		t.Fatalf("%s=%q: muốn một khoảng thời gian dương như 30s", collectorsDowntimeEnv, v)
	}
	return d
}

// TestE2E_Collectors_INV01: bốn collector thật gửi qua đúng tệp mẫu, Kafka dừng 5 phút rồi bật lại, không dòng nào
// mất. Sau đó đổi token theo đúng thứ tự ở deploy/collectors/README.md, cũng không mất dòng nào (bài thoát 8).
func TestE2E_Collectors_INV01(t *testing.T) {
	in := door(t)
	requireDocker(t)
	downtime := downtimeCollectors(t)
	runs := newCollectorRuns(t)
	for _, c := range runs {
		pull(t, c.sample.Image)
	}

	// Một tiến trình chạy mọi target, nên cắt Kafka của nó là Kafka chết với cả bản cài.
	siem := startAllInOne(t, in)
	all := siem.ingest
	_, port, found := strings.Cut(all.http, ":")
	if !found {
		t.Fatalf("địa chỉ cửa HTTP %q", all.http)
	}

	for _, c := range runs {
		in.createCollectorSource(t, c.source)
		token, short := in.issueToken(t, c.source)
		c.short = short
		c.prepare(t, in, port)
		c.setToken(t, token)
		c.appendLines(t, warmLines)
		t.Cleanup(func() {
			c.remove(t)
			if t.Failed() && c.box != nil {
				t.Logf("log của %s:\n%s", c.name, tail(c.box.out.String(), 60))
			}
		})
	}
	// Đợi bản chụp nguồn có token mới (đọc lại mỗi 5 giây), rồi mới bật collector: trước đó cửa nhận trả 403, mà
	// Fluent Bit và OTel bỏ lô khi gặp 403.
	time.Sleep(10 * time.Second)
	for _, c := range runs {
		c.start(t)
	}
	waitArrived(t, siem.reader, runs, 2*time.Minute, "trước khi Kafka dừng")

	all.tell(t, "cut kafka")
	since := time.Now()
	t.Logf("Kafka bị cắt trong %s", downtime)
	for _, c := range runs {
		if c.name == "fluentbit" {
			c.appendLines(t, backlogLines)
		}
		c.appendBig(t)
	}
	var rowsAtCut map[string]counts
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ; time.Since(since) < downtime; <-tick.C {
		for _, c := range runs {
			c.appendLines(t, outageRate)
			c.alive(t)
		}
		// Sau vài giây các lô đang bay đã xong; từ đó kho không được có thêm dòng nào khi Kafka đang cắt.
		if rowsAtCut == nil && time.Since(since) > 5*time.Second {
			rowsAtCut = countMarks(t, siem.reader)
		}
	}
	if rowsAtCut != nil {
		for source, n := range countMarks(t, siem.reader) {
			if n.rows != rowsAtCut[source].rows {
				t.Errorf("%s: kho có thêm dòng khi Kafka đang cắt (%d rồi %d): công tắc không cắt đường ghi", source, rowsAtCut[source].rows, n.rows)
			}
		}
	}
	refused := responses(t, all)
	for _, protocol := range []string{"lines", "otlp"} {
		if refused["503 "+protocol] == 0 {
			t.Errorf("không lần nào cửa nhận trả 503 cho giao thức %s: collector đã không gặp lúc Kafka dừng", protocol)
		}
	}

	all.tell(t, "restore kafka")
	restored := time.Now()
	waitArrived(t, siem.reader, runs, 5*time.Minute, "sau khi Kafka bật lại")
	t.Logf("mọi dòng đã tới kho sau %s kể từ lúc Kafka bật lại", time.Since(restored).Round(time.Second))
	// Đếm trùng sau khi hai nhóm đọc đã đọc hết, để bản ghi còn nằm trong Kafka không lọt qua.
	names := kafkax.NewNames(in.prefix)
	adm := testkit.Admin(t)
	eventually(t, "normalizer và event-sink đọc hết", 3*time.Minute, func() bool {
		return drained(t, adm, kafkax.Group(in.prefix, normalize.Group), names.IngestRaw) &&
			drained(t, adm, kafkax.Group(in.prefix, sink.Group), names.EventsNorm)
	})
	noRefusals(t, all, "sau khi Kafka bật lại")
	checkContent(t, siem.reader, runs)
	report := countMarks(t, siem.reader)
	for _, c := range runs {
		n := report[c.source]
		if n.unique != uint64(c.written) { //nolint:gosec // G115: không âm
			t.Errorf("%s: đã ghi %d dòng, kho có %d dấu khác nhau", c.name, c.written, n.unique)
		}
		image, _, _ := strings.Cut(c.sample.Image, "@")
		t.Logf("%-10s %s: ghi %d, mất %d, trùng %d; dòng 5 MB để lại %d dòng kho (kể cả bản gửi trùng), dài nhất %d byte, tổng %d byte",
			c.name, image, c.written, c.written-int(n.unique), n.marked-n.unique, n.rows-n.marked, n.longRest, n.restBytes) //nolint:gosec // G115: nhỏ
		// Mẫu OTel nói dòng dài bị chia chứ không mất chữ: tổng các mảnh (kể cả mảnh gửi trùng) phải đủ 5 MB.
		if c.name == "otelcol" && n.restBytes < bigLineBytes {
			t.Errorf("otelcol: dòng 5 MB chỉ tới kho %d byte: mẫu nói dòng dài bị chia, không bị cắt bỏ", n.restBytes)
		}
	}

	// Đổi token theo thứ tự của README: cấp token mới, đợi bản chụp, đổi tệp, cho collector đọc lại (tự đọc, SIGHUP
	// hay khởi động lại), rồi mới thu hồi token cũ. Ghi thêm dòng sau khi thu hồi: bên nào còn dùng token cũ sẽ bị 401.
	old, tokens := map[string]string{}, map[string]string{}
	for _, c := range runs {
		token, short := in.issueToken(t, c.source)
		tokens[c.name], old[c.name], c.short = token, c.short, short
	}
	time.Sleep(10 * time.Second)
	for _, c := range runs {
		c.setToken(t, tokens[c.name])
		c.useNewToken(t)
	}
	time.Sleep(10 * time.Second)
	for _, c := range runs {
		in.siemctl(t, "token", "revoke", old[c.name])
	}
	time.Sleep(10 * time.Second)
	for _, c := range runs {
		c.appendLines(t, afterRotate)
	}
	waitArrived(t, siem.reader, runs, 2*time.Minute, "sau khi đổi token")
	noRefusals(t, all, "sau khi đổi token")
}

// killLines là số dòng ghi ngay trước khi giết rsyslog: đủ nhiều để lúc bị giết nó chắc chắn còn đang đọc dở.
// rsyslogBatch là batch.maxsize của mẫu rsyslog, dùng để đổi số lô đã nhận ra số dòng đã gửi (nhiều nhất).
//
// rsyslogKillMaxLost là số dòng nhiều nhất được mất khi rsyslog bị kill -9 giữa lúc đọc. Không phải 0: hàng đợi trên
// đĩa của rsyslog không chịu được bị giết giữa lúc ghi, và chưa thấy khoá cấu hình nào chặn được (máy thử mất 0 tới 2
// cả khi bật fsync; máy CI ngày 29/12/2026 mất 3 trên 100.500 với mẫu, rsyslog tự báo "lost 1 messages from
// diskqueue"). Trần này vẫn đủ thấp để bắt lỗi mất cả lô khi maxSubmitAtOnce về mặc định (hai lượt đột biến ngày
// 29/12/2026 mất 875 và 512 dòng).
const (
	killLines          = 100_000
	rsyslogBatch       = 500
	rsyslogKillMaxLost = 50
)

// waitSettled chờ tới khi kho có đủ mọi dấu c đã ghi, hay số dấu đứng yên suốt quiet, rồi trả số dấu còn thiếu. Dùng
// cho bài kill -9: collector được phép mất vài dòng nên chờ "đủ" như waitArrived có thể không bao giờ xong. quiet phải
// dài hơn khoảng lùi lớn nhất của mẫu (action.resumeIntervalMax 30 giây), không thì một lần chờ gửi lại bị coi là đã
// hết dòng. Quá limit mà số dấu vẫn tăng, hay c chết giữa lúc chờ, thì bài hỏng. Chặn.
func waitSettled(t *testing.T, r *running, c *collectorRun, quiet, limit time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(limit)
	var last uint64
	since := time.Now()
	for {
		got := countMarks(t, r)[c.source].unique
		missing := c.written - int(got) //nolint:gosec // G115: nhỏ
		if missing <= 0 || (got == last && time.Since(since) >= quiet) {
			return max(missing, 0)
		}
		if got != last {
			last, since = got, time.Now()
		}
		c.alive(t)
		if time.Now().After(deadline) {
			t.Fatalf("sau %s số dòng của %s vẫn chưa đứng yên: đã ghi %d, kho có %d", limit, c.name, c.written, got)
		}
		select {
		case <-t.Context().Done():
			t.Fatalf("test bị huỷ khi đang chờ %s", c.name)
		case <-time.After(time.Second):
		}
	}
}

// kill giết container bằng SIGKILL, như `kill -9` hay máy hết RAM: collector không được ghi nốt gì. Trạng thái ở state
// còn nguyên như lúc bị giết.
func (c *collectorRun) kill(t *testing.T) {
	t.Helper()
	if out, err := docker(t, time.Minute, "kill", "--signal", "KILL", c.box.name); err != nil {
		t.Fatalf("docker kill %s: %v: %s", c.name, err, out)
	}
	<-c.box.done
}

// TestE2E_Collectors_RsyslogKill_INV01: rsyslog bị kill -9 giữa lúc đang đọc tệp rồi chạy lại thì không mất cả lô: số
// dòng thiếu không quá rsyslogKillMaxLost.
//
// Vì sao có bài riêng: với maxSubmitAtOnce mặc định (1024), imfile ghi chỗ đang đọc trước khi lô dòng vào hàng trên
// đĩa, nên giết đúng lúc là mất vài trăm tới khoảng 1.000 dòng mà không lỗi nào hiện ra (đo ngày 29/12/2026). Mẫu đặt 1; bài này
// là bằng chứng rằng con số đó còn tác dụng ở bản rsyslog đang ghim. Đây là phía gửi: lời hứa "200 là đã bền" của
// siem-go không đụng tới. Ba collector kia chưa được thử theo cách này.
func TestE2E_Collectors_RsyslogKill_INV01(t *testing.T) {
	in := door(t)
	requireDocker(t)
	runs := newCollectorRuns(t)
	c := runs[slices.IndexFunc(runs, func(c *collectorRun) bool { return c.name == "rsyslog" })]
	pull(t, c.sample.Image)
	siem := startAllInOne(t, in)
	all := siem.ingest
	_, port, found := strings.Cut(all.http, ":")
	if !found {
		t.Fatalf("địa chỉ cửa HTTP %q", all.http)
	}
	in.createCollectorSource(t, c.source)
	token, _ := in.issueToken(t, c.source)
	c.prepare(t, in, port)
	c.setToken(t, token)
	c.appendLines(t, warmLines)
	t.Cleanup(func() {
		c.remove(t)
		if t.Failed() && c.box != nil {
			t.Logf("log của %s:\n%s", c.name, tail(c.box.out.String(), 60))
		}
	})
	time.Sleep(10 * time.Second) // bản chụp nguồn phải có token trước khi collector gửi
	c.start(t)
	only := []*collectorRun{c}
	waitArrived(t, siem.reader, only, 2*time.Minute, "trước khi giết rsyslog")

	// Giết ngay khi lô đầu của đợt mới được nhận: phần lớn tệp còn chưa đọc.
	before := responses(t, all)["200 lines"]
	c.appendLines(t, killLines)
	for deadline := time.Now().Add(time.Minute); responses(t, all)["200 lines"] == before; time.Sleep(20 * time.Millisecond) {
		c.alive(t)
		if time.Now().After(deadline) {
			t.Fatal("một phút mà rsyslog chưa gửi lô nào của đợt mới")
		}
	}
	c.kill(t)
	if sent := int(responses(t, all)["200 lines"]-before) * rsyslogBatch; sent >= killLines {
		t.Fatalf("rsyslog đã gửi xong %d dòng trước khi bị giết: bài không thử được gì", killLines)
	}
	c.start(t)
	lost := waitSettled(t, siem.reader, c, 45*time.Second, 3*time.Minute)
	n := countMarks(t, siem.reader)[c.source]
	t.Logf("rsyslog bị kill -9 giữa lúc đọc: ghi %d, mất %d, trùng %d", c.written, lost, n.marked-n.unique)
	if lost > rsyslogKillMaxLost {
		t.Errorf("mất %d dòng sau kill -9, trần %d: xem maxSubmitAtOnce ở mẫu rsyslog", lost, rsyslogKillMaxLost)
	}
}
