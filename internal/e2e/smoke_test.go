//go:build integration

package e2e_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	installid "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// inbox là bên nhận webhook giả, ở loopback; bản cài của bài cho phép tới đó bằng egress.allow. got là các tin đã nhận, trừ tin về sự cố.
type inbox struct {
	*httptest.Server

	mu   sync.Mutex
	got  []string
	deny bool
}

// newInbox bật bên nhận.
func newInbox(t *testing.T) *inbox {
	t.Helper()
	b := &inbox{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.deny {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		// Sự cố của chính máy đang chạy bài (ổ đĩa còn dưới 15 GB là có thật) cũng tới đây, và không phải chuyện của bài.
		if !strings.Contains(string(body), `"kind":"issue"`) {
			b.got = append(b.got, string(body))
		}
	}))
	t.Cleanup(b.Close)
	return b
}

// TestSmoke_EachStageCanFail: bật từng target một, và sau mỗi lần, `siemctl smoke` phải dừng đúng ở chặng còn thiếu: in chặng đó, việc nên xem tiếp, và thoát mã 1. Đủ cả thì bảy chặng đạt, tin về cảnh báo thử tới bên nhận thật, và cảnh báo đó được đóng.
func TestSmoke_EachStageCanFail(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	box := newInbox(t)
	key := secretbox.NewKey()
	conn, err := pgx.Connect(t.Context(), in.pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(t.Context()) })
	parsed, err := secretbox.ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := installid.BindKey(t.Context(), conn, uuid.MustParse(installID), parsed); err != nil {
		t.Fatal(err)
	}
	in.admin = append(in.admin, "SIEM_INSTALL_KEY="+key.Reveal())
	in.env = append(in.env, "SIEM_INSTALL_KEY="+key.Reveal(), "SIEM_EGRESS_ALLOW=127.0.0.1/32")
	token, _ := in.siemctl(t, "smoke", "setup")

	door := "127.0.0.1:1" // chưa ai nghe
	smoke := func(what string, want int, wait string, secret logging.Secret) string {
		t.Helper()
		env := append(append([]string{}, in.env...), in.admin...)
		env = append(env, "SIEM_PASSWORD_SIEM_READER="+chtest.Password.Reveal(), "SIEM_CLICKHOUSE_ADDR="+testkit.ClickHouseAddr()[0],
			"SIEM_PROBE_URL=https://"+door+"/ingest", "SIEM_PROBE_CA_FILE="+in.pki.CAFile, "SIEM_PROBE_TOKEN="+secret.Reveal())
		var out, errOut bytes.Buffer
		err := siemctl.Run(t.Context(), []string{"smoke", "-wait", wait}, env, siemctl.Stdin{}, &out, &errOut)
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if want == 0 {
			if err != nil || len(lines) != 7 || strings.Count(out.String(), "đạt") != 7 {
				t.Fatalf("%s: %v, muốn cả bảy chặng đạt\n%s%s", what, err, out.String(), errOut.String())
			}
			return out.String()
		}
		if siemctl.ExitCode(err) != 1 {
			t.Fatalf("%s: %v, muốn mã 1\n%s", what, err, out.String())
		}
		// Các chặng trước đều đạt, rồi một dòng hỏng và một dòng chỉ đường.
		if len(lines) != want+1 || strings.Count(out.String(), "đạt") != want-1 || !strings.HasPrefix(lines[want-1], strconv.Itoa(want)+" ") || !strings.Contains(lines[want-1], "HỎNG") || !strings.Contains(lines[want], "Xem tiếp:") {
			t.Errorf("%s: muốn dừng ở chặng %d\n%s", what, want, out.String())
		}
		if strings.Contains(out.String()+errOut.String(), secret.Reveal()) {
			t.Errorf("%s: in cả token", what)
		}
		return out.String()
	}
	good := logging.Secret(token)

	smoke("chưa có ingest", 1, "2s", good)
	door = in.startTarget(t, "ingest").http
	smoke("token lạ", 1, "2s", "sgo_khong-phai-token-nao-ca")
	smoke("chưa có normalizer", 3, "4s", good)
	in.startTarget(t, "normalizer")
	smoke("chưa có event-sink", 4, "6s", good)
	in.startTarget(t, "event-sink")
	// 20 giây cho mỗi chặng: event-sink vừa vào nhóm đọc, máy CI chậm cần hơn 8 giây mới ghi được sự kiện.
	smoke("chưa có jobs", 6, "20s", good)
	in.startTarget(t, "jobs")
	if out := smoke("chưa khai kênh nào", 7, "75s", good); !strings.Contains(out, "chưa có kênh nào") {
		t.Errorf("chặng cuối:\n%s", out)
	}

	add := func(name, secret string, more ...string) {
		t.Helper()
		var out, errOut bytes.Buffer
		args := append([]string{"notify", "add", name, "-kind", "webhook"}, more...)
		if err := siemctl.Run(t.Context(), args, in.admin, siemctl.Stdin{Reader: strings.NewReader(box.URL + "/" + name + " " + secret + "\n")}, &out, &errOut); err != nil {
			t.Fatalf("notify add %s: %v\n%s", name, err, errOut.String())
		}
	}
	add("moi-thu", "khoa-ky-cho-bai-thu")
	add("chi-chuyen-lon", "khoa-ky-cho-bai-thu", "-min-severity", "5")
	out := smoke("đủ cả", 0, "75s", good)
	t.Logf("siemctl smoke:\n%s", out)
	if !strings.Contains(out, "đã gửi qua chi-chuyen-lon, moi-thu") {
		t.Errorf("chặng cuối phải thử cả hai kênh:\n%s", out)
	}
	box.mu.Lock()
	all := strings.Join(box.got, "\n")
	box.deny = true
	box.mu.Unlock()
	if len(box.got) != 2 || !strings.Contains(all, `"kind":"alert"`) || !strings.Contains(all, `"kind":"test"`) || !strings.Contains(all, "Bài thử của siemctl smoke") {
		t.Errorf("bên nhận thấy:\n%s", all)
	}
	smoke("bên nhận từ chối", 7, "75s", good)

	var open, closed int
	if err := conn.QueryRow(t.Context(), "SELECT count(*) FILTER (WHERE status <> 'closed'), count(*) FILTER (WHERE verdict = 'benign') FROM siem.alerts WHERE rule_id = 'thu-duong-di'").Scan(&open, &closed); err != nil {
		t.Fatal(err)
	}
	// Ba lần tới được chặng luật, và ba lần dừng trước đó mà dòng log đã được nhận: cảnh báo của chúng chỉ hiện ra khi jobs chạy, và lần thử kế dọn hộ.
	if closed != 6 || open != 0 {
		t.Errorf("đã đóng %d cảnh báo thử, còn mở %d; muốn 6 và 0", closed, open)
	}
}
