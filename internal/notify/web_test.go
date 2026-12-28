package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// botToken và slackHook có dạng thật, giá trị bịa.
const (
	botToken   = logging.Secret("123456789:AAbot-gia_cho-bai-thu-0123456789abc")
	slackHook  = logging.Secret("https://hooks.slack.com/services/T000/B000/gia-cho-bai-thu")
	signingKey = logging.Secret("khoa-ky-cho-bai-thu")
	hookSecret = logging.Secret("https://vi-du.test/hook/AAbot-gia?a=b khoa-ky-cho-bai-thu") // địa chỉ rồi khoá ký
)

// webServer là bên nhận giả của cả ba kênh HTTP. Nó cũng là cửa ra ngoài: mọi yêu cầu, dù tới máy nào, được lái về nó, và địa chỉ gốc được giữ lại để bài so.
type webServer struct {
	*httptest.Server

	mu     sync.Mutex
	got    []webRequest
	status int
	header map[string]string
	reply  string
}

// webRequest là một yêu cầu đã nhận.
type webRequest struct {
	address string // địa chỉ mà mã sản phẩm định gọi
	header  http.Header
	body    string
}

// newWebServer bật bên nhận giả; mặc định nó trả 200.
func newWebServer(t *testing.T) *webServer {
	t.Helper()
	s := &webServer{status: http.StatusOK}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.got = append(s.got, webRequest{r.Header.Get("X-Address"), r.Header, string(body)})
		for k, v := range s.header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(s.status)
		_, _ = io.WriteString(w, s.reply)
	}))
	t.Cleanup(s.Close)
	return s
}

// Do lái yêu cầu về máy chủ giả.
func (s *webServer) Do(req *http.Request) (*http.Response, error) {
	to, err := url.Parse(s.URL)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Address", req.URL.String())
	req.URL.Scheme, req.URL.Host = to.Scheme, to.Host
	return s.Client().Do(req)
}

// answer đổi câu trả lời.
func (s *webServer) answer(status int, reply string, header map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.reply, s.header = status, reply, header
}

// last trả yêu cầu cuối cùng và tổng số.
func (s *webServer) last() (webRequest, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) == 0 {
		return webRequest{}, 0
	}
	return s.got[len(s.got)-1], len(s.got)
}

// TestWeb_Bodies: mỗi loại kênh nhận đúng thứ nó hiểu, tới đúng địa chỉ. Chữ do người gửi log đặt không điều khiển được gì (T-04): Slack thấy "<!channel>" đã thoát, Telegram không được bảo là chữ có định dạng.
func TestWeb_Bodies(t *testing.T) {
	t.Parallel()
	s := newWebServer(t)
	w := webSender{s, telegramAPI}
	m := Message{ID: uuid.New(), Kind: "issue", At: time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC), Subject: "tên máy <!channel> & *đậm* _nghiêng_", Body: "<https://vi-du.test|bấm vào đây>", Payload: []byte(`{"key":"k"}`)}
	send := func(c Channel, secret logging.Secret) webRequest {
		t.Helper()
		if err := w.send(t.Context(), &c, secret, m); err != nil {
			t.Fatalf("%s: %v", c.Kind, err)
		}
		got, _ := s.last()
		if got.header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: Content-Type %q", c.Kind, got.header.Get("Content-Type"))
		}
		return got
	}

	got := send(Channel{Kind: Telegram, Target: "-1001234567890"}, botToken)
	var telegram struct {
		Chat    string         `json:"chat_id"`
		Text    string         `json:"text"`
		Mode    *string        `json:"parse_mode"`
		Preview map[string]any `json:"link_preview_options"`
	}
	if err := json.Unmarshal([]byte(got.body), &telegram); err != nil {
		t.Fatal(err)
	}
	if got.address != "https://api.telegram.org/bot"+botToken.Reveal()+"/sendMessage" || telegram.Chat != "-1001234567890" || telegram.Text != m.Subject+"\n\n"+m.Body || telegram.Mode != nil || telegram.Preview["is_disabled"] != true {
		t.Errorf("telegram: %s\n%s", got.address, got.body)
	}

	got = send(Channel{Kind: Slack, Target: SlackHost}, slackHook)
	var slack map[string]string
	if err := json.Unmarshal([]byte(got.body), &slack); err != nil {
		t.Fatal(err)
	}
	if want := "tên máy &lt;!channel&gt; &amp; *đậm* _nghiêng_\n\n&lt;https://vi-du.test|bấm vào đây&gt;"; got.address != slackHook.Reveal() || slack["text"] != want {
		t.Errorf("slack: %s\n%s", got.address, slack["text"])
	}

	got = send(Channel{Kind: Webhook, Target: "https://vi-du.test"}, hookSecret)
	var hook map[string]any
	if err := json.Unmarshal([]byte(got.body), &hook); err != nil {
		t.Fatal(err)
	}
	if got.address != "https://vi-du.test/hook/AAbot-gia?a=b" || got.header.Get("Siem-Go-Delivery") != m.ID.String() || hook["version"] != 1.0 || hook["id"] != m.ID.String() || hook["kind"] != "issue" || hook["at"] != "2026-12-26T02:00:00Z" ||
		hook["subject"] != m.Subject || hook["data"].(map[string]any)["key"] != "k" {
		t.Errorf("webhook: %s %v\n%s", got.address, got.header, got.body)
	}
	at, _, _ := strings.Cut(strings.TrimPrefix(got.header.Get("Siem-Go-Signature"), "t="), ",")
	seconds, err := time.ParseDuration(at + "s")
	signed := time.Unix(0, 0).Add(seconds)
	if err != nil || time.Since(signed) > time.Minute || got.header.Get("Siem-Go-Signature") != sign(signingKey, signed, []byte(got.body)) {
		t.Errorf("chữ ký %q không phải của khoá ký, giờ hiện tại và đúng thân này", got.header.Get("Siem-Go-Signature"))
	}
}

// TestSign: so với một chữ ký tính bằng công cụ khác: printf '1766714400.{"a":1}' | openssl dgst -sha256 -hmac khoa-ky-cho-bai-thu.
func TestSign(t *testing.T) {
	t.Parallel()
	const want = "t=1766714400,v1=ebb700b526dec1073c1b5377e1af9a22e9c628e0b95773fad364fc6bf157ce02"
	if got := sign(signingKey, time.Unix(1766714400, 0), []byte(`{"a":1}`)); got != want {
		t.Errorf("sign = %s, muốn %s", got, want)
	}
}

// TestWeb_Refusals: mã nào là "không" hẳn thì kênh đỏ ngay, mã nào là "chờ đã" thì chờ đúng số giây được bảo, cả kênh lẫn tin, dù tin đó đã thử tới lần thứ năm. Không ai bảo gì thì tin lùi theo số lần của riêng nó.
func TestWeb_Refusals(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		kind   Kind
		status int
		reply  string
		header map[string]string
		wait   time.Duration
		final  bool
	}{
		{name: "Telegram bảo chờ 37 giây", kind: Telegram, status: 429, reply: `{"ok":false,"error_code":429,"parameters":{"retry_after":37}}`, wait: 37 * time.Second},
		{name: "webhook bảo chờ 90 giây", kind: Webhook, status: 503, header: map[string]string{"Retry-After": "90"}, wait: 90 * time.Second},
		{name: "bảo chờ một tháng", kind: Webhook, status: 429, header: map[string]string{"Retry-After": "2592000"}, wait: maxWait},
		{name: "bảo chờ số âm", kind: Webhook, status: 429, header: map[string]string{"Retry-After": "-5"}, wait: firstRetry},
		{name: "Retry-After là ngày tháng", kind: Webhook, status: 503, header: map[string]string{"Retry-After": "Sat, 26 Dec 2026 02:00:00 GMT"}, wait: firstRetry},
		{name: "bot bị chặn", kind: Telegram, status: 403, reply: `{"ok":false,"description":"Forbidden: bot was blocked by the user"}`, wait: firstRetry, final: true},
		{name: "chuyển hướng", kind: Webhook, status: 302, header: map[string]string{"Location": "http://169.254.169.254/"}, wait: firstRetry},
		{name: "máy chủ hỏng", kind: Webhook, status: 500, wait: firstRetry},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newWebServer(t)
			s.answer(tt.status, tt.reply, tt.header)
			s.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // như egress.Client
			c, secret := Channel{Kind: tt.kind, Target: "https://vi-du.test"}, hookSecret
			if tt.kind == Telegram {
				c.Target, secret = "42", botToken
			}
			err := webSender{s, telegramAPI}.send(t.Context(), &c, secret, Message{ID: uuid.New()})
			if err == nil {
				t.Fatal("gửi được")
			}
			message := tt.wait
			if message == firstRetry {
				message = 160 * time.Second // 10 giây × 2⁴
			}
			if channel, own := waits(err, 1, 5); channel != tt.wait || own != message || final(err) != tt.final || !strings.HasPrefix(errorKind(err), "http-") {
				t.Errorf("kênh chờ %s, tin chờ %s, từ chối hẳn %v, loại %s; muốn %s, %s, %v", channel, own, final(err), errorKind(err), tt.wait, message, tt.final)
			}
		})
	}
}

// TestNotify_ErrorsHideURL_T11: net/http chép cả URL vào lỗi, mà URL của cả ba loại là bí mật. Không kiểu hỏng nào để nó lọt vào câu lỗi hay vào loại lỗi lưu trong PostgreSQL.
func TestNotify_ErrorsHideURL_T11(t *testing.T) {
	t.Parallel()
	// Cổng đặc quyền mà không dịch vụ nào dùng: kết nối bị từ chối ngay. Mở một máy chủ rồi đóng để "mượn" cổng trống thì
	// một bài chạy song song có thể chiếm lại đúng cổng đó, và bài này đỏ tuỳ lượt.
	const nobody = "http://127.0.0.1:1"
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // chưa đọc hết thân thì máy chủ không biết bên kia đã bỏ đi
		<-r.Context().Done()
	}))
	t.Cleanup(hanging.Close)
	echo := newWebServer(t)
	echo.answer(403, "bot"+botToken.Reveal()+" is not allowed", nil)
	telegram, hook := Channel{Kind: Telegram, Target: "42"}, Channel{Kind: Webhook, Target: "https://khong-co.invalid"}
	// Không hỏi DNS thật: nhiều bộ định tuyến trả lời thay cho mọi tên không có.
	noDNS := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("không có DNS") }}
	for _, tt := range []struct {
		name, base, want string
		out              doer
		channel          Channel
		secret           logging.Secret
	}{
		{"không ai nghe", nobody, "network", loopback(), telegram, botToken},
		{"nhận rồi im", hanging.URL, "timeout", loopback(), telegram, botToken},
		{"địa chỉ nội bộ", nobody, "blocked", egress.New(egress.Config{}), telegram, botToken},
		{"tên máy không có", "https://khong-co.invalid", "dns", egress.New(egress.Config{Resolver: noDNS}), telegram, botToken},
		{"webhook tới máy không có", "", "dns", egress.New(egress.Config{Resolver: noDNS}), hook, "https://khong-co.invalid/AAbot-gia khoa-ky-cho-bai-thu"},
		{"webhook có địa chỉ ở máy khác", "", "bad-address", echo, hook, "https://ke-xau.test/AAbot-gia khoa-ky-cho-bai-thu"},
		{"bên nhận chép lại yêu cầu", telegramAPI, "http-403", echo, telegram, botToken},
		{"token sai dạng", telegramAPI, "bad-address", echo, telegram, "123456789:AAbot-gia\n_cho-bai-thu-0123456789abc"},
		{"webhook Slack trỏ đi nơi khác", telegramAPI, "bad-address", echo, Channel{Kind: Slack, Target: SlackHost}, "https://ke-xau.test/services/AAbot-gia"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := webSender{tt.out, tt.base}.send(ctx, &tt.channel, tt.secret, Message{ID: uuid.New()})
			if err == nil {
				t.Fatal("gửi được")
			}
			if strings.Contains(err.Error(), "AAbot-gia") || strings.Contains(err.Error(), "ke-xau") {
				t.Errorf("lỗi mang bí mật: %v", err)
			}
			if got := errorKind(err); got != tt.want {
				t.Errorf("loại lỗi %q, muốn %q (%v)", got, tt.want, err)
			}
		})
	}
}

// TestChannel_Values: đích và bí mật của từng loại kênh, dạng nào nhận, dạng nào từ chối. Câu từ chối không chép lại bí mật.
func TestChannel_Values(t *testing.T) {
	t.Parallel()
	for target, want := range map[string]struct {
		kind Kind
		ok   bool
	}{
		"123456789": {Telegram, true}, "-1001234567890": {Telegram, true}, "@phong_truc": {Telegram, true}, "phòng trực": {Telegram, false}, "": {Telegram, false},
		"hooks.slack.com": {Slack, true}, "https://hooks.slack.com/services/x": {Slack, false},
		"https://vi-du.test": {Webhook, true}, "http://192.168.1.20:8080": {Webhook, true}, "http://vi-du.test": {Webhook, false}, "http://8.8.8.8": {Webhook, false},
		"https://vi-du.test/hook": {Webhook, false}, "https://vi-du.test?token=x": {Webhook, false}, "https://ban:mat-khau@vi-du.test": {Webhook, false}, "vi-du.test": {Webhook, false}, "ftp://vi-du.test": {Webhook, false},
		"fax": {Kind("fax"), false},
	} {
		if err := CheckTarget(want.kind, target); (err == nil) != want.ok {
			t.Errorf("CheckTarget(%s, %q) = %v, muốn nhận: %v", want.kind, target, err, want.ok)
		}
	}
	for secret, want := range map[logging.Secret]struct {
		kind Kind
		ok   bool
	}{
		botToken: {Telegram, true}, "bot" + botToken: {Telegram, false}, slackHook: {Slack, true}, "http://hooks.slack.com/services/x": {Slack, false}, "https://ke-xau.test/services/x": {Slack, false},
		hookSecret: {Webhook, true}, signingKey: {Webhook, false}, "https://vi-du.test/hook ngan": {Webhook, false}, "https://ke-xau.test/hook khoa-ky-cho-bai-thu": {Webhook, false},
	} {
		err := kinds[want.kind].checkSecret("https://vi-du.test", secret)
		if (err == nil) != want.ok {
			t.Errorf("bí mật của %s: %v, muốn nhận: %v", want.kind, err, want.ok)
		}
		if err != nil && strings.Contains(err.Error(), secret.Reveal()) {
			t.Errorf("lỗi chép lại bí mật: %v", err)
		}
	}
}

// TestWebhookSecret: từ địa chỉ và khoá người vận hành gõ, đích chỉ giữ lại tên máy, và ghép rồi tách ra đúng thứ đã gõ. Địa chỉ dùng không được thì câu lỗi không chép lại nó.
func TestWebhookSecret(t *testing.T) {
	t.Parallel()
	target, secret, err := WebhookSecret("https://vi-du.test:8443/hook/AAbot-gia?a=b", "khoá ký có dấu cách")
	if err != nil || target != "https://vi-du.test:8443" {
		t.Fatalf("đích = %q, %v", target, err)
	}
	if address, key := splitWebhook(secret); address != "https://vi-du.test:8443/hook/AAbot-gia?a=b" || key != "khoá ký có dấu cách" {
		t.Errorf("tách ra %q và %q", address, key.Reveal())
	}
	for _, address := range []logging.Secret{"http://vi-du.test/AAbot-gia", "vi-du.test/AAbot-gia", "https://vi-du.test/AAbot-gia co-dau-cach", "https://vi-du.test/%zzAAbot-gia"} {
		if _, _, err := WebhookSecret(address, signingKey); !errors.Is(err, ErrBadChannel) || strings.Contains(err.Error(), "AAbot-gia") {
			t.Errorf("%s: %v; muốn từ chối mà không chép lại địa chỉ", address.Reveal(), err)
		}
	}
}

// TestCutUTF16: đếm như Telegram đếm: một chữ Việt là một, một emoji là hai; không bao giờ cắt đôi một emoji.
func TestCutUTF16(t *testing.T) {
	t.Parallel()
	if got := cutUTF16(strings.Repeat("ở", 30), 30); got != strings.Repeat("ở", 30) {
		t.Errorf("vừa trần mà bị cắt: %q", got)
	}
	mark := len([]rune(cutMark))
	if got := cutUTF16(strings.Repeat("🔥", 20), 30); got != strings.Repeat("🔥", (30-mark)/2)+cutMark {
		t.Errorf("emoji: %q", got)
	}
}
