package s3x_test

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: so với Content-MD5 mà S3 đòi, không dùng để bảo mật
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Client trên một máy chủ HTTPS giả trong tiến trình. Bài ở đây dựng những câu trả lời mà một kho thật
// không trả theo yêu cầu: đứt giữa chừng, tệp cụt, kho không giữ phiên bản. Hành vi của kho thật nằm ở
// s3x_integration_test.go.

const (
	fakeKey    = "MA-KHOA-0123"
	fakeSecret = "BI-MAT-khong-duoc-lo" //nolint:gosec // G101: chuỗi mồi của bài thử, không phải bí mật
)

// newFake dựng máy chủ HTTPS giả trả lời bằng h, và client chỉ tin chứng chỉ của nó.
func newFake(t *testing.T, h http.HandlerFunc) *s3x.Client {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.crt")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(ca, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return newClient(t, fakeConfig(srv.Listener.Addr().String(), ca))
}

// fakeConfig trả cấu hình đủ mọi trường, trỏ tới addr.
func fakeConfig(addr, ca string) s3x.Config {
	return s3x.Config{
		Endpoint: addr, Region: "lab", Bucket: "kho-thu", AccessKey: fakeKey, SecretKey: fakeSecret, CAFile: ca,
	}
}

// newClient gọi s3x.New và dừng bài khi cấu hình bị từ chối.
func newClient(t *testing.T, cfg s3x.Config) *s3x.Client {
	t.Helper()
	c, err := s3x.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestNew_BadConfig: cấu hình sai lộ ra ngay lúc dựng, không đợi tới yêu cầu đầu tiên. Trường trống là lỗi vì
// thư viện hiểu khoá trống là gửi yêu cầu không ký.
func TestNew_BadConfig(t *testing.T) {
	t.Parallel()
	empty := filepath.Join(t.TempDir(), "rong.crt")
	if err := os.WriteFile(empty, []byte("không phải PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		change func(*s3x.Config)
		want   string // rỗng là phải dựng được
	}{
		{"đủ", func(*s3x.Config) {}, ""},
		{"thiếu địa chỉ", func(c *s3x.Config) { c.Endpoint = "" }, "endpoint is not set"},
		{"thiếu vùng", func(c *s3x.Config) { c.Region = "" }, "region is not set"},
		{"thiếu bucket", func(c *s3x.Config) { c.Bucket = "" }, "bucket is not set"},
		{"thiếu mã khoá", func(c *s3x.Config) { c.AccessKey = "" }, "access key is not set"},
		{"thiếu khoá bí mật", func(c *s3x.Config) { c.SecretKey = "" }, "secret key is not set"},
		{"đòi HTTP trần", func(c *s3x.Config) { c.Endpoint = "http://kho.test" }, "always uses TLS"},
		{"ghi cả https", func(c *s3x.Config) { c.Endpoint = "https://kho.test" }, "without a scheme"},
		{"địa chỉ có đường dẫn", func(c *s3x.Config) { c.Endpoint = "kho.test/s3" }, "object store"},
		{"tên bucket sai dạng", func(c *s3x.Config) { c.Bucket = "Kho_Thu" }, `bucket "Kho_Thu"`},
		{"không có tệp CA", func(c *s3x.Config) { c.CAFile = "/khong/co.crt" }, "read CA file"},
		{"tệp CA không có chứng chỉ", func(c *s3x.Config) { c.CAFile = empty }, "has no certificate"},
	} {
		cfg := fakeConfig("kho.test:9000", "")
		tt.change(&cfg)
		_, err := s3x.New(cfg)
		if tt.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tt.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, muốn lỗi có %q", tt.name, err, tt.want)
		}
	}
}

// TestClient_NoDelete_T34: Client chỉ có bốn việc, không việc nào xoá, đè hay gỡ khoá được. Không gói nào khác import
// được minio-go (depguard), nên đây là tất cả những gì mã sản phẩm làm được với bản lưu. Thêm một phương thức thì bài
// này đỏ, và người thêm phải tự hỏi nó có phá T-34 không.
func TestClient_NoDelete_T34(t *testing.T) {
	t.Parallel()
	var got []string
	for m := range reflect.TypeFor[*s3x.Client]().Methods() {
		got = append(got, m.Name)
	}
	if diff := cmp.Diff([]string{"Check", "Get", "Put", "Versions"}, got); diff != "" {
		t.Errorf("phương thức của Client (-muốn +nhận):\n%s", diff)
	}
}

// TestCheck_LockAnswers_T34: ba câu trả lời về khoá chống xoá mà kho của lab không cho dựng. Hạn tính theo năm phải đổi
// ra ngày. Khoá của jobs thiếu quyền đọc cấu hình đó là "chưa kiểm được", không phải "bucket không khoá": hai lỗi có hai
// cách sửa khác nhau.
func TestCheck_LockAnswers_T34(t *testing.T) {
	t.Parallel()
	rule := `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode>%s</DefaultRetention></Rule></ObjectLockConfiguration>`
	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   func(error) bool
	}{
		{"một năm", http.StatusOK, fmt.Sprintf(rule, "<Years>1</Years>"), func(err error) bool { return err == nil }},
		{"364 ngày", http.StatusOK, fmt.Sprintf(rule, "<Days>364</Days>"), func(err error) bool { return errors.Is(err, s3x.ErrUnprotected) }},
		{"thiếu quyền đọc", http.StatusForbidden, "<Error><Code>AccessDenied</Code></Error>", func(err error) bool {
			e, ok := errors.AsType[*s3x.Error](err)
			return ok && e.Code == "AccessDenied" && !errors.Is(err, s3x.ErrUnprotected)
		}},
	} {
		c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Has("versioning") {
				_, _ = io.WriteString(w, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
				return
			}
			w.WriteHeader(tt.status)
			_, _ = io.WriteString(w, tt.body)
		})
		if err := c.Check(t.Context()); !tt.want(err) {
			t.Errorf("%s: Check = %v", tt.name, err)
		}
	}
}

// TestPut_ResendsWholeFile: đứt mạng giữa chừng rồi kho quá tải, và lần thứ ba kho nhận được đúng cả tệp. Tệp
// đang đứng ở byte 6 lúc gọi, nên mỗi lần gửi lại phải tua về đó chứ không về đầu tệp.
func TestPut_ResendsWholeFile(t *testing.T) {
	t.Parallel()
	want := bytes.Repeat([]byte("nhật ký "), 40_000)
	var tries atomic.Int32
	c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		switch tries.Add(1) {
		case 1:
			_, _ = io.CopyN(io.Discard, r.Body, 1000)
			panic(http.ErrAbortHandler) // đóng kết nối, không trả lời
		case 2:
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("lần 3 nhận %d byte (lỗi %v), muốn đúng %d byte của tệp", len(got), err, len(want))
		}
		sum := md5.Sum(want) //nolint:gosec // G401: như trên
		if h := r.Header.Get("Content-MD5"); h != base64.StdEncoding.EncodeToString(sum[:]) {
			t.Errorf("Content-MD5 = %q, không khớp tệp", h)
		}
		w.Header().Set("X-Amz-Version-Id", "v1")
	})
	f := bytes.NewReader(append([]byte("đầu"), want...))
	if _, err := f.Seek(int64(len("đầu")), io.SeekStart); err != nil {
		t.Fatal(err)
	}
	version, err := c.Put(t.Context(), "events/a", f, int64(len(want)))
	if err != nil || version != "v1" || tries.Load() != 3 {
		t.Errorf("Put = %q, %v sau %d lần gửi; muốn v1 sau 3 lần", version, err, tries.Load())
	}
}

// TestPut_WrongSize: ghi xong tệp tạm mà quên tua về đầu thì bị từ chối trước khi gửi gì. Không chặn ở đây thì
// lên kho là một tệp rỗng, bị khoá đủ 12 tháng.
func TestPut_WrongSize(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	c := newFake(t, func(http.ResponseWriter, *http.Request) { requests.Add(1) })
	f, err := os.Create(filepath.Join(t.TempDir(), "tam"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString("mười byte."); err != nil {
		t.Fatal(err)
	}
	size := int64(len("mười byte."))
	if _, err := c.Put(t.Context(), "events/a", f, size); err == nil || !strings.Contains(err.Error(), "0 bytes left to read, want 13") {
		t.Errorf("Put tệp chưa tua = %v, muốn nói còn 0 trên 13 byte", err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("đã gửi %d yêu cầu, muốn 0", n)
	}
}

// TestPut_NoVersion_T34: kho nhận tệp mà không trả mã phiên bản nghĩa là lần ghi sau sẽ đè mất nó. Đó là lỗi,
// dù kho nói 200.
func TestPut_NoVersion_T34(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"", "null"} {
		c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("X-Amz-Version-Id", version)
		})
		got, err := c.Put(t.Context(), "events/a", strings.NewReader("x"), 1)
		if !errors.Is(err, s3x.ErrUnprotected) || got != "" {
			t.Errorf("mã phiên bản %q: Put = %q, %v; muốn ErrUnprotected", version, got, err)
		}
	}
}

// TestPut_LargeFile: tệp 48 MB, cỡ một tệp bản lưu thật, đi trong đúng một yêu cầu và không nằm trong bộ nhớ.
// Chia phần mà chết giữa chừng là để lại những phần không ai thấy mà vẫn tính tiền. Bài không chạy song song vì
// nó đếm byte đã cấp phát của cả tiến trình.
func TestPut_LargeFile(t *testing.T) {
	const size = 48 << 20
	var requests atomic.Int32
	c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		n, _ := io.Copy(io.Discard, r.Body)
		if n != size || r.Method != http.MethodPut || r.URL.RawQuery != "" {
			t.Errorf("%s ?%s mang %d byte, muốn một PUT trọn %d byte", r.Method, r.URL.RawQuery, n, size)
		}
		w.Header().Set("X-Amz-Version-Id", "v1")
	})
	f, err := os.Create(filepath.Join(t.TempDir(), "lon"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Truncate(size); err != nil { // toàn số 0, không tốn đĩa
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := c.Put(t.Context(), "events/lon", f, size); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > size/4 {
		t.Errorf("cấp phát %d byte để gửi %d byte: tệp đã nằm trong bộ nhớ", got, size)
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("đã gửi %d yêu cầu, muốn 1", n)
	}
}

// TestGet_NeedsVersion_T34: mã phiên bản bị quên không được biến thành "bản mới nhất", tức bản mà kẻ cầm khoá
// vừa ghi đè lên.
func TestGet_NeedsVersion_T34(t *testing.T) {
	t.Parallel()
	c := newFake(t, func(http.ResponseWriter, *http.Request) { t.Error("đã hỏi kho dù không có mã phiên bản") })
	if _, err := c.Get(t.Context(), "events/a", ""); err == nil || !strings.Contains(err.Error(), "version is required") {
		t.Errorf("Get không có phiên bản = %v, muốn lỗi", err)
	}
}

// TestGet_Truncated: kết nối đứt giữa chừng thì lần đọc cuối là io.ErrUnexpectedEOF. Trả io.EOF thì một tệp
// cụt trông giống hệt một tệp đủ.
func TestGet_Truncated(t *testing.T) {
	t.Parallel()
	c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		if v := r.URL.Query().Get("versionId"); v != "v1" {
			t.Errorf("hỏi phiên bản %q, muốn v1", v)
		}
		w.Header().Set("Last-Modified", "Fri, 25 Dec 2026 08:00:00 GMT")
		w.Header().Set("Content-Length", "10")
		_, _ = io.WriteString(w, "nửa")
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	})
	body, err := c.Get(t.Context(), "events/a", "v1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = body.Close() }()
	if got, err := io.ReadAll(body); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("đọc được %q, lỗi %v; muốn io.ErrUnexpectedEOF", got, err)
	}
}

// page trả một trang danh sách phiên bản như S3 viết: mỗi tên một phiên bản. next khác rỗng nghĩa là còn trang
// sau, bắt đầu từ sau tên đó.
func page(next string, keys ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>%t</IsTruncated><NextKeyMarker>%s</NextKeyMarker>`, next != "", next)
	for _, k := range keys {
		fmt.Fprintf(&b, `<Version><Key>%s</Key><VersionId>v-%s</VersionId><IsLatest>true</IsLatest><Size>3</Size><LastModified>2026-12-25T08:00:00Z</LastModified></Version>`, k, k)
	}
	return b.String() + `</ListVersionsResult>`
}

// TestVersions_Incomplete: danh sách dở phải kết thúc bằng lỗi, dù dở vì kho từ chối trang hai hay vì ctx bị huỷ
// giữa hai trang. Việc soát bản lưu coi tệp không thấy là tệp đã mất, nên im lặng ở đây là một báo động giả.
func TestVersions_Incomplete(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		cancel bool // huỷ ctx sau khi nhận b, tệp cuối của trang đầu
		second http.HandlerFunc
		want   []string
		err    string // rỗng là phải hết danh sách mà không có lỗi
	}{
		{
			name: "đủ hai trang",
			second: func(w http.ResponseWriter, r *http.Request) {
				if m := r.URL.Query().Get("key-marker"); m != "b" {
					t.Errorf("trang hai bắt đầu sau %q, muốn b", m)
				}
				_, _ = io.WriteString(w, page("", "c"))
			},
			want: []string{"a", "b", "c"},
		},
		{
			name:   "kho từ chối trang hai",
			second: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
			want:   []string{"a", "b"}, err: "AccessDenied (HTTP 403)",
		},
		{
			name: "huỷ giữa hai trang", cancel: true,
			second: func(http.ResponseWriter, *http.Request) { t.Error("vẫn hỏi trang hai sau khi ctx đã huỷ") },
			want:   []string{"a", "b"}, err: context.Canceled.Error(),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("key-marker") != "" {
					tt.second(w, r)
					return
				}
				_, _ = io.WriteString(w, page("b", "a", "b"))
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var got []string
			var last error
			for v, err := range c.Versions(ctx, "") {
				if last = err; err != nil {
					continue // lỗi phải là cặp cuối cùng: nhận thêm gì sau nó thì last hay got lệch
				}
				got = append(got, v.Key)
				if tt.cancel && v.Key == "b" {
					cancel()
				}
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("tệp đã thấy (-muốn +nhận):\n%s", diff)
			}
			if (last == nil) != (tt.err == "") || last != nil && !strings.Contains(last.Error(), tt.err) {
				t.Errorf("kết thúc bằng %v, muốn lỗi có %q", last, tt.err)
			}
			if tt.cancel && errclass.Of(last) != errclass.Transient {
				t.Errorf("bị huỷ mà nhóm lỗi là %s, muốn transient: không ai phải sửa gì", errclass.Of(last))
			}
		})
	}
}

// TestErrors_NoKeys_T11: máy chủ chép lại mọi thứ nó nhận được vào câu trả lời, và không khoá nào lọt vào câu lỗi
// hay dòng log. S3 thật làm đúng như vậy khi sai chữ ký: nó trả mã khoá kèm cả chuỗi đã ký.
func TestErrors_NoKeys_T11(t *testing.T) {
	t.Parallel()
	for name, reply := range map[string]string{
		"trong câu chữ":       `<Error><Code>SignatureDoesNotMatch</Code><Message>key %[1]s signed %[2]s</Message></Error>`,
		"trong mã lỗi":        `<Error><Code>%[1]s-%[2]s</Code><Message>%[1]s</Message></Error>`,
		"trong thân lạ":       `<html>%[1]s %[2]s</html>`,
		"thân không phải XML": `%[1]s %[2]s`,
	} {
		c := newFake(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, reply, fakeKey, fakeSecret)
		})
		_, putErr := c.Put(t.Context(), "events/a", strings.NewReader("x"), 1)
		_, getErr := c.Get(t.Context(), "events/a", "v1")
		for op, err := range map[string]error{"Check": c.Check(t.Context()), "Put": putErr, "Get": getErr} {
			if err == nil {
				t.Errorf("%s, %s: không có lỗi", name, op)
				continue
			}
			var logged bytes.Buffer
			slog.New(slog.NewJSONHandler(&logged, nil)).Error("x", logging.KeyError, err)
			for _, text := range []string{err.Error(), fmt.Sprintf("%+v %#v", err, err), logged.String()} {
				if strings.Contains(text, fakeKey) || strings.Contains(text, fakeSecret) {
					t.Errorf("%s, %s: khoá lọt ra ngoài: %s", name, op, text)
				}
			}
			if !strings.Contains(err.Error(), "HTTP 400") {
				t.Errorf("%s, %s: %q không nói kho trả mã gì", name, op, err)
			}
		}
	}
	cfg := fakeConfig("kho.test", "")
	raw, err := json.Marshal(cfg) //nolint:gosec // G117: đúng điều đang thử, khoá phải tự che
	if err != nil {
		t.Fatal(err)
	}
	if text := fmt.Sprintf("%+v %#v %s", cfg, cfg, raw); strings.Contains(text, fakeKey) || strings.Contains(text, fakeSecret) {
		t.Errorf("Config in ra khoá: %s", text)
	}
}

// TestErrors_UnreadableAnswer_T11: kho nói 200 mà thân không phải thứ S3 trả. Đó là lỗi, không phải một danh sách rỗng, và
// câu lỗi không chép gì từ thân đó: bộ đọc XML của Go và minio-go dán cả tên thẻ lẫn giá trị vào câu chữ của chúng.
func TestErrors_UnreadableAnswer_T11(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"<%[1]s>x</%[1]s>",
		"<ListVersionsResult><%[1]s/></ListVersionsResult>",
		"<ListVersionsResult><IsTruncated>%[1]s</IsTruncated></ListVersionsResult>",
		"<ListVersionsResult><Version><Key>a</Key><Size>%[1]s</Size></Version></ListVersionsResult>",
		"<ListVersionsResult><Version><Key>%[1]s</Key>",
	} {
		c := newFake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprintf(w, body, fakeKey) })
		var listErr error
		for v, err := range c.Versions(t.Context(), "events/") {
			if listErr = err; err == nil {
				t.Errorf("%s: thấy tệp %+v trong một câu trả lời hỏng", body, v)
			}
		}
		calls := map[string]error{"Check": c.Check(t.Context())}
		if strings.HasPrefix(body, "<ListVersionsResult>") {
			calls["Versions"] = listErr
		}
		for op, err := range calls {
			if errclass.Of(err) != errclass.Bug || !strings.Contains(err.Error(), "unreadable answer") {
				t.Errorf("%s, %s: %v, muốn lỗi nhóm bug nói câu trả lời không đọc được", body, op, err)
				continue
			}
			if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), fakeKey) {
				t.Errorf("%s, %s: chữ của máy chủ lọt vào câu lỗi: %v", body, op, err)
			}
		}
	}
}

// TestError_Class: kho đang hỏng hay quá tải thì đợi được; khoá sai, thiếu quyền hay thiếu tệp thì không. Vòng
// việc nền dựa vào đây để chọn giữa "thử lại lượt sau" và "có người phải sửa". Bốn ca đầu tốn vài giây vì thư
// viện tự thử lại trước.
func TestError_Class(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		status int
		code   string
		want   errclass.Class
	}{
		{http.StatusServiceUnavailable, "SlowDown", errclass.Transient},
		{http.StatusInternalServerError, "InternalError", errclass.Transient},
		{http.StatusBadRequest, "RequestTimeout", errclass.Transient},
		{http.StatusTooManyRequests, "TooManyRequests", errclass.Transient},
		{http.StatusNotImplemented, "NotImplemented", errclass.Bug},
		{http.StatusForbidden, "AccessDenied", errclass.Bug},
		{http.StatusNotFound, "NoSuchVersion", errclass.Bug},
	} {
		t.Run(tt.code, func(t *testing.T) {
			t.Parallel()
			c := newFake(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code></Error>", tt.code)
			})
			_, err := c.Get(t.Context(), "events/a", "v1")
			e, ok := errors.AsType[*s3x.Error](err)
			if !ok || e.Status != tt.status || e.Code != tt.code {
				t.Fatalf("lỗi = %v, muốn *s3x.Error %s (HTTP %d)", err, tt.code, tt.status)
			}
			if got := errclass.Of(err); got != tt.want {
				t.Errorf("nhóm = %s, muốn %s", got, tt.want)
			}
		})
	}
}

// TestClient_TrustsOnlyCAFile: chứng chỉ của máy chủ do một CA khác ký thì không gửi gì, và lỗi là "cấu hình sai"
// chứ không phải "mạng đang yếu". Máy chủ nói HTTP trần, hay gõ nhầm sang cổng của một giao thức khác, cũng vậy. Không
// ai nghe, hay kho đóng kết nối mà không trả lời, thì là lỗi mạng.
func TestClient_TrustsOnlyCAFile(t *testing.T) {
	t.Parallel()
	refuse := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("yêu cầu đã tới máy chủ không đáng tin")
	})
	secure, plain := httptest.NewTLSServer(refuse), httptest.NewServer(refuse)
	t.Cleanup(secure.Close)
	t.Cleanup(plain.Close)
	for _, srv := range []*httptest.Server{secure, plain} {
		srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	}
	silent := testkit.NewProxy(t, secure.Listener.Addr().String())
	silent.Cut()
	other := testkit.NewPKI(t).CAFile
	for _, tt := range []struct {
		name, addr, ca string
		want           errclass.Class
		check          func(error) bool
	}{
		{"CA khác", secure.Listener.Addr().String(), other, errclass.Bug, isUnknownCA},
		{"chỉ tin CA của hệ điều hành", secure.Listener.Addr().String(), "", errclass.Bug, isUnknownCA},
		{"máy chủ không có TLS", plain.Listener.Addr().String(), other, errclass.Bug, func(error) bool { return true }},
		{"cổng của giao thức khác", greeter(t), other, errclass.Bug, func(error) bool { return true }},
		{"không ai nghe", "127.0.0.1:1", other, errclass.Transient, func(error) bool { return true }},
		{"đóng kết nối không trả lời", silent.Addr(), other, errclass.Transient, func(error) bool { return true }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := newClient(t, fakeConfig(tt.addr, tt.ca)).Check(t.Context())
			if err == nil || !tt.check(err) || errclass.Of(err) != tt.want {
				t.Errorf("Check = %v (nhóm %s), muốn nhóm %s", err, errclass.Of(err), tt.want)
			}
		})
	}
}

// greeter dựng một cổng TCP chào trước rồi đóng, như SSH hay SMTP, và trả địa chỉ của nó.
func greeter(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // mở cổng ngay, không có gì để huỷ
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return // bài đã xong
			}
			_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")
			_, _ = conn.Read(make([]byte, 4096)) // nhận lời chào TLS trước khi đóng, để không thành RST
			_ = conn.Close()
		}
	}()
	return l.Addr().String()
}

// isUnknownCA cho biết err có gốc là chứng chỉ do CA lạ ký không.
func isUnknownCA(err error) bool {
	_, ok := errors.AsType[x509.UnknownAuthorityError](err)
	return ok
}
