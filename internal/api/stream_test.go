package api_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/search"
)

// Seam: GET /v1/searches/{id}/events qua api.Handler. Đồng hồ giả của synctest thay cho việc chờ thật; bài về người đọc
// chậm chạy một http.Server thật trên mạng trong bộ nhớ.

// eventsPath là đường luồng tiến độ của câu searchID.
var eventsPath = "/v1/searches/" + searchID.String() + "/events"

// runningSearch là một câu đang chạy đã đọc read trên 100 dòng.
func runningSearch(read int64) search.Search {
	return search.Search{ID: searchID, State: search.Running, RowsRead: read, RowsTotal: 100}
}

// value đọc giá trị hiện tại của một gauge.
func value(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	var m dto.Metric
	if err := g.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}

// streamGauge dựng một Handler có luồng tiến độ và trả số đo số luồng đang mở.
func streamGauge(t *testing.T, f *fakeSearches) (http.Handler, prometheus.Gauge) {
	t.Helper()
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "streams"})
	h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
		c.Searches, c.Streams = f, g
		c.Session = func(*http.Request) (auth.Principal, error) {
			return auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true)), nil
		}
	})
	return h, g
}

// open gọi luồng bằng phiên và chạy tới khi handler trả về.
func open(ctx context.Context, h http.Handler, method string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, eventsPath, nil)
	r.Host = "localhost"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestSSE_Progress: mỗi giây một sự kiện progress, rồi một sự kiện done khi câu có kết cục, và luồng đóng.
func TestSSE_Progress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		done := search.Search{ID: searchID, State: search.Done, RowsRead: 100, RowsTotal: 100}
		f := &fakeSearches{states: []search.Search{{ID: searchID, State: search.Queued}, runningSearch(10), done}}
		h, g := streamGauge(t, f)
		start := time.Now()
		w := open(t.Context(), h, http.MethodGet)
		want := "event: progress\ndata: {\"state\":\"queued\",\"rows_read\":0,\"rows_total\":0}\n\n" +
			"event: progress\ndata: {\"state\":\"running\",\"rows_read\":10,\"rows_total\":100}\n\n" +
			"event: done\ndata: {\"state\":\"done\",\"rows_read\":100,\"rows_total\":100}\n\n"
		if diff := cmp.Diff(want, w.Body.String()); diff != "" {
			t.Errorf("luồng (-muốn +nhận):\n%s", diff)
		}
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/event-stream" || !w.Flushed {
			t.Errorf("= %d %q, đã đẩy đi: %v", w.Code, w.Header().Get("Content-Type"), w.Flushed)
		}
		if d := time.Since(start); d != 2*time.Second {
			t.Errorf("mất %s, muốn 2s", d)
		}
		if n := value(t, g); n != 0 {
			t.Errorf("còn %v luồng", n)
		}
	})
}

// TestSSE_Ends: câu chạy mãi thì luồng tự đóng sau 5 phút để lần nối lại kiểm lại phiên; tắt cổng đóng nó ngay; HEAD chỉ
// nhận header; câu không có ra 404 chứ không ra luồng rỗng.
func TestSSE_Ends(t *testing.T) {
	t.Parallel()
	t.Run("hết tuổi", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			h, g := streamGauge(t, &fakeSearches{found: runningSearch(1)})
			start := time.Now()
			w := open(t.Context(), h, http.MethodGet)
			if d, n := time.Since(start), strings.Count(w.Body.String(), "event: progress\n"); d != 5*time.Minute || n < 300 || n > 301 {
				t.Errorf("đóng sau %s với %d sự kiện, muốn 5 phút, khoảng 300", d, n)
			}
			if value(t, g) != 0 || strings.Contains(w.Body.String(), "event: done") {
				t.Error("luồng hết tuổi không được giữ chỗ hay báo done")
			}
		})
	})
	t.Run("cổng tắt", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			h, _ := streamGauge(t, &fakeSearches{found: runningSearch(1)})
			start := time.Now()
			returned := make(chan struct{})
			go func() {
				defer close(returned)
				open(t.Context(), h, http.MethodGet)
			}()
			time.Sleep(1500 * time.Millisecond)
			h.(*api.Handler).StopStreams()
			<-returned
			if d := time.Since(start); d != 1500*time.Millisecond {
				t.Errorf("đóng sau %s, muốn ngay lúc tắt", d)
			}
		})
	})
	t.Run("HEAD", func(t *testing.T) {
		t.Parallel()
		h, g := streamGauge(t, &fakeSearches{found: runningSearch(1)})
		if w := open(t.Context(), h, http.MethodHead); w.Code != http.StatusOK || w.Body.Len() != 0 || value(t, g) != 0 {
			t.Errorf("HEAD = %d %q", w.Code, w.Body)
		}
	})
	t.Run("câu không có", func(t *testing.T) {
		t.Parallel()
		h, _ := streamGauge(t, &fakeSearches{err: search.ErrNotFound})
		wantProblem(t, open(t.Context(), h, http.MethodGet), http.StatusNotFound, "not-found")
	})
}

// TestSSE_TooMany: 200 luồng cùng lúc thì luồng kế nhận 503 kèm Retry-After; một luồng đóng là có chỗ lại.
func TestSSE_TooMany(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h, g := streamGauge(t, &fakeSearches{found: runningSearch(1)})
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		for range 200 {
			wg.Go(func() { open(ctx, h, http.MethodGet) })
		}
		synctest.Wait()
		if n := value(t, g); n != 200 {
			t.Fatalf("%v luồng đang mở, muốn 200", n)
		}
		over := open(ctx, h, http.MethodGet)
		wantProblem(t, over, http.StatusServiceUnavailable, "unavailable")
		if over.Header().Get("Retry-After") == "" {
			t.Error("503 thiếu Retry-After")
		}
		cancel()
		wg.Wait()
		if w := open(ctx, h, http.MethodHead); w.Code != http.StatusOK {
			t.Errorf("sau khi các luồng đóng = %d", w.Code)
		}
	})
}

// memListener là net.Listener trong bộ nhớ: Dial đưa một đầu của net.Pipe cho server. net.Pipe không có bộ đệm, nên người
// gọi không đọc thì lần ghi của server đứng lại ngay, như một trình duyệt treo với bộ đệm TCP đã đầy.
type memListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

// Accept chờ kết nối kế.
func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close làm Accept đang chờ trả lỗi.
func (l *memListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr không được dùng tới.
func (l *memListener) Addr() net.Addr { return &net.TCPAddr{} }

// Dial trả đầu phía client của một kết nối mới.
func (l *memListener) Dial() net.Conn {
	client, server := net.Pipe()
	l.conns <- server
	return client
}

// TestSSE_SlowReader: người không đọc thì luồng bị cắt sau hạn ghi 5 giây, chỗ được trả lại và không goroutine nào ở lại
// (synctest làm bài đỏ nếu còn). Người đọc đều thì vẫn nhận sự kiện sau mốc đó, dù WriteTimeout của server đã qua.
func TestSSE_SlowReader(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		reads bool
	}{{"không đọc", false}, {"đọc đều", true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h, g := streamGauge(t, &fakeSearches{found: runningSearch(1)})
				l := &memListener{conns: make(chan net.Conn), closed: make(chan struct{})}
				// Hai hạn như của api thật (service.go).
				srv := &http.Server{
					Handler: h, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second,
					ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
				}
				served := make(chan error, 1)
				go func() { served <- srv.Serve(l) }()
				conn := l.Dial()
				if _, err := io.WriteString(conn, "GET "+eventsPath+" HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				var events int
				var mu sync.Mutex
				read := make(chan struct{})
				go func() {
					defer close(read)
					if !c.reads {
						return
					}
					for lines := bufio.NewScanner(conn); lines.Scan(); {
						if lines.Text() == "event: progress" {
							mu.Lock()
							events++
							mu.Unlock()
						}
					}
				}()

				time.Sleep(4 * time.Second)
				synctest.Wait()
				if n := value(t, g); n != 1 {
					t.Errorf("giây thứ 4: %v luồng, muốn 1", n)
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				open := value(t, g)
				if !c.reads && open != 0 {
					t.Errorf("giây thứ 6: người không đọc vẫn giữ %v luồng", open)
				}
				if c.reads {
					time.Sleep(time.Minute)
					synctest.Wait()
					mu.Lock()
					n := events
					mu.Unlock()
					if value(t, g) != 1 || n < 60 {
						t.Errorf("sau hơn một phút: %v luồng, %d sự kiện đã đọc", value(t, g), n)
					}
				}
				h.(*api.Handler).StopStreams()
				_ = conn.Close()
				<-read
				_ = srv.Close()
				if err := <-served; !errors.Is(err, http.ErrServerClosed) {
					t.Errorf("Serve: %v", err)
				}
			})
		})
	}
}

// stubWeb là phần web tối thiểu: chỉ hai cách đọc phiên, mỗi cách ghi lại lời gọi.
type stubWeb struct {
	mu    sync.Mutex
	calls []string
}

// person ghi call và trả một người trực.
func (s *stubWeb) person(call string) (auth.Principal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
	return auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true)), nil
}

// Routes không thêm đường nào.
func (s *stubWeb) Routes() []api.Route { return nil }

// Session là phiên có kéo dài.
func (s *stubWeb) Session(*http.Request) (auth.Principal, error) { return s.person("session") }

// PassiveSession là phiên không kéo dài.
func (s *stubWeb) PassiveSession(*http.Request) (auth.Principal, error) { return s.person("passive") }

// Refuse không được gọi trong bài này.
func (s *stubWeb) Refuse(http.ResponseWriter, *http.Request, auth.Principal, error) {}

// NotFound không được gọi trong bài này.
func (s *stubWeb) NotFound(http.ResponseWriter, *http.Request) {}

// MethodNotAllowed không được gọi trong bài này.
func (s *stubWeb) MethodNotAllowed(http.ResponseWriter, *http.Request, string) {}

// Check không đọc gì.
func (s *stubWeb) Check(context.Context) error { return nil }

// TestSSE_DoesNotExtendSession: trang tự nối lại luồng tiến độ không được tính là người đang dùng, nên một màn hình bỏ
// quên vẫn hết phiên; đọc câu bằng tay thì có tính.
func TestSSE_DoesNotExtendSession(t *testing.T) {
	t.Parallel()
	web := &stubWeb{}
	h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
		c.Searches, c.Web = &fakeSearches{found: search.Search{ID: searchID, State: search.Done}}, web
	})
	open(t.Context(), h, http.MethodGet)
	r := newRequest(t, http.MethodGet, "/v1/searches/"+searchID.String(), nil)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if diff := cmp.Diff([]string{"passive", "session"}, web.calls); diff != "" {
		t.Errorf("cách đọc phiên (-muốn +nhận):\n%s", diff)
	}
}
