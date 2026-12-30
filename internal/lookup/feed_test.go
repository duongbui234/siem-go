package lookup_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/egress/egresstest"
)

// doer là một HTTP client giả: mỗi yêu cầu do chính hàm trả lời.
type doer func(*http.Request) (*http.Response, error)

// Do gọi hàm.
func (d doer) Do(r *http.Request) (*http.Response, error) { return d(r) }

// answer dựng một câu trả lời với mã status, thân body và một Location (rỗng là không có).
func answer(status int, body io.Reader, location string) *http.Response {
	header := http.Header{}
	if location != "" {
		header.Set("Location", location)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(body), ContentLength: -1}
}

// serves là một nguồn luôn trả body với mã 200.
func serves(body string) doer {
	return func(*http.Request) (*http.Response, error) {
		return answer(http.StatusOK, strings.NewReader(body), ""), nil
	}
}

// drop dựng một tệp đúng dạng DROP từ những dải đã cho, dòng cuối khai đúng số dải.
func drop(cidrs ...string) string {
	var b strings.Builder
	for i, c := range cidrs {
		fmt.Fprintf(&b, `{"cidr":%q,"sblid":"SBL%d","rir":"apnic"}`+"\n", c, i)
	}
	fmt.Fprintf(&b, `{"type":"metadata","timestamp":1798603034,"size":1,"records":%d,"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"https://www.spamhaus.org/drop/terms/"}`+"\n", len(cidrs))
	return b.String()
}

// feedAt là một khai danh sách trỏ tới address.
func feedAt(address string) lookup.Feed {
	return lookup.Feed{Name: "thu", Table: "ip_xau", URL: address, Format: "spamhaus-jsonl", Every: 24 * time.Hour}
}

// reason trả mã lý do của err, hay "" khi err không phải lỗi của một lần tải.
func reason(err error) lookup.FeedReason {
	if e, ok := errors.AsType[*lookup.FeedError](err); ok {
		return e.Reason
	}
	return ""
}

// TestShippedFeeds: hai danh sách đi kèm đọc được, cùng đổ vào một bảng, và không tải dày hơn một ngày một lần như
// trang của nguồn xin.
func TestShippedFeeds(t *testing.T) {
	t.Parallel()
	feeds, err := lookup.Feeds(content.Feeds)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range feeds {
		names = append(names, f.Name)
		if f.Table != "ip_xau" || f.Every < 24*time.Hour || !strings.HasPrefix(f.URL, "https://www.spamhaus.org/drop/") {
			t.Errorf("%s: %+v", f.Name, f)
		}
	}
	if want := []string{"spamhaus_drop", "spamhaus_dropv6"}; !slices.Equal(names, want) {
		t.Errorf("%v, muốn %v", names, want)
	}
}

// TestFeeds_Rejects: tệp khai viết sai thì cả lần đọc là lỗi, mỗi ca một lý do.
func TestFeeds_Rejects(t *testing.T) {
	t.Parallel()
	const good = `name: a
title: A
author: siem-go
license: MIT
table: ip_xau
url: https://example.com/a.json
format: spamhaus-jsonl
every: 24h
terms_url: https://example.com/terms
terms: điều khoản
attribution: A
`
	for name, tt := range map[string]struct{ old, new, want string }{
		"tên khác tên tệp": {"name: a", "name: b", "name must be"},
		"khoá lạ":          {"title: A", "titel: A", "not found"},
		"tên bảng sai":     {"table: ip_xau", "table: IP", "not a table name"},
		"dạng lạ":          {"format: spamhaus-jsonl", "format: csv", "unknown format"},
		"tải quá dày":      {"every: 24h", "every: 5m", "at least 1h"},
		"http":             {"url: https://example.com/a.json", "url: http://example.com/a.json", "https"},
		"thiếu ghi công":   {"attribution: A", `attribution: ""`, "required"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fsys := fstest.MapFS{"feeds/a.yaml": {Data: []byte(strings.Replace(good, tt.old, tt.new, 1))}}
			if _, err := lookup.Feeds(fsys); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%v, muốn nói %q", err, tt.want)
			}
		})
	}
	if feeds, err := lookup.Feeds(fstest.MapFS{"feeds/a.yaml": {Data: []byte(good)}}); err != nil || len(feeds) != 1 || feeds[0].Every != 24*time.Hour {
		t.Errorf("tệp đúng: %+v, %v", feeds, err)
	}
}

// TestFeed_Fetch: tệp đúng dạng ra các dải đã xếp và bỏ trùng, kèm giờ và dòng bản quyền của tệp. Dải /29 của IPv6 và
// dải dành cho tài liệu được nhận.
func TestFeed_Fetch(t *testing.T) {
	t.Parallel()
	body := drop("45.9.1.0/24", "1.10.16.0/20", "45.9.1.0/24", "2a14:c380::/29", "203.0.113.9")
	list, err := feedAt("https://feed.example/a.json").Fetch(t.Context(), serves(body), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("1.10.16.0/20"), netip.MustParsePrefix("45.9.1.0/24"),
		netip.MustParsePrefix("203.0.113.9/32"), netip.MustParsePrefix("2a14:c380::/29"),
	}
	if !slices.Equal(list.Ranges, want) {
		t.Errorf("%v, muốn %v", list.Ranges, want)
	}
	if !list.Stated.Equal(time.Unix(1798603034, 0)) || list.Copyright != "(c) 2026 The Spamhaus Project SLU" {
		t.Errorf("%v %q", list.Stated, list.Copyright)
	}
}

// TestFeed_Copyright: dòng bản quyền do nguồn viết được bỏ ký tự điều khiển, ký tự đảo chiều chữ, và cắt ngắn.
func TestFeed_Copyright(t *testing.T) {
	t.Parallel()
	body := `{"cidr":"45.9.1.0/24"}` + "\n" + `{"type":"metadata","records":1,"copyright":"a\u001b[31m\u202eb` + strings.Repeat("ệ", 200) + `"}`
	list, err := feedAt("https://feed.example/a.json").Fetch(t.Context(), serves(body), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(list.Copyright, "a[31mbệ") || len(list.Copyright) > 200 || !strings.HasSuffix(list.Copyright, "ệ") {
		t.Errorf("%d byte: %q", len(list.Copyright), list.Copyright)
	}
}

// TestFeed_Poisoned_T36: rỗng, mất quá nửa, 0.0.0.0/0, dải nội bộ, tệp đứt và trang lạ đều bị từ chối cả tệp, mỗi thứ
// một mã. Fetch không trả danh sách nào, nên người gọi chỉ còn cách giữ bản cũ.
func TestFeed_Poisoned_T36(t *testing.T) {
	t.Parallel()
	whole := drop("45.9.1.0/24", "45.9.2.0/24")
	cases := []struct {
		name     string
		body     string
		previous int
		want     lookup.FeedReason
	}{
		{name: "thân rỗng", body: "", want: lookup.FeedTruncated},
		{name: "không dải nào", body: drop(), want: lookup.FeedEmpty},
		{name: "mất quá nửa", body: whole, previous: 5, want: lookup.FeedShrunk},
		{name: "đúng một nửa thì nhận", body: whole, previous: 4},
		{name: "cả Internet IPv4", body: drop("45.9.1.0/24", "0.0.0.0/0"), want: lookup.FeedRangeTooWide},
		{name: "IPv4 rộng hơn /8", body: drop("46.0.0.0/7"), want: lookup.FeedRangeTooWide},
		{name: "/8 thì nhận", body: drop("45.0.0.0/8")},
		{name: "IPv6 rộng hơn /24", body: drop("2a00::/23"), want: lookup.FeedRangeTooWide},
		{name: "cả Internet IPv6", body: drop("::/0"), want: lookup.FeedBadLine},
		{name: "mạng riêng", body: drop("10.0.0.0/8"), want: lookup.FeedInternalRange},
		{name: "một máy nội bộ", body: drop("192.168.1.5"), want: lookup.FeedInternalRange},
		{name: "loopback", body: drop("127.0.0.1"), want: lookup.FeedInternalRange},
		{name: "CGNAT", body: drop("100.100.0.0/16"), want: lookup.FeedInternalRange},
		{name: "dải trùm lên mạng riêng", body: drop("192.0.0.0/8"), want: lookup.FeedInternalRange},
		{name: "IPv6 nội bộ", body: drop("fd00::/32"), want: lookup.FeedInternalRange},
		{name: "IPv4 bọc trong IPv6", body: drop("::ffff:10.0.0.0/104"), want: lookup.FeedInternalRange},
		{name: "đứt giữa dòng", body: whole[:len(whole)/3], want: lookup.FeedBadLine},
		{name: "đứt ở ranh giới dòng", body: whole[:strings.Index(whole, "\n")+1], want: lookup.FeedTruncated},
		{name: "khai nhiều hơn có", body: strings.Replace(whole, `"records":2`, `"records":3`, 1), want: lookup.FeedTruncated},
		{name: "có dòng sau dòng cuối", body: whole + `{"cidr":"45.9.3.0/24"}`, want: lookup.FeedBadLine},
		{name: "trang đăng nhập của mạng", body: "<!doctype html>\n<title>Đăng nhập</title>", want: lookup.FeedBadLine},
		{name: "dòng không có cidr", body: `{"sblid":"SBL1"}` + "\n" + whole, want: lookup.FeedBadLine},
		{name: "bit thừa sau độ dài", body: drop("45.9.1.7/24"), want: lookup.FeedBadLine},
		{name: "dòng quá dài", body: `{"cidr":"` + strings.Repeat("1", 70<<10) + `"}`, want: lookup.FeedBadLine},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			list, err := feedAt("https://feed.example/a.json").Fetch(t.Context(), serves(tt.body), "", tt.previous)
			if reason(err) != tt.want || (err == nil) != (tt.want == "") {
				t.Fatalf("%v, muốn mã %q", err, tt.want)
			}
			if err != nil && list.Ranges != nil {
				t.Errorf("bản bị từ chối mà vẫn trả %v", list.Ranges)
			}
		})
	}
}

// repeat là một thân dài vô hạn lặp lại một đoạn.
type repeat struct {
	text []byte
	at   int
}

// Read chép đoạn lặp lại vào p.
func (r *repeat) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		c := copy(p[n:], r.text[r.at:])
		n += c
		r.at = (r.at + c) % len(r.text)
	}
	return n, nil
}

// TestFeed_Ceiling_INV10: thân khai quá lớn bị bỏ trước khi đọc; thân không khai cỡ bị cắt ở trần; quá một triệu dải bị
// từ chối giữa đường, không đọc hết.
func TestFeed_Ceiling_INV10(t *testing.T) {
	t.Parallel()
	long := `{"cidr":"45.9.1.0/24","pad":"` + strings.Repeat("x", 60<<10) + `"}` + "\n"
	cases := []struct {
		name     string
		response func() *http.Response
		want     lookup.FeedReason
	}{
		{name: "Content-Length quá trần", want: lookup.FeedTooLarge, response: func() *http.Response {
			r := answer(http.StatusOK, strings.NewReader(""), "")
			r.ContentLength = lookup.MaxFeedSize + 1
			return r
		}},
		{name: "thân không có đáy", want: lookup.FeedTooLarge, response: func() *http.Response {
			return answer(http.StatusOK, &repeat{text: []byte(long)}, "")
		}},
		{name: "quá một triệu dải", want: lookup.FeedTooManyRows, response: func() *http.Response {
			return answer(http.StatusOK, &repeat{text: []byte(`{"cidr":"45.9.1.0/24"}` + "\n")}, "")
		}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := doer(func(*http.Request) (*http.Response, error) { return tt.response(), nil })
			if _, err := feedAt("https://feed.example/a.json").Fetch(t.Context(), client, "", 0); reason(err) != tt.want {
				t.Errorf("%v, muốn mã %q", err, tt.want)
			}
		})
	}
}

// TestFeed_Redirects_T37: chuyển hướng được theo nhiều nhất ba lần, mỗi lần vẫn phải là https; địa chỉ tương đối được
// hiểu theo địa chỉ đang đứng.
func TestFeed_Redirects_T37(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		to    []string // Location lần lượt; hết thì trả tệp
		asked []string
		want  lookup.FeedReason
	}{
		{name: "một lần, địa chỉ tương đối", to: []string{"/moi/b.json"}, asked: []string{"https://feed.example/a.json", "https://feed.example/moi/b.json"}},
		{name: "ba lần", to: []string{"/1", "https://cdn.example/2", "/3"}, asked: []string{"https://feed.example/a.json", "https://feed.example/1", "https://cdn.example/2", "https://cdn.example/3"}},
		{name: "bốn lần", to: []string{"/1", "/2", "/3", "/4"}, want: lookup.FeedFetch},
		{name: "hạ xuống http", to: []string{"http://feed.example/a.json"}, asked: []string{"https://feed.example/a.json"}, want: lookup.FeedFetch},
		{name: "không có Location", to: []string{""}, want: lookup.FeedFetch},
		{name: "Location không đọc được", to: []string{"https://[::1"}, want: lookup.FeedFetch},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var asked []string
			client := doer(func(r *http.Request) (*http.Response, error) {
				asked = append(asked, r.URL.String())
				if n := len(asked); n <= len(tt.to) {
					return answer(http.StatusFound, strings.NewReader(""), tt.to[n-1]), nil
				}
				return answer(http.StatusOK, strings.NewReader(drop("45.9.1.0/24")), ""), nil
			})
			_, err := feedAt("https://feed.example/a.json").Fetch(t.Context(), client, "", 0)
			if reason(err) != tt.want {
				t.Fatalf("%v, muốn mã %q", err, tt.want)
			}
			if tt.asked != nil && !slices.Equal(asked, tt.asked) {
				t.Errorf("đã xin %v, muốn %v", asked, tt.asked)
			}
		})
	}
	for _, status := range []int{http.StatusNotModified, http.StatusTooManyRequests, http.StatusInternalServerError} {
		client := doer(func(*http.Request) (*http.Response, error) {
			return answer(status, strings.NewReader(""), "/b"), nil
		})
		if _, err := feedAt("https://feed.example/a.json").Fetch(t.Context(), client, "", 0); reason(err) != lookup.FeedFetch {
			t.Errorf("mã %d: %v, muốn %q", status, err, lookup.FeedFetch)
		}
	}
}

// TestFeed_SSRF_T37: năm kiểu địa chỉ trỏ vào trong đều bị egress chặn trước khi có kết nối nào tới máy này, và câu lỗi
// không mang đường dẫn, nơi khoá của một nguồn sẽ nằm.
func TestFeed_SSRF_T37(t *testing.T) {
	t.Parallel()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var hits atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = conn.Close()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	const marker = "KHOA-CUA-NGUON"
	path := "/" + marker + "/a.json"

	rebound := egresstest.Rebinding()
	if first, err := rebound.LookupHost(t.Context(), "feed.vi-du.test"); err != nil || len(first) != 1 || first[0] != egresstest.Public {
		t.Fatalf("lần hỏi đầu: %v, %v", first, err)
	}
	// Bước đầu đi tới một nguồn công cộng (giả), nguồn đó chuyển hướng vào trong; bước sau đi qua egress thật.
	direct := egress.New(egress.Config{})
	redirecting := doer(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "feed.example" {
			return answer(http.StatusFound, strings.NewReader(""), "https://127.0.0.1:"+port+path), nil
		}
		return direct.Do(r)
	})

	cases := []struct {
		name    string
		address string
		client  lookup.Doer
	}{
		{name: "loopback", address: "https://127.0.0.1:" + port + path, client: direct},
		{name: "IPv4 riêng bọc trong IPv6", address: "https://[::ffff:10.0.0.1]:" + port + path, client: direct},
		{name: "metadata của nhà cho thuê", address: "https://169.254.169.254" + path, client: direct},
		{name: "tên đổi địa chỉ giữa hai lần hỏi", address: "https://feed.vi-du.test:" + port + path, client: egress.New(egress.Config{Resolver: rebound})},
		{name: "chuyển hướng vào trong", address: "https://feed.example" + path, client: redirecting},
	}
	for _, tt := range cases {
		_, err := feedAt(tt.address).Fetch(t.Context(), tt.client, "", 0)
		if !errors.Is(err, egress.ErrBlocked) || reason(err) != lookup.FeedFetch {
			t.Errorf("%s: %v, muốn bị chặn", tt.name, err)
		}
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Errorf("%s: câu lỗi mang đường dẫn: %v", tt.name, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("cổng nội bộ nhận %d kết nối", n)
	}
}

// TestFeed_Cancelled: ctx đã huỷ thì lỗi của lần tải giữ nguyên nguyên nhân, để việc nền biết đó là lúc tắt chứ không
// phải nguồn hỏng.
func TestFeed_Cancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := feedAt("https://feed.example/a.json").Fetch(ctx, egress.New(egress.Config{}), "", 0)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("%v, muốn context.Canceled", err)
	}
}

// FuzzFeed: byte bất kỳ không làm panic, và thứ gì được nhận thì đã xếp, không trùng, không rộng quá ngưỡng và không
// chạm mạng nội bộ.
func FuzzFeed(f *testing.F) {
	f.Add([]byte(drop("45.9.1.0/24", "2a14:c380::/29")))
	f.Add([]byte(drop("0.0.0.0/0")))
	f.Add([]byte(`{"type":"metadata","records":0}`))
	f.Add([]byte("{}\n{\"cidr\":\"::ffff:0:0/96\"}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		client := doer(func(*http.Request) (*http.Response, error) {
			return answer(http.StatusOK, bytes.NewReader(data), ""), nil
		})
		list, err := feedAt("https://feed.example/a.json").Fetch(t.Context(), client, "", 0)
		if err != nil {
			if reason(err) == "" || list.Ranges != nil {
				t.Fatalf("lỗi không mã, hay lỗi kèm danh sách: %v %v", err, list.Ranges)
			}
			return
		}
		private := netip.MustParsePrefix("10.0.0.0/8")
		for i, p := range list.Ranges {
			if p != p.Masked() || (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 24) || p.Overlaps(private) {
				t.Fatalf("dải không được phép: %v", p)
			}
			if i > 0 && (list.Ranges[i-1] == p || p.Addr().Less(list.Ranges[i-1].Addr())) {
				t.Fatalf("chưa xếp hay còn trùng: %v", list.Ranges)
			}
		}
		if len(list.Ranges) == 0 || len(list.Copyright) > 200 {
			t.Fatalf("nhận một danh sách rỗng hay dòng bản quyền quá dài: %d %d", len(list.Ranges), len(list.Copyright))
		}
	})
}
