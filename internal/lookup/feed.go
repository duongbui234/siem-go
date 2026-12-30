package lookup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Danh sách tải (LLD 12 mục 3.11.1): một tệp IP xấu do người ngoài công bố. Tệp này khai nguồn, tải và kiểm; bật tắt
// và cất bản được nhận ở feedstore.go, ghép thành bảng tra ở feedtable.go, việc nền ở feedjob.go (mục 3.11.2).
//
// Mọi byte tải về do người lạ viết. Một tệp bị sửa có thể làm mù phép phát hiện (rỗng), biến mọi kết nối thành cảnh
// báo (0.0.0.0/0, dải nội bộ) hay làm hết bộ nhớ, nên đường đọc chỉ nhận đúng dạng đã biết, có trần, và hỏng một chỗ là
// bỏ cả tệp: nửa danh sách được nhận im lặng tệ hơn danh sách của hôm qua (T-36).

// Trần của một lần tải (INV-10).
const (
	// MaxFeedSize là số byte nhiều nhất đọc từ thân một câu trả lời, tính sau khi giải nén, để một bom nén không qua.
	MaxFeedSize = 100 << 20
	// maxFeedRedirects là số chuyển hướng nhiều nhất được theo cho một lần tải.
	maxFeedRedirects = 3
	// maxFeedLine là số byte nhiều nhất của một dòng.
	maxFeedLine = 64 << 10
	// maxFeedNote là số byte nhiều nhất giữ lại của dòng bản quyền.
	maxFeedNote = 200
)

// Dải rộng nhất một danh sách được mang. Rộng hơn thì gần như chắc chắn là tệp hỏng hay bị sửa: /8 IPv4 đã là mười sáu
// triệu địa chỉ. Ngưỡng IPv6 là /24 chứ không /32 vì tệp DROP IPv6 thật có dải /29 (đo 30/12/2026).
const (
	widestFeedIPv4 = 8
	widestFeedIPv6 = 24
)

// formatSpamhaus là dạng duy nhất bản này đọc: mỗi dòng một đối tượng JSON, dòng cuối là thông tin của cả tệp.
const formatSpamhaus = "spamhaus-jsonl"

// keyHole là chỗ trong URL của một danh sách mà khoá của người vận hành được đặt vào. abuse.ch đặt khoá trong đường dẫn.
const keyHole = "{key}"

// maxFeedKey là số byte nhiều nhất của một khoá nguồn.
const maxFeedKey = 256

// feedKeyForm là dạng của một khoá nguồn: chỉ ký tự không đổi nghĩa của URL, nên đặt khoá vào đường dẫn không đổi được
// máy đích hay đường dẫn.
var feedKeyForm = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

// internalRanges là những dải không bao giờ là địa chỉ của kẻ tấn công ngoài Internet. Một dải của danh sách chạm vào
// chúng thì cảnh báo sẽ nổ trên chính mạng của người dùng. Khác danh sách của platform/egress ở chỗ không có các dải
// dành cho tài liệu (203.0.113.0/24…): chúng không trỏ tới máy nào, nên nằm trong danh sách cũng vô hại.
var internalRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // NAT của nhà mạng, và Tailscale
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/4"), // multicast
	netip.MustParsePrefix("240.0.0.0/4"), // dành riêng, gồm 255.255.255.255
	netip.MustParsePrefix("::/8"),        // ::, ::1 và các kiểu viết IPv4 trong IPv6
	netip.MustParsePrefix("100::/64"),    // hố đen
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Feed là tệp khai của một danh sách tải đi kèm (content/feeds/<tên>.yaml). Người dùng không khai được Feed nào, nên URL
// là của bản phát hành.
type Feed struct {
	Name        string        `yaml:"name"`
	Title       string        `yaml:"title"`
	Author      string        `yaml:"author"`
	License     string        `yaml:"license"` // giấy phép của tệp khai, không phải của dữ liệu
	Table       string        `yaml:"table"`   // bảng tra nhận dữ liệu
	URL         string        `yaml:"url"`
	Format      string        `yaml:"format"`
	Every       time.Duration `yaml:"every"` // khoảng cách giữa hai lần tải
	TermsURL    string        `yaml:"terms_url"`
	Terms       string        `yaml:"terms"`       // điều khoản tóm bằng lời của mình, hiện lúc bật
	Attribution string        `yaml:"attribution"` // dòng ghi công, hiện cạnh dữ liệu
}

// Feeds đọc mọi tệp feeds/*.yaml của fsys (content.Feeds), xếp theo tên. Lỗi là tệp đi kèm viết sai, tức lỗi của bản
// phát hành.
func Feeds(fsys fs.FS) ([]Feed, error) {
	files, err := fs.Glob(fsys, "feeds/*.yaml")
	if err != nil {
		return nil, fmt.Errorf("list shipped feeds: %w", err)
	}
	out := make([]Feed, 0, len(files))
	for _, file := range files {
		f, err := readFeed(fsys, file)
		if err != nil {
			return nil, fmt.Errorf("shipped feed %s: %w", file, err)
		}
		out = append(out, f)
	}
	return out, nil
}

// readFeed đọc và kiểm một tệp khai. Khoá lạ là lỗi, để một trường viết sai tên không lặng lẽ mất tác dụng.
func readFeed(fsys fs.FS, file string) (Feed, error) {
	data, err := fs.ReadFile(fsys, file)
	if err != nil {
		return Feed{}, err
	}
	var f Feed
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&f); err != nil {
		return Feed{}, err
	}
	if want := strings.TrimSuffix(path.Base(file), ".yaml"); f.Name != want || !ValidName(f.Name) {
		return Feed{}, fmt.Errorf("name must be %q", want)
	}
	switch {
	case !ValidName(f.Table):
		return Feed{}, fmt.Errorf("table %q is not a table name", f.Table)
	case f.Format != formatSpamhaus:
		return Feed{}, fmt.Errorf("unknown format %q", f.Format)
	case f.Every < time.Hour:
		return Feed{}, errors.New("every must be at least 1h: publishers block clients that ask more often")
	case !httpsAddress(f.URL) || !httpsAddress(f.TermsURL):
		return Feed{}, errors.New("url and terms_url must be https addresses")
	case strings.Count(f.URL, "{") != strings.Count(f.URL, keyHole) || strings.Count(f.URL, keyHole) > 1:
		return Feed{}, errors.New("url may hold one " + keyHole + " and no other brace")
	case f.Title == "" || f.License == "" || f.Terms == "" || f.Attribution == "":
		return Feed{}, errors.New("title, license, terms and attribution are all required")
	}
	return f, nil
}

// NeedsKey báo danh sách đòi một khoá của người vận hành mới tải được.
func (f Feed) NeedsKey() bool { return strings.Contains(f.URL, keyHole) }

// TermsDigest là dấu của điều khoản đang hiện cho người bật: ghi cạnh tên người đó, nên bản phát hành sau đổi điều
// khoản thì thấy được ai đã nhận bản nào.
func (f Feed) TermsDigest() string {
	sum := sha256.Sum256([]byte(f.TermsURL + "\n" + f.Terms))
	return hex.EncodeToString(sum[:])
}

// CheckKey kiểm một khoá người vận hành đưa vào, trước khi niêm và cất. Lỗi không chứa khoá.
func CheckKey(key logging.Secret) error {
	if k := key.Reveal(); len(k) > maxFeedKey || !feedKeyForm.MatchString(k) {
		return fmt.Errorf("a source key holds 1 to %d letters, digits, '.', '_', '~' or '-'", maxFeedKey)
	}
	return nil
}

// address trả URL sẽ tải: keyHole được thay bằng key. Thiếu khoá mà URL đòi là lỗi. Kết quả là bí mật: không log, không
// đưa vào lỗi (T-11).
func (f Feed) address(key logging.Secret) (string, error) {
	if !f.NeedsKey() {
		return f.URL, nil
	}
	if err := CheckKey(key); err != nil {
		return "", refuse(FeedFetch, "this list needs a key: %w", err)
	}
	return strings.Replace(f.URL, keyHole, key.Reveal(), 1), nil
}

// httpsAddress báo s là một địa chỉ https có tên máy.
func httpsAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// FeedReason là vì sao một lần tải không được nhận. Giá trị là một mã cố định để việc nền, sự cố và trang web nói cùng
// một thứ.
type FeedReason string

// Các lý do. FeedFetch và FeedTooLarge là chuyện của đường truyền; phần còn lại là nội dung của tệp.
const (
	FeedFetch         FeedReason = "fetch"          // không tải được: mạng, chuyển hướng, mã trạng thái
	FeedTooLarge      FeedReason = "too-large"      // thân lớn hơn MaxFeedSize
	FeedBadLine       FeedReason = "bad-line"       // có dòng không đọc được
	FeedTruncated     FeedReason = "truncated"      // thiếu dòng cuối, hay số dải khác số tệp tự khai
	FeedEmpty         FeedReason = "empty"          // không dải nào
	FeedTooManyRows   FeedReason = "too-many-rows"  // quá MaxRows
	FeedRangeTooWide  FeedReason = "range-too-wide" // dải rộng hơn ngưỡng
	FeedInternalRange FeedReason = "internal-range" // dải chạm vào mạng nội bộ
	FeedShrunk        FeedReason = "shrunk"         // còn dưới một nửa bản trước
)

// FeedError là lỗi của một lần tải: mã lý do và chi tiết cho người vận hành. Chi tiết không bao giờ mang URL (khoá của
// một nguồn có thể nằm trong đường dẫn, T-11) hay chữ lấy từ tệp tải về.
type FeedError struct {
	Reason FeedReason
	err    error
}

// Error trả câu lỗi kèm mã lý do.
func (e *FeedError) Error() string { return fmt.Sprintf("feed refused (%s): %v", e.Reason, e.err) }

// Unwrap cho errors.Is tới được lỗi gốc, như egress.ErrBlocked hay context.Canceled.
func (e *FeedError) Unwrap() error { return e.err }

// refuse dựng một FeedError; format và args như fmt.Errorf, kể cả %w.
func refuse(reason FeedReason, format string, args ...any) error {
	return &FeedError{Reason: reason, err: fmt.Errorf(format, args...)}
}

// FeedList là nội dung một lần tải đã qua mọi phép kiểm.
type FeedList struct {
	Ranges    []netip.Prefix // đã xếp, không trùng; địa chỉ đơn là dải dài hết cỡ
	Stated    time.Time      // giờ tệp tự ghi; điều khoản đòi nó đi cùng dữ liệu
	Copyright string         // dòng bản quyền của tệp, đã bỏ ký tự điều khiển và cắt ngắn
}

// Doer là phần của một HTTP client mà Fetch cần. Bản chạy thật truyền *egress.Client, không bao giờ http.Client: phép
// chặn địa chỉ nội bộ và việc không tự theo chuyển hướng nằm ở đó (T-37).
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Fetch tải một lần danh sách f qua client và kiểm nó. key là khoá của nguồn, rỗng khi f không đòi (NeedsKey).
// previous là số dải của bản được nhận gần nhất, 0 khi chưa có bản nào. Trả danh sách dùng được, hay một *FeedError và
// không có gì: người gọi giữ bản cũ. Lỗi không chứa URL, nên không chứa khoá.
//
// Hạn của cả lần tải là hạn của client và của ctx. Hàm chặn tới khi đọc xong; dùng đồng thời được.
func (f Feed) Fetch(ctx context.Context, client Doer, key logging.Secret, previous int) (FeedList, error) {
	address, err := f.address(key)
	if err != nil {
		return FeedList{}, err
	}
	body, err := download(ctx, client, address)
	if err != nil {
		return FeedList{}, err
	}
	defer func() { _ = body.Close() }()
	list, err := parseSpamhaus(&capped{r: body, left: MaxFeedSize})
	if err == nil {
		err = list.check(previous)
	}
	// Bản bị từ chối không được trả ra cùng lỗi: người gọi quên xét lỗi thì không có gì để dùng nhầm.
	if err != nil {
		return FeedList{}, err
	}
	return list, nil
}

// download xin address và trả thân của câu trả lời 200, sau khi tự theo nhiều nhất maxFeedRedirects chuyển hướng. Tự theo
// thay vì để client làm, để mỗi bước vẫn phải là https và đi qua phép chặn của client như bước đầu.
func download(ctx context.Context, client Doer, address string) (io.ReadCloser, error) {
	at, err := url.Parse(address)
	if err != nil {
		// Lỗi của url.Parse chép cả chuỗi vào câu, nên không bọc nó.
		return nil, refuse(FeedFetch, "the address of the feed cannot be read")
	}
	for range maxFeedRedirects + 1 {
		if at.Scheme != "https" {
			return nil, refuse(FeedFetch, "only https is allowed")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), http.NoBody)
		if err != nil {
			return nil, refuse(FeedFetch, "the address of the feed cannot be used")
		}
		req.Header.Set("User-Agent", "siem-go")
		resp, err := client.Do(req)
		if err != nil {
			return nil, refuse(FeedFetch, "%w", err)
		}
		if resp.StatusCode == http.StatusOK {
			if resp.ContentLength > MaxFeedSize {
				_ = resp.Body.Close()
				return nil, refuse(FeedTooLarge, "the file is larger than %d bytes", MaxFeedSize)
			}
			return resp.Body, nil
		}
		location := resp.Header.Get("Location")
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		default:
			return nil, refuse(FeedFetch, "unexpected status %d", resp.StatusCode)
		}
		next, err := url.Parse(location)
		if err != nil || location == "" {
			return nil, refuse(FeedFetch, "status %d without a usable Location", resp.StatusCode)
		}
		at = at.ResolveReference(next)
	}
	return nil, refuse(FeedFetch, "more than %d redirects", maxFeedRedirects)
}

// errOversize là lỗi capped trả khi thân vượt trần; parseSpamhaus đổi nó thành FeedTooLarge.
var errOversize = errors.New("the file is too large")

// capped đọc nhiều nhất left byte từ r, rồi trả errOversize nếu r còn nữa. Khác io.LimitReader ở chỗ đó: cắt êm thì một
// tệp quá lớn trông như một tệp bị đứt.
type capped struct {
	r    io.Reader
	left int64
}

// Read đọc như r, trong phần còn lại của trần.
func (c *capped) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, errOversize
	}
	// Xin dư một byte để phân biệt "vừa đủ trần" với "quá trần".
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return 0, errOversize
	}
	return n, err
}

// spamhausLine là một dòng của tệp DROP: hoặc một dải (cidr), hoặc thông tin của cả tệp (type "metadata").
type spamhausLine struct {
	CIDR      string `json:"cidr"`
	Type      string `json:"type"`
	Records   int    `json:"records"`
	Timestamp int64  `json:"timestamp"`
	Copyright string `json:"copyright"`
}

// parseSpamhaus đọc tệp dạng spamhaus-jsonl. Khoá lạ trong một dòng được bỏ qua, vì nguồn thêm trường không làm dữ liệu
// sai; thứ gì khác đi là bỏ cả tệp. Dòng cuối là bằng chứng tệp không bị đứt: nó phải có, đứng cuối, và khai đúng số
// dải.
func parseSpamhaus(r io.Reader) (FeedList, error) {
	var (
		list FeedList
		meta *spamhausLine
		rows int
	)
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 4096), maxFeedLine)
	for number := 1; lines.Scan(); number++ {
		text := bytes.TrimSpace(lines.Bytes())
		if len(text) == 0 {
			continue
		}
		var line spamhausLine
		if err := json.Unmarshal(text, &line); err != nil {
			// Đọc hỏng giữa chừng thì Scanner vẫn đưa ra nửa dòng cuối trước khi dừng. Lỗi thật là lỗi đọc, xét ở dưới.
			if lines.Err() != nil {
				break
			}
			return FeedList{}, refuse(FeedBadLine, "line %d is not a JSON object", number)
		}
		switch {
		case meta != nil:
			return FeedList{}, refuse(FeedBadLine, "line %d comes after the metadata line", number)
		case line.Type == "metadata":
			meta = &line
			continue
		}
		// parsePrefix cũng từ chối bit thừa sau độ dài dải và dải IPv6 trùm cả khối IPv4, như với tệp nạp tay.
		prefix, err := parsePrefix(line.CIDR)
		if err != nil {
			return FeedList{}, refuse(FeedBadLine, "line %d: %w", number, err)
		}
		if rows++; rows > MaxRows {
			return FeedList{}, refuse(FeedTooManyRows, "more than %d ranges", MaxRows)
		}
		list.Ranges = append(list.Ranges, prefix)
	}
	switch err := lines.Err(); {
	case errors.Is(err, errOversize):
		return FeedList{}, refuse(FeedTooLarge, "the file is larger than %d bytes", MaxFeedSize)
	case errors.Is(err, bufio.ErrTooLong):
		return FeedList{}, refuse(FeedBadLine, "a line is longer than %d bytes", maxFeedLine)
	case err != nil:
		return FeedList{}, refuse(FeedFetch, "read the file: %w", err)
	case meta == nil:
		return FeedList{}, refuse(FeedTruncated, "the metadata line at the end is missing")
	case meta.Records != rows:
		return FeedList{}, refuse(FeedTruncated, "the file says it holds %d ranges and holds %d", meta.Records, rows)
	case rows == 0:
		return FeedList{}, refuse(FeedEmpty, "the file holds no range")
	}
	slices.SortFunc(list.Ranges, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	list.Ranges = slices.Compact(list.Ranges)
	list.Stated = time.Unix(meta.Timestamp, 0).UTC()
	list.Copyright = plainNote(meta.Copyright)
	return list, nil
}

// plainNote bỏ ký tự điều khiển và ký tự giấu mặt của một dòng chữ do nguồn viết, rồi cắt còn maxFeedNote byte ở ranh
// giới ký tự. Dòng này được hiện trên trang web.
func plainNote(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	for len(s) > maxFeedNote {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// check áp các phép kiểm nội dung của T-36 lên danh sách đã đọc. previous là số dải của bản được nhận gần nhất.
//
// "Mất quá nửa" bắt một tệp bị rút ruột mà vẫn đúng dạng. Cái giá: nguồn thật sự bỏ hơn nửa danh sách thì phải có người
// xác nhận, và chỗ để xác nhận chưa có (mục 3.11.2).
func (l FeedList) check(previous int) error {
	for _, p := range l.Ranges {
		widest := widestFeedIPv6
		if p.Addr().Is4() {
			widest = widestFeedIPv4
		}
		if p.Bits() < widest {
			return refuse(FeedRangeTooWide, "%s is wider than /%d", p, widest)
		}
		if slices.ContainsFunc(internalRanges, p.Overlaps) {
			return refuse(FeedInternalRange, "%s covers addresses that are never on the Internet", p)
		}
	}
	if len(l.Ranges)*2 < previous {
		return refuse(FeedShrunk, "%d ranges, less than half of the %d accepted last time", len(l.Ranges), previous)
	}
	return nil
}
