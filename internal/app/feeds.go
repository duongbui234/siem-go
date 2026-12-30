package app

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// Tệp này nối danh sách tải (internal/lookup, LLD 12 mục 3.11.2) vào việc nền của jobs.

const (
	feedDownloadName = "feed-download"
	// feedDownloadEvery là nhịp của việc, không phải nhịp tải: mỗi danh sách tự có Every. Nhịp ngắn để một danh sách vừa
	// bật có dữ liệu sau một phút.
	feedDownloadEvery = time.Minute
	// feedTimeout là hạn của một lần gọi ra Internet, gồm cả đọc hết thân.
	feedTimeout = time.Minute
)

// feedDownloader dựng Downloader đọc và ghi qua db, gọi Internet bằng client. key nil là bản cài không có khoá bản cài:
// danh sách đòi khoá của nguồn khi đó không tải được, danh sách khác vẫn chạy.
func feedDownloader(db lookup.DB, client lookup.Doer, key *secretbox.Key, now func() time.Time, log *slog.Logger) (*lookup.Downloader, error) {
	shipped, err := shippedLookups()
	if err != nil {
		return nil, err
	}
	feeds, err := lookup.Feeds(content.Feeds)
	if err != nil {
		return nil, err
	}
	cfg := lookup.DownloaderConfig{DB: db, Feeds: feeds, Shipped: shipped, Client: client, Log: log, Now: now}
	if key != nil {
		cfg.OpenKey = func(name string, sealed []byte) (logging.Secret, error) {
			plain, err := key.Open(sealed, lookup.FeedKeyBinding(name)...)
			return logging.Secret(plain), err
		}
	}
	return lookup.NewDownloader(cfg)
}

// newFeedClient trả client mà jobs dùng để tải danh sách: không cho phép địa chỉ nội bộ nào, kể cả địa chỉ mà
// egress.allow mở cho kênh thông báo (T-37). Một danh sách công khai không có lý do gì trỏ vào mạng trong.
func newFeedClient() *egress.Client { return egress.New(egress.Config{Timeout: feedTimeout}) }

// feedDownloadJob là việc tải danh sách của vòng việc nền. Sự cố của nó là các danh sách đang bật mà việc tải đang hỏng;
// bản được nhận gần nhất của chúng vẫn ở trong bảng.
func feedDownloadJob(downloader *lookup.Downloader) lease.Job {
	return lease.Job{
		Name: feedDownloadName, Period: feedDownloadEvery, Retry: feedDownloadEvery,
		Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
			problems, err := downloader.Step(ctx, h.Tx)
			return lease.Outcome{Problems: feedIssues(problems)}, err
		},
	}
}

// feedIssues đổi các danh sách đang hỏng thành sự cố: "feed-rejected:<tên>" khi tệp bị từ chối vì nội dung,
// "feed-failed:<tên>" khi không tải được. Không gấp: phát hiện vẫn chạy trên bản đã nhận.
func feedIssues(problems []lookup.FeedProblem) []lease.Problem {
	out := make([]lease.Problem, len(problems))
	for i, p := range problems {
		if p.Rejected != "" {
			out[i] = lease.Problem{
				Key: "feed-rejected:" + p.Name,
				Text: fmt.Sprintf("danh sách tải %s: bản mới nhất bị từ chối vì %s. Bản nhận trước đó, nếu có, vẫn đang dùng; "+
					"xem trang Danh sách tải", p.Title, feedReasonText(p.Rejected)),
			}
			continue
		}
		out[i] = lease.Problem{
			Key: "feed-failed:" + p.Name,
			Text: fmt.Sprintf("danh sách tải %s: không tải được %d lần liền. Bản nhận trước đó, nếu có, vẫn đang dùng; "+
				"xem trang Danh sách tải", p.Title, p.Failures),
		}
	}
	return out
}

// feedReasonText nói bằng tiếng Việt vì sao một bản tải không được nhận, cho sự cố và trang web. Mã lạ (bản mới hơn ghi)
// hiện nguyên mã.
func feedReasonText(reason lookup.FeedReason) string {
	switch reason {
	case lookup.FeedFetch:
		return "không tải được"
	case lookup.FeedTooLarge:
		return "tệp quá lớn"
	case lookup.FeedBadLine:
		return "có dòng không đọc được"
	case lookup.FeedTruncated:
		return "tệp bị đứt giữa chừng"
	case lookup.FeedEmpty:
		return "tệp rỗng"
	case lookup.FeedTooManyRows:
		return "quá nhiều dải"
	case lookup.FeedRangeTooWide:
		return "có dải rộng bất thường"
	case lookup.FeedInternalRange:
		return "có dải thuộc mạng nội bộ"
	case lookup.FeedShrunk:
		return "mất quá nửa so với bản trước"
	}
	return string(reason)
}
