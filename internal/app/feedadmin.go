package app

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/web"
)

// Danh sách tải của trang quản trị (LLD 12 mục 3.11.2, ADR-0056). web không import lookup, nên phần đổi kiểu nằm ở đây.
// Mọi việc ghi dùng đúng hàm và đúng tên việc kiểm toán mà siemctl dùng.

var _ web.Feeds = feedAdmin{}

// feedAdmin cài web.Feeds trên pool siem_api. Tài khoản đó ghi được khoá đã niêm nhưng không đọc lại được, và không ghi
// được bản tải (migration 00055). Dùng đồng thời được.
type feedAdmin struct {
	db    *pgxpool.Pool
	key   secretbox.Key // khoá bản cài, để niêm khoá của nguồn
	feeds []lookup.Feed
}

// newFeedAdmin dựng feedAdmin với các danh sách đi kèm. Lỗi là tệp đi kèm viết sai.
func newFeedAdmin(db *pgxpool.Pool, key secretbox.Key) (feedAdmin, error) {
	feeds, err := lookup.Feeds(content.Feeds)
	if err != nil {
		return feedAdmin{}, err
	}
	return feedAdmin{db: db, key: key, feeds: feeds}, nil
}

// feed trả danh sách đi kèm tên name, hay web.ErrNoFeed.
func (a feedAdmin) feed(name string) (lookup.Feed, error) {
	i := slices.IndexFunc(a.feeds, func(f lookup.Feed) bool { return f.Name == name })
	if i < 0 {
		return lookup.Feed{}, web.ErrNoFeed
	}
	return a.feeds[i], nil
}

// List cài web.Feeds.
func (a feedAdmin) List(ctx context.Context) ([]web.Feed, error) {
	states, err := lookup.NewStore(a.db, nil).FeedStates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]web.Feed, len(a.feeds))
	for i, f := range a.feeds {
		s := states[f.Name]
		row := web.Feed{
			Name: f.Name, Title: f.Title, Table: f.Table, Terms: f.Terms, TermsURL: f.TermsURL, Attribution: f.Attribution,
			NeedsKey: f.NeedsKey(), HasKey: s.HasKey, Enabled: s.Enabled, AcceptedBy: s.AcceptedBy, AcceptedAt: s.AcceptedAt,
			TermsChanged: s.Enabled && s.AcceptedTerms != f.TermsDigest(),
			ReceivedAt:   s.ReceivedAt, Stated: s.Stated, Copyright: s.Copyright, Ranges: s.Ranges,
		}
		switch {
		case s.Rejected != "":
			row.Problem = "bản mới nhất bị từ chối vì " + feedReasonText(s.Rejected)
		case s.Failures > 0:
			row.Problem = "lần tải gần nhất không được"
		}
		out[i] = row
	}
	return out, nil
}

// record chạy change trong một giao dịch cùng dòng kiểm toán action trên danh sách name. change điền Detail khi biết.
func (a feedAdmin) record(ctx context.Context, by auth.Principal, from auth.Origin, action, name string,
	change func(tx pgx.Tx, e *audit.Entry) error,
) error {
	return audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		e := audit.Entry{
			Actor: by.Actor, Action: action, Object: name, Result: audit.OK, ClientIP: from.ClientIP, RequestID: from.RequestID,
		}
		err := change(tx, &e)
		return e, err
	})
}

// Enable cài web.Feeds: bật, và khi alert thì chuyển luật đang "chỉ ghi nhận" dùng bảng của danh sách sang cảnh báo, mỗi
// luật một dòng rule.mode như khi đổi ở trang luật. Tất cả trong một giao dịch.
func (a feedAdmin) Enable(ctx context.Context, by auth.Principal, from auth.Origin, name string, alert bool) error {
	f, err := a.feed(name)
	if err != nil {
		return err
	}
	return a.record(ctx, by, from, lookup.ActionFeedEnable, name, func(tx pgx.Tx, e *audit.Entry) error {
		if err := lookup.NewStore(tx, nil).EnableFeed(ctx, name, by.Actor, f.TermsDigest()); err != nil {
			return err
		}
		e.Detail = map[string]any{"terms": f.TermsDigest(), "alert": alert}
		if !alert {
			return nil
		}
		switched, _, err := detect.SwitchToAlert(ctx, tx, f.Table, by.Actor)
		if err != nil {
			return err
		}
		for _, s := range switched {
			if err := audit.Append(ctx, tx, audit.Entry{
				Actor: by.Actor, Action: api.ActionRuleMode, Object: s.RuleID, Result: audit.OK,
				ClientIP: from.ClientIP, RequestID: from.RequestID,
				Detail: map[string]any{
					"from": s.Switch.Change.From, "to": s.Switch.Change.To, "mode_from": s.Switch.From, "mode_to": detect.ModeAlert,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Disable cài web.Feeds. Tắt một danh sách đang tắt không ghi gì.
func (a feedAdmin) Disable(ctx context.Context, by auth.Principal, from auth.Origin, name string) error {
	if _, err := a.feed(name); err != nil {
		return err
	}
	return a.record(ctx, by, from, lookup.ActionFeedDisable, name, func(tx pgx.Tx, _ *audit.Entry) error {
		changed, err := lookup.NewStore(tx, nil).DisableFeed(ctx, name)
		if err == nil && !changed {
			return audit.ErrNoChange
		}
		return err
	})
}

// SetKey cài web.Feeds. Khoá được niêm trước khi rời hàm này; không vào log hay kiểm toán (T-11).
func (a feedAdmin) SetKey(ctx context.Context, by auth.Principal, from auth.Origin, name string, key logging.Secret) error {
	f, err := a.feed(name)
	if err != nil {
		return err
	}
	if !f.NeedsKey() {
		return web.ErrFeedKey
	}
	if err := lookup.CheckKey(key); err != nil {
		return errors.Join(web.ErrFeedKey, err)
	}
	sealed := a.key.Seal([]byte(key.Reveal()), lookup.FeedKeyBinding(name)...)
	return a.record(ctx, by, from, lookup.ActionFeedKey, name, func(tx pgx.Tx, _ *audit.Entry) error {
		return lookup.NewStore(tx, nil).SetFeedKey(ctx, name, sealed)
	})
}
