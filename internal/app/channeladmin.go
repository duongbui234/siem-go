package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/web"
)

// Kênh thông báo của trang quản trị (LLD 09 mục 3.10). web không import notify, nên phần đổi kiểu nằm ở đây. Mọi việc
// ghi gọi đúng hàm của notify và dùng đúng tên việc, chi tiết kiểm toán mà siemctl dùng, nên hai đường không lệch nhau.

var _ web.Channels = channelAdmin{}

// channelAdmin cài web.Channels trên pool siem_api. Tài khoản đó ghi được bí mật đã khoá nhưng không đọc lại được
// (migration 00035), nên một lỗi ở trang không làm lộ được mật khẩu đang cất. Dùng đồng thời được.
type channelAdmin struct {
	db  *pgxpool.Pool
	key secretbox.Key // khoá bản cài, để khoá bí mật trước khi cất
}

// List cài web.Channels.
func (a channelAdmin) List(ctx context.Context) ([]web.Channel, error) {
	channels, err := notify.Channels(ctx, a.db)
	if err != nil {
		return nil, err
	}
	backlogs, err := notify.Backlogs(ctx, a.db)
	if err != nil {
		return nil, err
	}
	out := make([]web.Channel, len(channels))
	for i, c := range channels {
		out[i] = web.Channel{
			Name: c.Name, Kind: string(c.Kind), Target: c.Target, MinSeverity: c.MinSeverity, UrgentOnly: c.UrgentOnly,
			Enabled: c.Enabled, Red: c.Red(), LastOK: c.LastOK, Waiting: backlogs[c.ID].Waiting, Oldest: backlogs[c.ID].Oldest,
		}
		if c.LastError != nil {
			out[i].LastError = *c.LastError
		}
		if c.Kind == notify.Email {
			// Đích thư đọc không ra thì để nguyên chuỗi: trang vẫn hiện được, và người vận hành thấy nó sai.
			if t, err := notify.ParseEmailTarget(c.Target); err == nil {
				out[i].Target, out[i].Server, out[i].User, out[i].From = t.To, t.Server, t.User, t.From
			}
		}
	}
	return out, nil
}

// Messages cài web.Channels.
func (a channelAdmin) Messages(ctx context.Context, limit int) ([]web.SentMessage, error) {
	sent, err := notify.Recent(ctx, a.db, limit)
	if err != nil {
		return nil, err
	}
	out := make([]web.SentMessage, len(sent))
	for i, m := range sent {
		out[i] = web.SentMessage{
			ID: m.ID, Channel: m.Channel, Kind: m.Kind, Subject: m.Subject, Created: m.Created,
			SentAt: m.SentAt, Dropped: m.Dropped, Attempts: m.Attempts, LastError: m.LastError,
		}
	}
	return out, nil
}

// record chạy change trong một giao dịch cùng dòng kiểm toán action trên kênh name. change điền Detail khi biết.
func (a channelAdmin) record(ctx context.Context, by auth.Principal, from auth.Origin, action, name string,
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

// Add cài web.Channels.
func (a channelAdmin) Add(ctx context.Context, by auth.Principal, from auth.Origin, name, kind string, in web.ChannelForm) error {
	k := notify.Kind(kind)
	c := notify.Channel{Name: name, Kind: k, Enabled: true}
	c.MinSeverity, c.UrgentOnly = notify.Defaults(k)
	if in.MinSeverity != nil {
		c.MinSeverity = *in.MinSeverity
	}
	if in.UrgentOnly != nil {
		c.UrgentOnly = *in.UrgentOnly
	}
	target, secret, err := notify.Resolve(k, entryOf(in))
	if err != nil {
		return channelFault(k, err)
	}
	c.Target = target
	return channelFault(k, a.record(ctx, by, from, notify.ActionAdd, name, func(tx pgx.Tx, e *audit.Entry) error {
		e.Detail = notify.AddDetail(c)
		return notify.Add(ctx, tx, a.key, c, secret)
	}))
}

// Update cài web.Channels. Form sửa điền sẵn mức và "chỉ việc gấp" đang có, nên chỉ giá trị khác mới ghi vào kiểm
// toán; không đổi gì thì không ghi gì.
func (a channelAdmin) Update(ctx context.Context, by auth.Principal, from auth.Origin, name string, in web.ChannelForm) error {
	old, err := notify.Find(ctx, a.db, name)
	if err != nil {
		return channelFault("", err)
	}
	change, err := old.Change(entryOf(in))
	if err != nil {
		return channelFault(old.Kind, err)
	}
	if in.MinSeverity != nil && *in.MinSeverity != old.MinSeverity {
		change.MinSeverity = in.MinSeverity
	}
	if in.UrgentOnly != nil && *in.UrgentOnly != old.UrgentOnly {
		change.UrgentOnly = in.UrgentOnly
	}
	if change == (notify.Change{}) {
		return nil
	}
	return channelFault(old.Kind, a.apply(ctx, by, from, old, change))
}

// SetEnabled cài web.Channels. Bật một kênh đang bật (hay tắt kênh đang tắt) là không làm gì: một lần bấm lại không
// xoá số lần hỏng hay ghi thêm dòng kiểm toán.
func (a channelAdmin) SetEnabled(ctx context.Context, by auth.Principal, from auth.Origin, name string, on bool) error {
	old, err := notify.Find(ctx, a.db, name)
	if err != nil {
		return channelFault("", err)
	}
	if old.Enabled == on {
		return nil
	}
	return channelFault(old.Kind, a.apply(ctx, by, from, old, notify.Change{Enabled: &on}))
}

// apply sửa kênh old theo change cùng dòng kiểm toán.
func (a channelAdmin) apply(ctx context.Context, by auth.Principal, from auth.Origin, old notify.Channel, change notify.Change) error {
	return a.record(ctx, by, from, notify.ActionUpdate, old.Name, func(tx pgx.Tx, e *audit.Entry) error {
		debt, err := notify.Update(ctx, tx, a.key, old.Name, change)
		e.Detail = notify.ChangeDetail(old, change, debt)
		return err
	})
}

// Test cài web.Channels. Tin thử và dòng kiểm toán vào cùng một giao dịch, rồi mới chờ: jobs chỉ thấy tin sau COMMIT.
func (a channelAdmin) Test(ctx context.Context, by auth.Principal, from auth.Origin, name string, within time.Duration) (string, error) {
	var message notify.TestMessage
	err := a.record(ctx, by, from, notify.ActionTest, name, func(tx pgx.Tx, _ *audit.Entry) (err error) {
		message, err = notify.QueueTest(ctx, tx, name)
		return err
	})
	if err == nil {
		err = message.Await(ctx, a.db, within)
	}
	return testReason(err)
}

// testReason đổi kết quả của tin thử thành mã cho trang. Lỗi không phải "tin không tới" thì trả nguyên lỗi.
func testReason(err error) (string, error) {
	sent, isSend := errors.AsType[*notify.SendError](err)
	switch {
	case err == nil:
		return "", nil
	case errors.Is(err, notify.ErrChannelOff):
		return web.TestOff, nil
	case errors.Is(err, notify.ErrNotPickedUp):
		return web.TestNotPickedUp, nil
	case errors.Is(err, notify.ErrNoAnswer):
		return web.TestNoAnswer, nil
	case isSend:
		return sent.Kind, nil
	}
	return "", channelFault("", err)
}

// entryOf đổi ô của trang thành ô của notify.
func entryOf(in web.ChannelForm) notify.Entry {
	return notify.Entry{
		Target: in.Target, Server: in.Server, User: in.User, From: in.From, Secret: in.Secret, SigningKey: in.SigningKey,
	}
}

// channelFault đổi lỗi của notify thành lỗi mà trang hiểu; lỗi khác trả nguyên. kind chọn câu nhắc khi giá trị sai.
func channelFault(kind notify.Kind, err error) error {
	switch {
	case errors.Is(err, notify.ErrUnknown):
		return errors.Join(web.ErrNoChannel, err)
	case errors.Is(err, notify.ErrExists):
		return errors.Join(web.ErrChannelExists, err)
	case errors.Is(err, notify.ErrSecretNeeded):
		return errors.Join(web.ErrSecretNeeded, err)
	case errors.Is(err, notify.ErrBadChannel):
		return &web.ChannelValueError{Kind: string(kind), Err: err}
	}
	return err
}
