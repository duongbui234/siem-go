package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/gate"
	"github.com/duongbui234/siem-go/internal/source"
)

// Kho nguồn của api (LLD 09 mục 3.10). api không import source (F-01), nên phần đổi kiểu nằm ở đây. Mọi việc ghi gọi đúng
// hàm của source.Store và dùng đúng tên việc, chi tiết kiểm toán mà siemctl dùng, nên hai đường không lệch nhau được.

// statsDays là số ngày mà số lô trên trang nguồn cộng lại.
const statsDays = 7

// undeclaredWithin là quãng một địa chỉ lạ còn được coi là "đang gửi". Thiết bị gửi log thì gửi liên tục; bảy ngày đủ để
// người vận hành thấy cả thiết bị chỉ lên tiếng trong tuần.
const undeclaredWithin = 7 * 24 * time.Hour

var _ api.SourceStore = sourceAdmin{}

// sourceAdmin cài api.SourceStore trên pool siem_api. Dùng đồng thời được.
type sourceAdmin struct{ db *pgxpool.Pool }

// store trả source.Store trên db với mọi parser của binary, như siemctl. db là pool hay giao dịch kiểm toán đang mở.
func (a sourceAdmin) store(db source.DB) *source.Store {
	return source.NewStore(db, normalize.ParserNames())
}

// Options cài api.SourceStore.
func (a sourceAdmin) Options(ctx context.Context) (api.SourceOptions, error) {
	declared, err := a.store(a.db).Retention(ctx)
	if err != nil {
		return api.SourceOptions{}, err
	}
	classes := make(map[int]int, len(declared))
	for class, d := range declared {
		classes[class] = d.Days
	}
	// Parser người dùng cũng phải có trong ô chọn: thiếu thì form sửa của một nguồn đang dùng nó đổi parser mà không ai hay.
	parsers := normalize.ParserNames()
	added, err := content.NewParserStore(a.db, parsers, gate.Check).List(ctx)
	if err != nil {
		return api.SourceOptions{}, err
	}
	for _, p := range added {
		if !slices.Contains(parsers, p.Name) {
			parsers = append(parsers, p.Name)
		}
	}
	return api.SourceOptions{
		Parsers: parsers, Classes: classes, DefaultSilentAfter: source.DefaultSilentAfter,
		DefaultMaxBytesPerSecond: source.DefaultMaxBytesPerSecond,
	}, nil
}

// Sources cài api.SourceStore. Vài câu đọc rời nhau, không chung giao dịch: trang chỉ hiển thị, lệch nhau một nhịp thì
// lần tải sau đúng.
func (a sourceAdmin) Sources(ctx context.Context) ([]api.SourceRecord, error) {
	store := a.store(a.db)
	sources, err := store.Sources(ctx)
	if err != nil {
		return nil, err
	}
	identities := map[string][]api.SourceIdentity{}
	for _, kind := range []source.Kind{source.KindToken, source.KindCert} {
		ids, err := store.Identities(ctx, kind)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			info := api.SourceIdentity{Kind: string(id.Kind), ID: source.ShortID(id.Sum), CreatedAt: id.CreatedAt.UTC()}
			if !id.RevokedAt.IsZero() {
				info.RevokedAt = new(id.RevokedAt.UTC())
			}
			identities[id.SourceID] = append(identities[id.SourceID], info)
		}
	}
	declared := make([]monitor.Source, len(sources))
	for i, s := range sources {
		declared[i] = monitor.Source{ID: s.ID}
	}
	// Cùng câu mà `siemctl source health` đọc: giờ log cuối mà jobs ghi mỗi phút.
	seen, err := monitor.ReadSources(ctx, a.db, declared)
	if err != nil {
		return nil, err
	}
	formats, err := monitor.ReadFormats(ctx, a.db)
	if err != nil {
		return nil, err
	}
	batches, err := store.Batches(ctx, statsDays)
	if err != nil {
		return nil, err
	}
	skips, err := store.Skips(ctx, statsDays)
	if err != nil {
		return nil, err
	}
	hits, err := store.QuotaHitsDay(ctx)
	if err != nil {
		return nil, err
	}
	declaredRanges, err := store.Addresses(ctx)
	if err != nil {
		return nil, err
	}
	addresses := map[string][]api.SourceAddress{}
	for _, d := range declaredRanges {
		addresses[d.SourceID] = append(addresses[d.SourceID],
			api.SourceAddress{Channel: string(d.Channel), CIDR: d.CIDR.String(), CreatedAt: d.CreatedAt.UTC()})
	}
	out := make([]api.SourceRecord, len(sources))
	for i, s := range sources {
		out[i] = api.SourceRecord{
			SourceSettings: settingsOf(s), CreatedAt: s.CreatedAt, Identities: identities[s.ID], LastSeen: seen[i].Last,
			Batches: batches[s.ID].Batches, Unnamed: batches[s.ID].Unnamed, Addresses: addresses[s.ID],
			Dropped: skips[s.ID].Dropped, Sampled: skips[s.ID].Sampled, Format: formats[s.ID].Label, FormatBad: formats[s.ID].Bad,
			QuotaHits: hits[s.ID].Hits, QuotaDropped: hits[s.ID].Dropped,
		}
	}
	return out, nil
}

// settingsOf đổi một nguồn của kho thành phần người dùng đặt được.
func settingsOf(s source.Source) api.SourceSettings {
	out := api.SourceSettings{
		ID: s.ID, Parser: s.Parser, Timezone: s.Timezone, StorageClass: s.StorageClass, NoMask: s.NoMask, MaxBytesPerSecond: s.ByteLimit(),
	}
	if s.SilentAfter != nil {
		out.SilentAfter = *s.SilentAfter
	}
	return out
}

// silence đổi ngưỡng của api (0 là không canh) thành con trỏ của kho (nil là không canh).
func silence(d time.Duration) *time.Duration {
	if d == 0 {
		return nil
	}
	return &d
}

// record chạy change trong một giao dịch cùng dòng kiểm toán action mang tên by. change điền Object và Detail khi biết,
// trả audit.ErrNoChange khi không đổi gì.
func (a sourceAdmin) record(ctx context.Context, by api.Caller, action, object string,
	change func(store *source.Store, e *audit.Entry) error,
) error {
	return sourceFault(audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		e := audit.Entry{
			Actor: by.Actor, Action: action, Object: object, Result: audit.OK, ClientIP: by.ClientIP, RequestID: by.RequestID,
		}
		err := change(a.store(tx), &e)
		return e, err
	}))
}

// Create cài api.SourceStore.
func (a sourceAdmin) Create(ctx context.Context, by api.Caller, in api.SourceSettings) error {
	src := source.Source{
		ID: in.ID, Parser: in.Parser, Timezone: in.Timezone, StorageClass: in.StorageClass, SilentAfter: silence(in.SilentAfter),
		NoMask: in.NoMask, MaxBytesPerSecond: in.MaxBytesPerSecond,
	}
	return a.record(ctx, by, source.ActionCreate, in.ID, func(store *source.Store, e *audit.Entry) error {
		e.Detail = source.CreateDetail(src)
		return store.CreateSource(ctx, src)
	})
}

// Update cài api.SourceStore: chỉ trường người dùng đổi so với form họ đã mở mới được ghi.
func (a sourceAdmin) Update(ctx context.Context, by api.Caller, was, in api.SourceSettings) error {
	if in.ID == source.Smoke {
		return reservedSource()
	}
	var c source.Change
	if in.Parser != was.Parser {
		c.Parser = &in.Parser
	}
	if in.Timezone != was.Timezone {
		c.Timezone = &in.Timezone
	}
	if in.StorageClass != was.StorageClass {
		c.StorageClass = &in.StorageClass
	}
	if in.NoMask != was.NoMask {
		c.Mask = new(!in.NoMask)
	}
	if in.SilentAfter != was.SilentAfter {
		c.SilentAfter = new(silence(in.SilentAfter))
	}
	if in.MaxBytesPerSecond != was.MaxBytesPerSecond {
		c.MaxBytesPerSecond = &in.MaxBytesPerSecond
	}
	if c == (source.Change{}) {
		return nil
	}
	return a.record(ctx, by, source.ActionUpdate, in.ID, func(store *source.Store, e *audit.Entry) error {
		e.Detail = source.ChangeDetail(c)
		err := store.UpdateSource(ctx, in.ID, c)
		if errors.Is(err, source.ErrUnchanged) {
			return audit.ErrNoChange
		}
		return err
	})
}

// CreateToken cài api.SourceStore. Đếm SAU khi thêm: AddIdentity đã khoá dòng phiên bản tới lúc COMMIT, nên hai lần gửi
// cùng một form xếp hàng, và lần sau thấy số đã tăng.
func (a sourceAdmin) CreateToken(ctx context.Context, by api.Caller, sourceID string, have int) (string, string, error) {
	if sourceID == source.Smoke {
		return "", "", reservedSource()
	}
	token := source.NewToken()
	sum := source.Sum([]byte(token))
	err := a.record(ctx, by, source.ActionTokenCreate, source.ShortID(sum), func(store *source.Store, e *audit.Entry) error {
		e.Detail = source.TokenDetail(sourceID)
		if err := store.AddIdentity(ctx, source.KindToken, sum, sourceID); err != nil {
			return err
		}
		n, err := store.CountIdentities(ctx, sourceID)
		if err == nil && n != have+1 {
			err = api.ErrSourceStale
		}
		return err
	})
	if err != nil && !errors.Is(err, source.ErrCommitUnknown) {
		return "", "", err
	}
	return token, source.ShortID(sum), err
}

// RevokeToken cài api.SourceStore. Token của nguồn khác là "không có": đường dẫn nói nguồn nào thì chỉ đụng nguồn đó.
func (a sourceAdmin) RevokeToken(ctx context.Context, by api.Caller, sourceID, short string) error {
	return a.record(ctx, by, source.ActionTokenRevoke, short, func(store *source.Store, e *audit.Entry) error {
		found, now, err := store.Revoke(ctx, source.KindToken, short)
		switch {
		case err != nil:
			return err
		case found.SourceID != sourceID:
			return api.ErrNoIdentity
		case !now:
			return audit.ErrNoChange
		}
		e.Object, e.Detail = source.ShortID(found.Sum), source.RevokeDetail(found)
		return nil
	})
}

// AddAddress cài api.SourceStore: cùng phép đọc địa chỉ (source.ParseCIDR), cùng hàm ghi và cùng dòng kiểm toán như
// `siemctl source address add`.
func (a sourceAdmin) AddAddress(ctx context.Context, by api.Caller, sourceID, channel, cidr string) error {
	if sourceID == source.Smoke {
		return reservedSource()
	}
	prefix, err := source.ParseCIDR(cidr)
	if err != nil {
		// Câu của ParseCIDR nói được cho người gõ, kể cả gợi ý dải đúng.
		return &api.SourceError{Field: "cidr", Msg: err.Error()}
	}
	ch := source.Channel(channel)
	return a.record(ctx, by, source.ActionAddressAdd, sourceID, func(store *source.Store, e *audit.Entry) error {
		e.Detail = source.AddressDetail(sourceID, ch, prefix)
		err := store.AddAddress(ctx, ch, prefix, sourceID)
		if errors.Is(err, source.ErrExists) {
			return api.ErrAddressExists
		}
		return err
	})
}

// RemoveAddress cài api.SourceStore. Dải của nguồn khác là "không có": đường dẫn nói nguồn nào thì chỉ đụng nguồn đó.
func (a sourceAdmin) RemoveAddress(ctx context.Context, by api.Caller, sourceID, channel, cidr string) error {
	prefix, err := source.ParseCIDR(cidr)
	if err != nil {
		return api.ErrNoAddress
	}
	ch := source.Channel(channel)
	return a.record(ctx, by, source.ActionAddressRemove, sourceID, func(store *source.Store, e *audit.Entry) error {
		e.Detail = source.AddressDetail(sourceID, ch, prefix)
		err := store.RemoveAddress(ctx, ch, prefix, sourceID)
		if errors.Is(err, source.ErrNotFound) {
			return api.ErrNoAddress
		}
		return err
	})
}

// Undeclared cài api.SourceStore.
func (a sourceAdmin) Undeclared(ctx context.Context) ([]api.UndeclaredSender, error) {
	senders, err := a.store(a.db).Undeclared(ctx, undeclaredWithin)
	if err != nil {
		return nil, err
	}
	out := make([]api.UndeclaredSender, len(senders))
	for i, s := range senders {
		out[i] = api.UndeclaredSender{
			Channel: string(s.Channel), Address: s.Address.String(), LastSeen: s.LastSeen.UTC(), Dropped: s.Dropped,
		}
	}
	return out, nil
}

// WeakSources cài api.SourceStore.
func (a sourceAdmin) WeakSources(ctx context.Context) ([]string, error) {
	addresses, err := a.store(a.db).Addresses(ctx) // xếp theo nguồn, nên nguồn trùng đứng cạnh nhau
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range addresses {
		if len(out) == 0 || out[len(out)-1] != d.SourceID {
			out = append(out, d.SourceID)
		}
	}
	return out, nil
}

// reservedSource là lời từ chối sửa nguồn thử của chính siem-go.
func reservedSource() error {
	return &api.SourceError{Field: "id", Msg: "this source belongs to siem-go's own test events and is managed by siemctl"}
}

// sourceFault đổi lỗi canh gác của source thành lỗi mà api hiểu. Lỗi khác, kể cả commit không rõ, giữ nguyên.
func sourceFault(err error) error {
	for _, f := range []struct{ from, to error }{
		{source.ErrExists, api.ErrSourceExists},
		{source.ErrUnknownSource, api.ErrNoSource},
		{source.ErrNotFound, api.ErrNoIdentity},
		{source.ErrBadID, api.ErrNoIdentity},
		{source.ErrTooMany, api.ErrSourceLimit},
		{source.ErrBadName, &api.SourceError{
			Field: "id", Msg: "want 2 to 32 characters of a-z, 0-9 and -, starting with a letter; audit, findings and smoke are reserved",
		}},
		{source.ErrUnknownParser, &api.SourceError{Field: "parser", Msg: "this binary has no such parser"}},
		{source.ErrBadTimezone, &api.SourceError{Field: "timezone", Msg: "want an IANA name such as Asia/Ho_Chi_Minh"}},
		{source.ErrUnknownClass, &api.SourceError{Field: "storage_class", Msg: "this storage class is not declared"}},
		{source.ErrBadSilence, &api.SourceError{Field: "silent_after", Msg: "want at least 2m, or none to stop watching"}},
		{source.ErrBadLimit, &api.SourceError{
			Field: "max_bytes_per_second",
			Msg:   fmt.Sprintf("want %d to %d bytes per second", source.MinBytesPerSecond, source.MaxBytesPerSecond),
		}},
		{source.ErrBadChannel, &api.SourceError{Field: "channel", Msg: "want syslog_tcp or syslog_udp"}},
		{source.ErrAmbiguous, &api.SourceError{Field: "token", Msg: "several tokens start with this id; use siemctl token revoke"}},
	} {
		if errors.Is(err, f.from) {
			return f.to
		}
	}
	return err
}
