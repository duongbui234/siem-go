package normalize

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/install"
)

// Thử một tệp parser trên vài dòng mà không đụng tới Kafka hay bản cài (LLD 11 mục 3.11). Trang "Parser" dùng nó.

// TrialLine là kết quả thử một dòng: đúng một trong bốn, như Result.
type TrialLine struct {
	Event *eventv1.NormalizedEvent // nil khi parser cố ý không giữ dòng, tách nó, hay panic
	// Children là các sự kiện của một dòng được tách (split_array); khác nil thì Event là nil.
	Children []*eventv1.NormalizedEvent
	Skipped  Skip // khác rỗng khi bước drop hay sample bỏ dòng
	Panicked bool // parser panic: dòng như vậy vào topic lỗi, không vào kho
}

// Events trả mọi sự kiện mà dòng sinh ra, rỗng khi nó bị bỏ hay parser panic.
func (t TrialLine) Events() []*eventv1.NormalizedEvent {
	return Result{Event: t.Event, Children: t.Children}.Events()
}

// trialInstall là mã bản cài của bản ghi giả: Normalizer đòi mã khớp, và không gì của một lượt thử rời khỏi hàm này.
var trialInstall = uuid.UUID{0x74}

// trialSources trả lời mọi nguồn bằng một cấu hình: nguồn giả của lượt thử.
type trialSources struct{ src Source }

// Lookup thực hiện Sources.
func (s trialSources) Lookup(context.Context, string) (Source, bool, error) { return s.src, true, nil }

// Trial chạy các dòng lines qua parser biên dịch từ file, đúng như Normalizer chạy một dòng của một nguồn khai parser đó:
// che bí mật, bước mask, bóc vỏ JSON, đọc, dựng sự kiện. Dùng chính đường đó chứ không viết lại, nên thứ người dùng thấy
// trước khi bật là thứ sẽ vào kho. location là múi giờ của nguồn giả, now là giờ nhận giả.
//
// Bản ghi giả đi như đi qua HTTP, nên dòng bọc JSON của một bộ chuyển log được bóc; dòng chữ thường thì không khác gì đi
// qua syslog. Bước sample không bao giờ loại dòng ở đây (nó chọn theo mã sự kiện, mà mã giả là 0).
//
// Lỗi khi tệp không biên dịch được, kèm dòng sai của tệp. Chặn tới khi chạy xong hay ctx huỷ. Dùng đồng thời được.
func Trial(ctx context.Context, file []byte, location *time.Location, now time.Time, lines [][]byte) ([]TrialLine, error) {
	program, err := decl.Compile(file)
	if err != nil {
		return nil, err
	}
	return trial(ctx, program, "trial", location, now, lines)
}

// ErrUnknownParser báo TrialShipped được gọi với tên không phải một parser đi kèm.
var ErrUnknownParser = errors.New("unknown parser: only the parsers that ship with siem-go can be named here")

// TrialShipped chạy các dòng qua parser đi kèm tên name, như Trial, cho một nguồn mã sourceID. Mẫu dòng thô của luật
// dùng nó: parser đi kèm gồm cả hai parser header syslog viết bằng Go, là thứ Trial không nhận vì chúng không có tệp.
//
// Lỗi: ErrUnknownParser, ctx huỷ, hay lỗi dựng bản ghi giả. Dùng đồng thời được.
func TrialShipped(
	ctx context.Context, name, sourceID string, location *time.Location, now time.Time, lines [][]byte,
) ([]TrialLine, error) {
	for _, p := range builtin() {
		if p.Name() == name {
			return trial(ctx, p, sourceID, location, now, lines)
		}
	}
	return nil, ErrUnknownParser
}

// trial là thân chung của Trial và TrialShipped: một Normalizer chỉ có parser p, và mỗi dòng đóng thành một bản ghi giả
// của nguồn sourceID.
func trial(
	ctx context.Context, p parsers.Parser, sourceID string, location *time.Location, now time.Time, lines [][]byte,
) ([]TrialLine, error) {
	n := NewNormalizer(trialSources{Source{Parser: p.Name(), Location: location}}, install.NewGate(trialInstall, nil, nil))
	set := &parserSet{byName: map[string]parsers.Parser{p.Name(): p}}
	out := make([]TrialLine, len(lines))
	var id [16]byte
	for i, line := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		value, err := proto.Marshal(&ingestv1.RawRecord{
			EnvelopeVersion: 1,
			EventId:         id[:],
			SourceId:        sourceID,
			Channel:         ingestv1.Channel_CHANNEL_HTTP,
			ReceivedAt:      timestamppb.New(now),
			Payload:         line,
			InstallId:       trialInstall[:],
			SourceAuth:      ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		})
		if err != nil {
			return nil, fmt.Errorf("encode trial record: %w", err)
		}
		res, err := n.process(ctx, Record{Topic: "trial", Value: value}, set)
		if err != nil {
			return nil, fmt.Errorf("try line %d: %w", i+1, err)
		}
		out[i] = TrialLine{Event: res.Event, Children: res.Children, Skipped: res.Skipped, Panicked: res.DeadLetter != nil}
	}
	return out, nil
}
