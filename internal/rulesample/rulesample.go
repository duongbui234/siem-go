// Package rulesample chạy mẫu của luật qua đúng đường mà sản phẩm đi (LLD 11c mục 3.7): dòng thô qua parser đi kèm, phép
// dựng sự kiện của normalizer, rồi dạng dòng mà kho đưa lên; bảng tra của mẫu (ADR-0060) qua đúng bộ đọc CSV và phép tra
// của bảng thật. Gói detect không được biết normalizer hay lookup, nên siemctl và app đưa Runner() vào.
//
// Gói đứng trên normalize, match, audit, lookup và detect; không gói nào trong đó import nó.
package rulesample

import (
	"context"
	"errors"
	"fmt"
	"time"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/query"
)

// AuditParser là tên viết ở khoá parser của một mẫu là dòng của bản sao nhật ký kiểm toán. Sự kiện kiểm toán không đi qua
// parser nào của normalizer, mà do normalize.BuildAudit dựng từ dòng trong bảng.
const AuditParser = "siem-go-audit"

// sampleSource là mã nguồn của sự kiện khi mẫu không khai source_id.
const sampleSource = "sample"

// sampleNow là "giờ nhận" của mọi mẫu: cố định để cùng một dòng luôn ra cùng sự kiện, kể cả dòng RFC 3164 không ghi năm.
var sampleNow = time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)

// Run đưa một mẫu dòng thô qua parser của nó và trả các dòng mà kho sẽ có, cho bộ lọc của luật xét: một dòng log ra một
// dòng kho, hay nhiều khi parser tách mảng (split_array). Múi giờ của nguồn giả là UTC. Lỗi khi không có parser đó, parser
// không giữ dòng, hay không đọc được dòng; lỗi không chép nội dung dòng. Không I/O, gọi đồng thời được.
func Run(s detect.RawSample) ([]*query.Row, error) {
	var events []*eventv1.NormalizedEvent
	var err error
	if s.Parser == AuditParser {
		var ev *eventv1.NormalizedEvent
		ev, err = auditEvent(s)
		events = []*eventv1.NormalizedEvent{ev}
	} else {
		events, err = parsedEvents(s)
	}
	if err != nil {
		return nil, err
	}
	rows := make([]*query.Row, len(events))
	for i, ev := range events {
		rows[i] = new(query.Row)
		match.EventRow(rows[i], ev)
	}
	return rows, nil
}

// parsedEvents chạy dòng của s qua parser đi kèm s.Parser. Dòng parser không đọc được vẫn thành Base Event trong kho,
// nhưng ở đây là lỗi: một mẫu "no_match" không đọc được thì đạt dù bộ lọc thế nào, nên không chứng minh gì. Dòng được
// tách thì mọi phần tử đều phải đọc được, vì cùng lý do.
//
// "Không đọc được" là có parse_error VÀ không ra trường nào. Một dòng Windows đọc đủ mà chưa có lớp OCSF (như 4732)
// là Base Event không có parse_error (ADR-0050), nên đi thẳng qua điều kiện này. Vế "không ra trường nào" còn cần cho
// dòng parser không nhận (một sự kiện kênh Application gửi cho windows-security): nó mang parse_error nhưng trường vẫn
// nằm trong unmapped, và luật theo trường unmapped chạy được trên kho, nên mẫu như vậy được nhận.
func parsedEvents(s detect.RawSample) ([]*eventv1.NormalizedEvent, error) {
	source := s.SourceID
	if source == "" {
		source = sampleSource
	}
	// Chỉ tính trong bộ nhớ, không chặn: không có context nào của người gọi để theo.
	tried, err := normalize.TrialShipped(context.Background(), s.Parser, source, time.UTC, sampleNow, [][]byte{[]byte(s.Line)})
	if err != nil {
		return nil, fmt.Errorf("parser %q: %w", s.Parser, err)
	}
	events := tried[0].Events()
	if len(events) == 0 {
		return nil, fmt.Errorf("parser %q keeps no event for this line", s.Parser)
	}
	for _, ev := range events {
		if ev.GetParseError() != "" && ev.GetUnmappedJson() == "" {
			return nil, fmt.Errorf("parser %q cannot read this line (parse_error %s)", s.Parser, ev.GetParseError())
		}
	}
	return events, nil
}

// auditEvent dựng sự kiện từ một dòng của bản sao kiểm toán, đúng như jobs chép nó vào kho.
func auditEvent(s detect.RawSample) (*eventv1.NormalizedEvent, error) {
	if s.SourceID != "" {
		return nil, errors.New("an audit line always belongs to the source \"audit\": leave source_id out")
	}
	r, err := audit.ParseCopy([]byte(s.Line))
	if err != nil {
		return nil, errors.New("not a line of the audit copy")
	}
	a := AuditFields(r)
	a.SourceID, a.ReceivedAt, a.Raw = contract.AuditSource, sampleNow, []byte(s.Line)
	return normalize.BuildAudit(a), nil
}

// AuditFields chép phần của một dòng kiểm toán vào đầu vào của normalize.BuildAudit; người gọi điền phần của bản cài (mã
// bản cài, mã sự kiện, nguồn, giờ nhận, hạn giữ). Một chỗ duy nhất cho phép chép này: jobs chép bản sao kiểm toán dùng
// nó, nên mẫu của luật và sự kiện thật không lệch trường nhau.
func AuditFields(r audit.Record) normalize.Audit {
	return normalize.Audit{
		Seq: r.Seq, At: r.At, Actor: r.Actor, Action: r.Action, Object: r.Object, OK: r.Result == audit.OK,
		ClientIP: r.ClientIP, RequestID: r.RequestID, Count: r.Folded(),
	}
}
