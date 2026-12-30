package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Trần của tệp mẫu: cả tệp đi vào một dòng PostgreSQL và được chạy lại mỗi lần kiểm.
const (
	// MaxSamplesSize là số byte lớn nhất của một tệp mẫu.
	MaxSamplesSize = 256 << 10
	maxSamples     = 500
	maxLine        = 16 << 10
)

// defaultReceived là giờ nhận giả cho mẫu không ghi received_at: cuối năm 2026, nên giờ kiểu RFC 3164 (không có năm) của
// mọi tháng đều được suy là năm 2026 và mẫu ra cùng kết quả dù kiểm vào ngày nào.
var defaultReceived = time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)

// Sample là một dòng mẫu của parser: dòng thô và sự kiện mà nó phải ra.
type Sample struct {
	Line string `json:"line"`
	// Event là các trường phải có trong sự kiện, tên như trong tệp parser ("user.name", "src_endpoint.ip"). class_uid và
	// activity_id bắt buộc, status_id bắt buộc khi parser ghi nó (cổng 3). Mẫu của dòng "đọc được, chưa có lớp" nêu
	// "class_uid": 0 và không cần activity_id. Trường khác không nêu thì không bị xét. "time" viết được dạng RFC 3339.
	Event map[string]any `json:"event"`
	// Events thay cho Event khi parser tách dòng thành nhiều sự kiện (split_array): mỗi mục nói về một sự kiện còn lại
	// sau drop, theo thứ tự trong mảng, cùng luật như Event. Chỉ một trong hai khoá.
	Events []map[string]any `json:"events,omitempty"`
	// Dropped nói parser phải bỏ dòng này (bước drop, hay mọi phần tử đều bị drop); khi đó không có Event.
	Dropped bool `json:"dropped,omitempty"`
	// Source và License nói dòng này từ đâu ra. Bắt buộc với mẫu của parser đi kèm (F-22).
	Source  string `json:"source,omitempty"`
	License string `json:"license,omitempty"`
	// ReceivedAt là giờ nhận giả; bỏ trống thì defaultReceived.
	ReceivedAt time.Time `json:"received_at,omitzero"`
}

// wants trả điều mẫu nói về từng sự kiện của dòng, theo thứ tự: các mục của Events, hay đúng một mục là Event. Mẫu
// Dropped không được gọi hàm này.
func (s Sample) wants() []map[string]any {
	if s.Events != nil {
		return s.Events
	}
	return []map[string]any{s.Event}
}

// ParseSamples đọc tệp mẫu NDJSON: mỗi dòng không trống là một Sample. Khoá lạ là lỗi, để một chữ gõ nhầm ("evnet")
// không thành một mẫu không đòi gì. Lỗi nêu số dòng của tệp. Không có mẫu nào cũng là lỗi.
func ParseSamples(data []byte) ([]Sample, error) {
	if len(data) > MaxSamplesSize {
		return nil, fmt.Errorf("samples file is larger than %d bytes", MaxSamplesSize)
	}
	var out []Sample
	number := 0
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		number++
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		s, err := parseSample(line)
		if err != nil {
			return nil, fmt.Errorf("samples line %d: %w", number, err)
		}
		if out = append(out, s); len(out) > maxSamples {
			return nil, fmt.Errorf("samples file holds more than %d samples", maxSamples)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no samples: give at least one line with its expected event")
	}
	return out, nil
}

// parseSample đọc đúng một đối tượng JSON thành Sample. Số giữ nguyên chữ (json.Number) để so với sự kiện không qua
// float64.
func parseSample(line []byte) (Sample, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	var s Sample
	if err := dec.Decode(&s); err != nil {
		return Sample{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Sample{}, errors.New("one JSON object per line")
	}
	switch {
	case s.Line == "":
		return Sample{}, errors.New(`missing "line"`)
	case len(s.Line) > maxLine:
		return Sample{}, fmt.Errorf("line is longer than %d bytes", maxLine)
	case s.Dropped && (s.Event != nil || s.Events != nil):
		return Sample{}, errors.New(`a dropped line has no "event"`)
	case s.Event != nil && s.Events != nil:
		return Sample{}, errors.New(`give "event" or "events", not both`)
	case s.Events != nil && len(s.Events) == 0:
		return Sample{}, errors.New(`"events" must not be empty; a line that keeps no event states "dropped": true`)
	}
	if !s.Dropped {
		for _, want := range s.wants() {
			if want["class_uid"] == nil || (want["activity_id"] == nil && !noClass(want)) {
				return Sample{}, errors.New(`"event" must state class_uid and activity_id, what happened in this line; a line with no class yet states "class_uid": 0`)
			}
		}
	}
	if s.ReceivedAt.IsZero() {
		s.ReceivedAt = defaultReceived
	}
	return s, nil
}

// noClass báo một bảng trường (của mẫu, hay sự kiện đã làm phẳng) nói "đọc được, chưa có lớp OCSF": class_uid là số 0
// (ADR-0050). Cả hai nguồn đều giữ số dạng json.Number.
func noClass(fields map[string]any) bool {
	n, ok := fields["class_uid"].(json.Number)
	return ok && n.String() == "0"
}
