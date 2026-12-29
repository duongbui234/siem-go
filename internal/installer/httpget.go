package installer

import (
	"context"
	"io"
	"net/http"
	"time"
)

// Lời gọi HTTP duy nhất của bộ cài: hỏi cổng quản trị của chính bản vừa bật, ở máy này. Tệp riêng để ngoại lệ của
// linter về http.Client chỉ phủ đúng chỗ này.

const (
	// httpTimeout là hạn của một lần hỏi.
	httpTimeout = 5 * time.Second
	// maxAnswer là số byte đọc tối đa của một câu trả lời; /metrics của siem-go nhỏ hơn nhiều.
	maxAnswer = 4 << 20
)

// HTTPGet hỏi url một lần và trả mã cùng thân. Không đi qua proxy và không theo chuyển hướng: đích luôn là cổng ở
// loopback, câu trả lời phải đến từ đúng đó.
func (Host) HTTPGet(ctx context.Context, url string) (int, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	client := &http.Client{
		Timeout:       httpTimeout,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	return response.StatusCode, body, err
}
