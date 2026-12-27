package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/search"
)

// Luồng tiến độ của một câu tìm, theo kiểu Server-Sent Events (LLD 08 mục 3.3). Mỗi luồng là một yêu cầu HTTP giữ mở, nên
// có ba trần để người đọc không giữ được tài nguyên mãi: số luồng cùng lúc, tuổi của một luồng, và thời gian cho một lần
// ghi (T-22).

const (
	// maxStreams là số luồng cùng lúc của một bản api; luồng kế nhận 503.
	maxStreams = 200
	// streamLife là tuổi tối đa của một luồng. Hết tuổi thì đóng; trình duyệt tự nối lại, và lần nối đó kiểm lại phiên
	// hay khoá, nên người bị thu quyền không nghe tiếp được (INV-09).
	streamLife = 5 * time.Minute
	// streamEvery là nhịp báo tiến độ.
	streamEvery = time.Second
	// streamWriteTimeout là hạn của một lần ghi: người đọc không nhận thì luồng bị cắt.
	streamWriteTimeout = 5 * time.Second
)

// progressJSON là dữ liệu của cả hai loại sự kiện.
type progressJSON struct {
	State     search.State `json:"state"`
	RowsRead  int64        `json:"rows_read"`
	RowsTotal int64        `json:"rows_total"`
}

// streamSearch là GET /v1/searches/{id}/events. Nó gửi "event: progress" mỗi giây chừng nào câu còn chờ hay đang chạy,
// rồi một "event: done" khi câu đã có kết cục, và đóng. Lỗi trước khi luồng mở ra là problem+json như mọi đường; lỗi sau
// đó (kho chết, client đi, hạn ghi) chỉ là đóng luồng, vì mã trạng thái 200 đã đi rồi.
func (h *Handler) streamSearch(w http.ResponseWriter, r *http.Request, by Caller) {
	res := w.(*response)
	id, apiErr := h.searchID(r)
	if apiErr == nil && r.URL.RawQuery != "" {
		apiErr = badParameter("This path takes no parameters")
	}
	if apiErr != nil {
		h.reply(res, r, nil, apiErr)
		return
	}
	// Đọc trước khi mở luồng, để câu không có ra 404 chứ không ra một luồng rỗng.
	s, apiErr := h.readSearch(r.Context(), by, id)
	if apiErr != nil {
		h.reply(res, r, nil, apiErr)
		return
	}
	select {
	case h.streams <- struct{}{}:
	default:
		h.reply(res, r, nil, &apiError{
			status: http.StatusServiceUnavailable, kind: contract.ProblemUnavailable,
			title: "Too many progress streams are open", detail: "Read the search instead, or try again later",
		})
		return
	}
	h.streamGauge.Inc()
	defer func() {
		<-h.streams
		h.streamGauge.Dec()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return // ServeMux phục vụ HEAD bằng mẫu GET: chỉ header, không giữ luồng
	}
	out := http.NewResponseController(w)
	ctx, cancel := context.WithTimeout(r.Context(), streamLife)
	defer cancel()
	tick := time.NewTicker(streamEvery)
	defer tick.Stop()
	for {
		finished := s.State != search.Queued && s.State != search.Running
		name := "progress"
		if finished {
			name = "done"
		}
		data, apiErr := encode(progressJSON{State: s.State, RowsRead: s.RowsRead, RowsTotal: s.RowsTotal})
		if apiErr != nil {
			return
		}
		if err := writeEvent(out, w, name, data); err != nil || finished {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-h.closing.Done(): // cổng đang tắt: Shutdown chờ mọi handler về
			return
		case <-tick.C:
		}
		if s, apiErr = h.readSearch(ctx, by, id); apiErr != nil {
			return
		}
	}
}

// readSearch đọc trạng thái một câu trong hạn queryTimeout và báo trạng thái kho.
func (h *Handler) readSearch(ctx context.Context, by Caller, id uuid.UUID) (search.Search, *apiError) {
	qctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	s, err := h.searches.Get(qctx, by.Principal, id)
	if err != nil {
		return search.Search{}, h.searchError(ctx, err)
	}
	h.storeUp(true)
	return s, nil
}

// writeEvent ghi một sự kiện và đẩy nó đi ngay, trong hạn streamWriteTimeout. data phải là một dòng (JSON của
// encoding/json luôn vậy), vì xuống dòng là ranh giới của giao thức. ResponseWriter không đặt được hạn ghi (chỉ gặp
// trong test) thì ghi không hạn.
func writeEvent(out *http.ResponseController, w io.Writer, name string, data []byte) error {
	_ = out.SetWriteDeadline(time.Now().Add(streamWriteTimeout)) // thay WriteTimeout của server cho kết nối này
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, data); err != nil {
		return err
	}
	return out.Flush()
}

// StopStreams đóng mọi luồng tiến độ đang mở và làm luồng mới đóng ngay sau sự kiện đầu. Gọi khi tắt, trước hay trong
// http.Server.Shutdown: Shutdown không huỷ context của yêu cầu, nên không có nó thì một luồng giữ việc tắt tới hết hạn.
// Gọi nhiều lần được.
func (h *Handler) StopStreams() { h.stopStreams() }
