package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// REST của câu tìm chạy nền (LLD 08 mục 3.2). Hợp đồng: thêm trường được, đổi hay bỏ trường thì sang /v2.

// maxSearchBody là trần thân của POST /v1/searches: câu tối đa 8 KiB, viết thành JSON dài nhất gấp sáu.
const maxSearchBody = 64 << 10

// queueRetryAfter là giá trị Retry-After, tính bằng giây, khi hàng chờ đầy.
const queueRetryAfter = "5"

// Searches đặt và đọc câu tìm thay cho một người đã qua kiểm quyền. *search.Service cài nó.
type Searches interface {
	Create(ctx context.Context, by auth.Principal, req search.Request, from search.Origin) (search.Search, error)
	Get(ctx context.Context, by auth.Principal, id uuid.UUID) (search.Search, error)
	Page(ctx context.Context, by auth.Principal, id uuid.UUID, page int) (search.Page, error)
}

// searchRoutes là các đường của câu tìm.
func (h *Handler) searchRoutes() []Route {
	return []Route{
		{Pattern: "POST /v1/searches", Perm: auth.EventsSearch, Action: search.Action, Handler: h.createSearch},
		{Pattern: "GET /v1/searches/{id}", Perm: auth.EventsSearch, Handler: h.adapt(h.getSearch)},
		{Pattern: "GET /v1/searches/{id}/results", Perm: auth.EventsSearch, Handler: h.adapt(h.getResults)},
	}
}

// searchRequest là thân của POST /v1/searches.
type searchRequest struct {
	Query    string `json:"query"`
	Earliest string `json:"earliest"`
	Latest   string `json:"latest"`
}

// searchCreated là thân của 202.
type searchCreated struct {
	SearchID uuid.UUID    `json:"search_id"`
	State    search.State `json:"state"`
}

// createSearch là POST /v1/searches: đặt một câu, trả 202 cùng địa chỉ để hỏi lại. Không dùng adapt vì trả 202 kèm
// Location, không phải 200.
func (h *Handler) createSearch(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	res := w.(*response)
	by := caller(r, who, w.Header().Get("X-Request-Id"))
	created, apiErr := h.newSearch(r, by)
	if apiErr != nil {
		h.reply(res, r, nil, apiErr)
		return
	}
	body, apiErr := encode(searchCreated{SearchID: created.ID, State: created.State})
	if apiErr != nil {
		h.reply(res, r, nil, apiErr)
		return
	}
	w.Header().Set("Location", "/v1/searches/"+created.ID.String())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write(body) //nolint:gosec // G705: encoding/json thoát ký tự HTML, kèm nosniff; lỗi ghi nghĩa là client đã đi
}

// newSearch đọc thân yêu cầu và đặt câu tìm.
func (h *Handler) newSearch(r *http.Request, by Caller) (search.Search, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return search.Search{}, apiErr
	}
	if r.URL.RawQuery != "" {
		return search.Search{}, badParameter("This path takes no parameters")
	}
	// Lỗi giải mã không đi vào phản hồi hay log: nó trích lại chữ của người gửi.
	const want = `The body must be one JSON object {"query":…,"earliest":…,"latest":…}, at most 64 KiB`
	var body searchRequest
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxSearchBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return search.Search{}, badParameter(want)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return search.Search{}, badParameter(want)
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	s, err := h.searches.Create(ctx, by.Principal, search.Request(body), search.Origin{ClientIP: by.ClientIP, RequestID: by.RequestID})
	if err != nil {
		return search.Search{}, h.searchError(r.Context(), err)
	}
	h.storeUp(true)
	return s, nil
}

// searchError đổi lỗi của gói search thành phản hồi (bảng ở LLD 08 mục 3.2).
func (h *Handler) searchError(requestCtx context.Context, err error) *apiError {
	var (
		syntax  *query.SyntaxError
		notDone *search.NotDoneError
		badTime *search.TimeError
	)
	switch {
	case errors.As(err, &syntax):
		pos := syntax.Pos
		return &apiError{
			status: http.StatusBadRequest, kind: contract.ProblemInvalidQuery, title: "Invalid query",
			detail: syntax.Msg, position: &pos, hint: syntax.Hint,
		}
	case errors.As(err, &badTime) || errors.Is(err, search.ErrBadRange):
		return badParameter(err.Error())
	case errors.Is(err, search.ErrQueueFull):
		return &apiError{
			status: http.StatusTooManyRequests, kind: contract.ProblemTooManyRequests,
			title: "Too many searches are waiting", detail: "Try again in a few seconds", retryAfter: queueRetryAfter,
		}
	case errors.Is(err, search.ErrNotFound):
		return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such search"}
	case errors.As(err, &notDone):
		return &apiError{
			status: http.StatusConflict, kind: contract.ProblemSearchNotDone,
			title: "The search has no results", detail: "Read the search to see its state", state: string(notDone.State),
		}
	case errors.Is(err, search.ErrExpired):
		return &apiError{status: http.StatusGone, kind: contract.ProblemExpired, title: "The results have expired", detail: "Run the search again"}
	case errors.Is(err, search.ErrResultLost):
		return &apiError{status: http.StatusGone, kind: contract.ProblemResultLost, title: "The results are gone", detail: "Run the search again"}
	}
	return h.storeError(requestCtx, err)
}

// searchJSON là thân của GET /v1/searches/{id}.
type searchJSON struct {
	SearchID   uuid.UUID        `json:"search_id"`
	State      search.State     `json:"state"`
	Query      string           `json:"query"`
	Earliest   time.Time        `json:"earliest"`
	Latest     time.Time        `json:"latest"`
	CreatedAt  time.Time        `json:"created_at"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
	RowsRead   int64            `json:"rows_read"`
	RowsTotal  int64            `json:"rows_total"`
	Path       string           `json:"path,omitempty"`
	Partial    []string         `json:"partial"`
	Warnings   []string         `json:"warnings"`
	Error      *searchErrorJSON `json:"error,omitempty"`
}

// searchErrorJSON là lý do một câu failed.
type searchErrorJSON struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// searchID đọc mã câu tìm ở đường dẫn. Mã sai dạng là 404 như mã không có.
func (h *Handler) searchID(r *http.Request) (uuid.UUID, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return uuid.Nil, apiErr
	}
	raw := r.PathValue("id")
	id, err := uuid.Parse(raw)
	if err != nil || len(raw) != 36 { // uuid.Parse nhận cả dạng {…} và urn:uuid:…
		return uuid.Nil, &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such search"}
	}
	return id, nil
}

// getSearch là GET /v1/searches/{id}: trạng thái của một câu.
func (h *Handler) getSearch(r *http.Request, by Caller) ([]byte, *apiError) {
	id, apiErr := h.searchID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	if r.URL.RawQuery != "" {
		return nil, badParameter("This path takes no parameters")
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	s, err := h.searches.Get(ctx, by.Principal, id)
	if err != nil {
		return nil, h.searchError(r.Context(), err)
	}
	h.storeUp(true)
	out := searchJSON{
		SearchID: s.ID, State: s.State, Query: s.Query, Earliest: s.Earliest.UTC(), Latest: s.Latest.UTC(), CreatedAt: s.CreatedAt.UTC(),
		RowsRead: s.RowsRead, RowsTotal: s.RowsTotal, Path: s.Path, Partial: append([]string{}, s.Partial...), Warnings: []string{},
	}
	if !s.FinishedAt.IsZero() {
		at := s.FinishedAt.UTC()
		out.FinishedAt = &at
	}
	if s.State == search.Failed {
		out.Error = &searchErrorJSON{Code: s.ErrorCode, Detail: s.ErrorText}
	}
	return encode(out)
}

// resultsJSON là thân của GET /v1/searches/{id}/results.
type resultsJSON struct {
	Columns    []string   `json:"columns"`
	Rows       [][]string `json:"rows"`
	NextCursor string     `json:"next_cursor,omitempty"`
	Partial    []string   `json:"partial"`
	Path       string     `json:"path"`
}

// getResults là GET /v1/searches/{id}/results?cursor=: một trang 500 dòng của kết quả đã lưu.
func (h *Handler) getResults(r *http.Request, by Caller) ([]byte, *apiError) {
	id, apiErr := h.searchID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, badParameter("The query string is malformed")
	}
	for name, values := range q {
		if name != "cursor" || len(values) != 1 {
			return nil, badParameter("Only cursor is accepted, once")
		}
	}
	page := 0
	if c := q.Get("cursor"); c != "" {
		if page, err = h.cursors.decodePage(c, id, time.Now()); err != nil {
			return nil, &apiError{
				status: http.StatusBadRequest, kind: contract.ProblemInvalidCursor,
				title: "Invalid or expired cursor", detail: "Start again from the first page, without cursor",
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	p, err := h.searches.Page(ctx, by.Principal, id, page)
	if err != nil {
		return nil, h.searchError(r.Context(), err)
	}
	h.storeUp(true)
	out := resultsJSON{
		Columns: append([]string{}, p.Columns...), Rows: append([][]string{}, p.Rows...), Partial: append([]string{}, p.Partial...), Path: p.Path,
	}
	if p.Next > 0 {
		out.NextCursor = h.cursors.encodePage(id, p.Next, time.Now())
	}
	return encode(out)
}
