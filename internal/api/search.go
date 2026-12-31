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
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// REST của câu tìm chạy nền (LLD 08 mục 3.2). Hợp đồng: thêm trường được, đổi hay bỏ trường thì sang /v2.

// maxSearchBody là trần thân của POST /v1/searches: câu tối đa 8 KiB, viết thành JSON dài nhất gấp sáu.
const maxSearchBody = 64 << 10

// queueRetryAfter là giá trị Retry-After, tính bằng giây, khi hàng chờ đầy.
const queueRetryAfter = "5"

// Searches đặt, đọc, huỷ và lưu câu tìm thay cho một người đã qua kiểm quyền. *search.Service cài nó.
type Searches interface {
	Create(ctx context.Context, by auth.Principal, req search.Request, from search.Origin) (search.Search, error)
	CreateBacktest(ctx context.Context, by auth.Principal, req search.Backtest, from search.Origin) (search.Search, error)
	Get(ctx context.Context, by auth.Principal, id uuid.UUID) (search.Search, error)
	Page(ctx context.Context, by auth.Principal, id uuid.UUID, page int) (search.Page, error)
	Cancel(ctx context.Context, by auth.Principal, id uuid.UUID, from search.Origin) error
	Save(ctx context.Context, by auth.Principal, name, query string, from search.Origin) (search.Saved, error)
	SavedSearches(ctx context.Context, by auth.Principal) ([]search.Saved, error)
	Unsave(ctx context.Context, by auth.Principal, id uuid.UUID, from search.Origin) error
}

// searchRoutes là các đường của câu tìm.
func (h *Handler) searchRoutes() []Route {
	return []Route{
		{Pattern: "POST /v1/searches", Perm: auth.EventsSearch, Action: search.Action, Handler: h.named(h.createSearch)},
		{Pattern: "GET /v1/searches/{id}", Perm: auth.EventsSearch, Handler: h.adapt(h.getSearch)},
		{Pattern: "GET /v1/searches/{id}/results", Perm: auth.EventsSearch, Handler: h.adapt(h.getResults)},
		// Passive: trang tự nối lại luồng này, nên nó không được kéo dài phiên.
		{Pattern: "GET /v1/searches/{id}/events", Perm: auth.EventsSearch, Passive: true, Handler: h.named(h.streamSearch)},
		{Pattern: "DELETE /v1/searches/{id}", Perm: auth.EventsSearch, Action: search.CancelAction, Handler: h.named(h.cancelSearch)},
		{Pattern: "GET /v1/saved-searches", Perm: auth.EventsSearch, Handler: h.adapt(h.listSaved)},
		{Pattern: "POST /v1/saved-searches", Perm: auth.EventsSearch, Action: search.SaveAction, Handler: h.named(h.saveSearch)},
		{Pattern: "DELETE /v1/saved-searches/{id}", Perm: auth.EventsSearch, Action: search.UnsaveAction, Handler: h.named(h.unsaveSearch)},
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

// createSearch là POST /v1/searches: đặt một câu, trả 202 cùng địa chỉ để hỏi lại.
func (h *Handler) createSearch(w http.ResponseWriter, r *http.Request, by Caller) {
	var body []byte
	created, apiErr := h.newSearch(r, by)
	if apiErr == nil {
		body, apiErr = encode(searchCreated{SearchID: created.ID, State: created.State})
	}
	if apiErr == nil {
		w.Header().Set("Location", "/v1/searches/"+created.ID.String())
	}
	h.respond(w, r, http.StatusAccepted, body, apiErr)
}

// newSearch đọc thân yêu cầu và đặt câu tìm.
func (h *Handler) newSearch(r *http.Request, by Caller) (search.Search, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return search.Search{}, apiErr
	}
	if r.URL.RawQuery != "" {
		return search.Search{}, badParameter("This path takes no parameters")
	}
	var body searchRequest
	if apiErr := decodeObject(r.Body, &body, `The body must be one JSON object {"query":…,"earliest":…,"latest":…}, at most 64 KiB`); apiErr != nil {
		return search.Search{}, apiErr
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

// decodeObject là decodeWithin với trần của câu tìm.
func decodeObject(body io.ReadCloser, v any, want string) *apiError {
	return decodeWithin(body, maxSearchBody, v, want)
}

// decodeWithin đọc thân vào v: đúng một đối tượng JSON, không trường lạ, không quá limit byte. Sai thì trả 400
// với want. Lỗi giải mã không đi vào phản hồi hay log: nó trích lại chữ của người gửi.
func decodeWithin(body io.ReadCloser, limit int64, v any, want string) *apiError {
	dec := json.NewDecoder(http.MaxBytesReader(nil, body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badParameter(want)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return badParameter(want)
	}
	return nil
}

// searchError đổi lỗi của gói search thành phản hồi (bảng ở LLD 08 mục 3.2).
func (h *Handler) searchError(requestCtx context.Context, err error) *apiError {
	e := searchProblem(err)
	if e.status == http.StatusServiceUnavailable && e.cause != nil && !errors.Is(err, pgdb.ErrCommitUnknown) &&
		requestCtx.Err() == nil {
		h.storeUp(false)
	}
	return e
}

// searchProblem là searchError không ghi nhận gì về kho: cho cả RuleDesk, nơi không có Handler.
func searchProblem(err error) *apiError {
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
	case errors.Is(err, search.ErrLookupAccess), errors.Is(err, query.ErrNeedAllSources):
		return notAllowed(err.Error())
	case errors.As(err, &badTime) || errors.Is(err, search.ErrBadRange) || errors.Is(err, search.ErrSavedName) || errors.Is(err, search.ErrBadDays):
		return badParameter(err.Error())
	case errors.Is(err, search.ErrNameTaken) || errors.Is(err, search.ErrSavedFull):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The search was not saved", detail: err.Error()}
	case errors.Is(err, pgdb.ErrCommitUnknown):
		// Có thể đã ghi. Huỷ, xoá gửi lại vô hại; đặt hay lưu lại thì người gọi thấy ngay bản trước trong danh sách.
		return unavailable(err)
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
	return storeFailure(err)
}

// searchJSON là thân của GET /v1/searches/{id}.
type searchJSON struct {
	SearchID   uuid.UUID        `json:"search_id"`
	State      search.State     `json:"state"`
	Kind       string           `json:"kind,omitempty"` // "backtest" với lần thử luật, vắng với câu tìm thường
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
	Lookups    []query.TableUse `json:"lookups,omitempty"` // bảng tra câu đã đọc, kèm số bản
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
		RowsRead: s.RowsRead, RowsTotal: s.RowsTotal, Path: s.Path, Partial: append([]string{}, s.Partial...), Warnings: append([]string{}, s.Warnings...),
		Lookups: s.Lookups,
	}
	if s.Kind == search.KindBacktest {
		out.Kind = s.Kind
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

// cancelSearch là DELETE /v1/searches/{id}: huỷ một câu đang chờ hay đang chạy. 204 cả khi câu đã xong, nên gửi lại vô
// hại. Huỷ được câu của người khác khi có searches.cancel_any; gói search kiểm việc đó.
func (h *Handler) cancelSearch(w http.ResponseWriter, r *http.Request, by Caller) {
	id, apiErr := h.searchID(r)
	if apiErr == nil && r.URL.RawQuery != "" {
		apiErr = badParameter("This path takes no parameters")
	}
	if apiErr == nil {
		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		if err := h.searches.Cancel(ctx, by.Principal, id, search.Origin{ClientIP: by.ClientIP, RequestID: by.RequestID}); err != nil {
			apiErr = h.searchError(r.Context(), err)
		}
	}
	h.respond(w, r, http.StatusNoContent, nil, apiErr)
}

// savedJSON là một câu đã lưu.
type savedJSON struct {
	SavedID   uuid.UUID `json:"saved_id"`
	Name      string    `json:"name"`
	Query     string    `json:"query"`
	CreatedAt time.Time `json:"created_at"`
}

// savedList là thân của GET /v1/saved-searches.
type savedList struct {
	SavedSearches []savedJSON `json:"saved_searches"`
}

// listSaved là GET /v1/saved-searches: mọi câu người gọi đã lưu, theo tên.
func (h *Handler) listSaved(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	if r.URL.RawQuery != "" {
		return nil, badParameter("This path takes no parameters")
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	all, err := h.searches.SavedSearches(ctx, by.Principal)
	if err != nil {
		return nil, h.searchError(r.Context(), err)
	}
	h.storeUp(true)
	out := savedList{SavedSearches: make([]savedJSON, len(all))}
	for i, s := range all {
		out.SavedSearches[i] = savedJSON{SavedID: s.ID, Name: s.Name, Query: s.Query, CreatedAt: s.CreatedAt.UTC()}
	}
	return encode(out)
}

// saveRequest là thân của POST /v1/saved-searches.
type saveRequest struct {
	Name  string `json:"name"`
	Query string `json:"query"`
}

// saveSearch là POST /v1/saved-searches: lưu một câu dưới một tên, trả 201.
func (h *Handler) saveSearch(w http.ResponseWriter, r *http.Request, by Caller) {
	var body []byte
	apiErr := h.checkReady()
	var req saveRequest
	if apiErr == nil {
		apiErr = decodeObject(r.Body, &req, `The body must be one JSON object {"name":…,"query":…}, at most 64 KiB`)
	}
	if apiErr == nil {
		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		saved, err := h.searches.Save(ctx, by.Principal, req.Name, req.Query, search.Origin{ClientIP: by.ClientIP, RequestID: by.RequestID})
		if err != nil {
			apiErr = h.searchError(r.Context(), err)
		} else {
			body, apiErr = encode(savedJSON{SavedID: saved.ID, Name: saved.Name, Query: saved.Query, CreatedAt: saved.CreatedAt.UTC()})
		}
	}
	h.respond(w, r, http.StatusCreated, body, apiErr)
}

// unsaveSearch là DELETE /v1/saved-searches/{id}: xoá một câu đã lưu của mình.
func (h *Handler) unsaveSearch(w http.ResponseWriter, r *http.Request, by Caller) {
	id, apiErr := h.searchID(r)
	if apiErr == nil {
		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		if err := h.searches.Unsave(ctx, by.Principal, id, search.Origin{ClientIP: by.ClientIP, RequestID: by.RequestID}); err != nil {
			apiErr = h.searchError(r.Context(), err)
		}
	}
	h.respond(w, r, http.StatusNoContent, nil, apiErr)
}
