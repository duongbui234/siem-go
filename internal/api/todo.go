package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/install"
)

// Trang việc cần làm (LLD 13 mục 3.10): /todo và GET /v1/todo. Không có bảng riêng và không có nút bỏ qua: mỗi việc
// tính từ trạng thái đang có, nên làm xong thì tự biến mất, chưa làm thì còn mãi.

// TodoFacts là những gì trang việc cần làm đọc từ bản cài.
type TodoFacts struct {
	Backup    install.BackupPlaces
	Sources   []HealthSource // mọi nguồn, theo những gì jobs đã ghi
	Lists     int            // số danh sách IP xấu đang bật
	IdleRules int            // số luật chỉ ghi nhận, nháp hay tạm dừng: chúng không sinh cảnh báo
	// FromLibrary là số luật trong bảng luật lấy từ kho đi kèm. 0 nghĩa là kho chưa được dùng.
	FromLibrary int
}

// TodoItem là một việc chưa làm.
type TodoItem struct {
	Key     string `json:"key"` // tên cố định để script nhận ra
	Title   string `json:"title"`
	Detail  string `json:"detail"`
	Page    string `json:"page,omitempty"`    // trang làm việc đó; rỗng là phải gõ lệnh trên máy chủ
	Warning bool   `json:"warning,omitempty"` // để nguyên thì hỏng máy là mất dữ liệu
}

// realSource báo s là nguồn thật đã gửi log: nguồn thử của siem-go và log giả của bản thử không tính.
func realSource(s HealthSource) bool {
	return s.LastSeen != nil && s.ID != smokeSourceID && s.ID != install.DemoSource
}

// todoItems đổi f thành danh sách việc, theo thứ tự nên làm.
func todoItems(f TodoFacts) []TodoItem {
	items := []TodoItem{}
	if warning := f.Backup.Warning(); warning != "" {
		items = append(items, TodoItem{
			Key: "offsite-backup", Title: "Khai nơi chép sao lưu ra ngoài máy", Warning: true,
			Detail: "Hiện " + warning + ". Trên máy chủ: deploy/single/storage.sh <thư mục cài> (README, mục Chạy thử).",
		})
	}
	if !slices.ContainsFunc(f.Sources, realSource) {
		items = append(items, TodoItem{
			Key: "first-source", Title: "Nối nguồn log đầu tiên", Page: "/sources",
			Detail: "Chưa nguồn thật nào gửi log: tạo nguồn và token, rồi cho máy cần theo dõi gửi vào.",
		})
	}
	if f.Lists == 0 {
		items = append(items, TodoItem{
			Key: "blocklist", Title: "Bật danh sách IP xấu", Page: "/feeds",
			Detail: "Chưa bật danh sách tải nào, nên luật tra địa chỉ xấu không khớp được gì.",
		})
	}
	if item, ok := idleRules(f); ok {
		items = append(items, item)
	}
	return items
}

// idleRules là việc về luật, việc cuối của todoItems; ok sai khi không còn gì phải làm. Kho luật chưa được dùng đứng
// trước "còn luật chưa cảnh báo": thêm luật là việc làm trước, và một bản vừa cài luôn có sẵn luật đi kèm chỉ ghi nhận
// nên nếu xét theo thứ tự kia thì người dùng không bao giờ được chỉ tới kho. Hai tình huống chung một khoá vì ADR-0066
// chốt bốn khoá; tiêu đề, lời giải thích và trang đổi theo tình huống.
func idleRules(f TodoFacts) (item TodoItem, ok bool) {
	if f.FromLibrary == 0 {
		detail := "Chưa thêm luật nào từ kho luật đi kèm: chọn luật hợp với nguồn của bạn rồi thêm từng cái."
		if f.IdleRules > 0 {
			detail += fmt.Sprintf(" Ngoài ra %d luật đang chỉ ghi nhận, nháp hay tạm dừng.", f.IdleRules)
		}
		return TodoItem{Key: "idle-rules", Title: "Thêm luật từ kho", Page: "/library", Detail: detail}, true
	}
	if f.IdleRules == 0 {
		return TodoItem{}, false
	}
	return TodoItem{
		Key: "idle-rules", Title: "Xem lại luật chưa sinh cảnh báo", Page: "/rules",
		Detail: fmt.Sprintf("%d luật đang chỉ ghi nhận, nháp hay tạm dừng. Xem tín hiệu của chúng rồi chuyển luật dùng được sang cảnh báo.", f.IdleRules),
	}, true
}

// Todo trả những việc còn lại của bản cài. Không lọc theo phạm vi nguồn: câu trả lời chỉ nói có nguồn thật hay chưa,
// không nêu tên nguồn nào. Lỗi là *Refused.
func (d *HealthDesk) Todo(ctx context.Context) ([]TodoItem, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	facts, err := d.store.Todo(ctx)
	if err != nil {
		return nil, refused(storeFailure(err))
	}
	return todoItems(facts), nil
}

// todoRoutes là đường REST của trang việc cần làm, cùng quyền với trang sức khoẻ.
func (h *Handler) todoRoutes() []Route {
	return []Route{{Pattern: "GET /v1/todo", Perm: auth.HealthRead, Handler: h.adapt(h.listTodo)}}
}

// listTodo là GET /v1/todo: {"items":[…]}, rỗng khi không còn việc gì.
func (h *Handler) listTodo(r *http.Request, _ Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	if r.URL.RawQuery != "" {
		return nil, badParameter("This path takes no parameters")
	}
	items, err := h.health.Todo(r.Context())
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(struct {
		Items []TodoItem `json:"items"`
	}{Items: items})
}
