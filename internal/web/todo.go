package web

import (
	"net/http"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
)

// Trang việc cần làm (LLD 13 mục 3.10): những gì bản cài mới còn thiếu. Danh sách do api tính từ trạng thái đang có,
// cùng một danh sách với GET /v1/todo; trang không có nút bỏ qua.

// todoPagePerms là quyền để mở trang mà một việc dẫn tới. Trang nào không có ở đây thì không dẫn link.
var todoPagePerms = map[string]auth.Permission{
	"/sources": auth.SourcesRead, "/feeds": auth.RulesRead, "/rules": auth.RulesRead, "/library": auth.RulesRead,
}

// todoData là dữ liệu của trang /todo.
type todoData struct {
	Items []api.TodoItem
}

// todo trả trang /todo cho người đang đăng nhập. Việc của trang người đó không mở được thì vẫn liệt kê nhưng bỏ link,
// như thanh đầu giấu mục: cho đỡ dẫn vào trang 403, không phải phép bảo vệ.
func (s *Site) todo(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	items, err := s.healthDesk.Todo(r.Context())
	if err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	for i := range items {
		if perm, known := todoPagePerms[items[i].Page]; !known || !who.Allows(perm) {
			items[i].Page = ""
		}
	}
	s.render(w, r, http.StatusOK, s.pages.todo, view{Title: "Việc cần làm", Who: who, Data: todoData{Items: items}})
}
