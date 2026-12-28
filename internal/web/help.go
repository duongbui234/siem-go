package web

import (
	"net/http"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/query"
)

// helpData là trang tra cứu: đúng hai bảng mà bộ biên dịch dùng, nên trang không thể kể một hàm chưa chạy được.
type helpData struct {
	Commands  []query.Command
	Functions []query.Function
}

// queryHelp là GET /help/query: trang tra cứu lệnh và hàm của ngôn ngữ truy vấn (LLD 08 mục 3.6). Không đọc kho nào.
// Đòi quyền tìm sự kiện như trang tìm kiếm dẫn tới nó.
func (s *Site) queryHelp(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.render(w, r, http.StatusOK, s.pages.help, view{Title: "Lệnh và hàm", Who: who, Data: helpData{Commands: query.Commands(), Functions: query.Functions()}})
}
