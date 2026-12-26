//go:build integration

package notify

import (
	"net/mail"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Tệp này đưa bản cài giả của các bài trong gói ra cho notify_test: bài ở đó cần cách app nối monitor và detect vào notify, mà app import notify, nên nó không nằm trong gói được.

// NewPost như newPost.
func NewPost(t *testing.T) *post { t.Helper(); return newPost(t) } //nolint:revive // kiểu riêng, chỉ notify_test dùng

// App là pool đăng nhập bằng siem_app.
func (p *post) App() *pgxpool.Pool { return p.app }

// Start như start.
func (p *post) Start(t *testing.T) { t.Helper(); p.start(t) }

// Letter là một lá thư đã mở.
type Letter struct {
	Header        mail.Header
	Subject, Body string
}

// Letters chờ đủ n thư rồi mở chúng.
func (p *post) Letters(t *testing.T, n int) (out []Letter) {
	t.Helper()
	until(t, "đủ thư", func() bool { return len(p.got()) == n })
	for _, l := range p.got() {
		header, subject, body := open(t, l)
		out = append(out, Letter{header, subject, body})
	}
	return out
}
