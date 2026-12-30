package installer

import (
	"os/exec"
	"testing"
)

// TestLockDir_ReleaseWhileForking: nhả khoá rồi giữ lại ngay vẫn được dù goroutine khác đang sinh tiến trình. Chỉ
// đóng tệp thì bản fd nằm trong tiến trình con chưa exec còn giữ khoá (đã gặp: hỏng sau vài chục lần).
func TestLockDir_ReleaseWhileForking(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				// Kết quả của lệnh không quan trọng: chỉ cần có fork.
				_ = exec.CommandContext(t.Context(), "true").Run()
			}
		}
	}()
	defer func() {
		close(stop)
		<-stopped
	}()
	for i := range 2000 {
		release, err := lockDir(dir)
		if err != nil {
			t.Fatalf("lần %d: %v", i, err)
		}
		release()
	}
}
