package monitor

import "time"

// Every đổi nhịp gửi của p, để một lượt sáu sự kiện trong bài không mất một phút. Gọi trước khi chạy.
func (p *Prober) Every(d time.Duration) { p.every = d }
