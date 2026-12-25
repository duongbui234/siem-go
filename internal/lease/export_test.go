package lease

import "time"

// SetTick rút ngắn nhịp của r, để bài thử nhiều lượt không phải chờ 5 giây mỗi lượt. Gọi trước Run.
func SetTick(r *Runner, d time.Duration) { r.tick = d }
