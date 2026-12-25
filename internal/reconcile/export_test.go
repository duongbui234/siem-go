package reconcile

// SetLimits thay trần của một lượt, để bài thử đi các nhánh vượt trần bằng vài dòng. Trần thư lỗi giữ
// nguyên; đổi nó bằng SetLetterLimit.
func (r *Reconciler) SetLimits(perRun, recent int64, excused int, refill int64) {
	r.limits = limits{perRun: perRun, recent: recent, excused: excused, refill: refill, letters: r.limits.letters}
}

// SetLetterLimit thay số thư lỗi đọc trong một lượt.
func (r *Reconciler) SetLetterLimit(n int64) { r.limits.letters = n }
