package reconcile

// SetLimits thay trần của một lượt, để bài thử đi các nhánh vượt trần bằng vài dòng.
func (r *Reconciler) SetLimits(perRun, recent int64, excused int, refill int64) {
	r.limits = limits{perRun: perRun, recent: recent, excused: excused, refill: refill}
}
