package api

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/coverage"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/search"
)

// Bàn đọc độ phủ ATT&CK (ADR-0059, LLD 13 mục 3.6): trang /coverage, GET /v1/coverage và ô "attack" của một trang đều hỏi
// qua đây, nên ba nơi tô cùng một màu. Nó ghép ba thứ: luật đang chạy (bảng siem.rules), nhóm sự kiện đã thấy (bảng
// field_seen do jobs ghi) và bảng ATT&CK đi kèm, rồi lọc theo nguồn người xem được phép.

// Kiểu của trang độ phủ, cho phần web: web không import coverage (kien-truc 3.3 chỉ có api → coverage).
type (
	// CoverageGrid là trạng thái từng kỹ thuật cùng kênh Windows.
	CoverageGrid = coverage.Grid
	// CoverageTechnique là một kỹ thuật và trạng thái của nó.
	CoverageTechnique = coverage.TechniqueState
	// CoverageTactic là một cột của lưới.
	CoverageTactic = coverage.Tactic
	// CoverageState là trạng thái của một kỹ thuật.
	CoverageState = coverage.State
	// CoverageSnapshot là số đo đọc từ field_seen.
	CoverageSnapshot = coverage.Snapshot
	// AttackTable là bảng ATT&CK đi kèm.
	AttackTable = coverage.Attack
)

// Ba trạng thái, cùng "chưa đo" cho kỹ thuật có luật khi số đo chưa có hay đã cũ.
const (
	CoverageCovered                  = coverage.Covered
	CoverageNoData                   = coverage.NoData
	CoverageNone                     = coverage.None
	CoverageUnmeasured CoverageState = ""
)

// CoverageView là một lượt đọc độ phủ cho một người.
type CoverageView struct {
	Measured      bool      // false: chưa đo hay số đo đã cũ; kỹ thuật có luật mang trạng thái CoverageUnmeasured
	MeasuredUntil time.Time // zero khi việc field-seen chưa chạy lần nào, hay không đọc được
	Grid          CoverageGrid
	Tactics       []CoverageTactic
	Version       string // phiên bản ATT&CK
	Copyright     string // dòng bản quyền MITRE mà mọi nơi hiện bảng phải hiện
	License       string
	Rules         int // số luật đang chạy
}

// Coverage đọc độ phủ thay cho một người đã qua kiểm quyền. *CoverageDesk cài nó.
type Coverage interface {
	Coverage(ctx context.Context, by auth.Principal) (CoverageView, error)
}

var _ Coverage = (*CoverageDesk)(nil)

// CoverageDesk ghép luật, số đo và bảng ATT&CK. Không giữ trạng thái giữa các lượt, dùng đồng thời được.
type CoverageDesk struct {
	rules    Rules
	snapshot func(context.Context) (CoverageSnapshot, error)
	attack   *AttackTable
	log      *slog.Logger
	now      func() time.Time
}

// NewCoverageDesk dựng bàn đọc. snapshot đọc số đo (coverage.Read trên pool của api); attack là bảng đi kèm.
func NewCoverageDesk(rules Rules, snapshot func(context.Context) (CoverageSnapshot, error), attack *AttackTable, log *slog.Logger) *CoverageDesk {
	return &CoverageDesk{rules: rules, snapshot: snapshot, attack: attack, log: log, now: time.Now}
}

// Coverage tính độ phủ theo quyền của by: chỉ nhóm của nguồn by đọc được, và tên, mã luật chỉ khi by có rules.read (số
// luật thì luôn có). Không đọc được luật thì trả lỗi: không có luật thì không có gì để nói. Không đọc được số đo thì không
// lỗi mà trả "chưa đo", không tô và không ghi 0.
func (d *CoverageDesk) Coverage(ctx context.Context, by auth.Principal) (CoverageView, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	stored, err := d.rules.List(ctx)
	if err != nil {
		return CoverageView{}, refused(storeFailure(err))
	}
	rules := running(stored)
	view := CoverageView{
		Tactics: d.attack.Tactics, Version: d.attack.Version, Copyright: d.attack.Copyright,
		License: d.attack.License, Rules: len(rules),
	}
	snapshot, err := d.snapshot(ctx)
	if err != nil {
		d.log.WarnContext(ctx, "cannot read the fields seen for the coverage page", logging.KeyError, err)
		snapshot = CoverageSnapshot{}
	}
	view.Measured, view.MeasuredUntil = snapshot.Fresh(d.now()), snapshot.Until
	var groups []coverage.Group
	if view.Measured {
		sources := search.SourcesOf(by)
		groups = slices.DeleteFunc(slices.Clone(snapshot.Groups), func(g coverage.Group) bool { return !sources.Allows(g.SourceID, nil) })
	}
	view.Grid = coverage.Compute(d.attack, rules, groups)
	hide := !by.Allows(auth.RulesRead)
	for i := range view.Grid.Techniques {
		t := &view.Grid.Techniques[i]
		if !view.Measured && t.State == CoverageNoData {
			t.State = CoverageUnmeasured
		}
		if hide {
			// Bản sao: các kỹ thuật có thể chung một mảng luật.
			t.Rules = slices.Clone(t.Rules)
			for j := range t.Rules {
				t.Rules[j].ID, t.Rules[j].Name = "", ""
			}
		}
	}
	return view, nil
}

// running trả phần cần cho phép tính của các luật đang chạy (ghi nhận hay cảnh báo) còn biên dịch được. Luật hỏng không
// kêu được, nên không canh gì.
func running(stored []detect.Stored) []coverage.Rule {
	var out []coverage.Rule
	for _, s := range stored {
		if mode := detect.Mode(s.Mode); mode != detect.ModeRecord && mode != detect.ModeAlert {
			continue
		}
		r := s.Rule()
		if r.Broken != nil || r.Plan == nil {
			continue
		}
		out = append(out, coverage.Rule{ID: r.ID, Name: r.Name, Technique: r.Technique, Requires: r.Requires, Plan: r.Plan})
	}
	return out
}
