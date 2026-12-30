package app

import (
	"testing"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/normalize"
)

// TestTrialResults_T39: một dòng thử ra một mục của trang, hay một mục mỗi sự kiện khi được tách, và một dòng tách quá
// nhiều không làm trang phình quá api.MaxTrialParts mục.
func TestTrialResults_T39(t *testing.T) {
	t.Parallel()
	event := &eventv1.NormalizedEvent{OcsfJson: []byte(`{"class_uid":0}`), ParseError: "syntax"}
	many := make([]*eventv1.NormalizedEvent, api.MaxTrialParts+5)
	for i := range many {
		many[i] = event
	}
	for _, tt := range []struct {
		name        string
		line        normalize.TrialLine
		count       int
		part, parts int // của mục cuối
		skipped     string
	}{
		{name: "một sự kiện", line: normalize.TrialLine{Event: event}, count: 1},
		{name: "bị drop", line: normalize.TrialLine{Skipped: normalize.SkipDropped}, count: 1, skipped: api.TrialDropped},
		{name: "bị sample", line: normalize.TrialLine{Skipped: normalize.SkipSampled}, count: 1, skipped: api.TrialSampled},
		{name: "tách một phần tử", line: normalize.TrialLine{Children: many[:1]}, count: 1, part: 1, parts: 1},
		{name: "tách quá số hiện", line: normalize.TrialLine{Children: many}, count: api.MaxTrialParts, part: api.MaxTrialParts, parts: len(many)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := trialResults("dong", tt.line)
			if len(got) != tt.count {
				t.Fatalf("%d mục, muốn %d", len(got), tt.count)
			}
			last := got[len(got)-1]
			if last.Line != "dong" || last.Part != tt.part || last.Parts != tt.parts || last.Skipped != tt.skipped {
				t.Errorf("mục cuối = %+v", last)
			}
			if len(tt.line.Events()) > 0 && (last.ParseError != "syntax" || last.Event == "") {
				t.Errorf("mục không mang sự kiện: %+v", last)
			}
		})
	}
}
