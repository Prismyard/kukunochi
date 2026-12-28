package kukunext

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"

	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/state"
)

// QueueSelection projects whole tickets, never individual revision files.
// Zero selection requests the entire supplied directory within the report cap.
type QueueSelection struct {
	Last  int
	Train string
}

// QueueWindow describes the supplied copy only. A narrower view cannot
// discharge historical holds, even when the held row is outside that view.
type QueueWindow struct {
	Mode         string   `json:"mode"`
	Available    int      `json:"available_trains"`
	Selected     int      `json:"selected_trains"`
	First        int      `json:"first_sequence"`
	Last         int      `json:"last_sequence"`
	OutsideHolds []string `json:"outside_holds,omitempty"`
}

func (w *QueueWindow) copy() *QueueWindow {
	if w == nil {
		return nil
	}
	v := *w
	v.OutsideHolds = slices.Clone(w.OutsideHolds)
	return &v
}

func (w *QueueWindow) blocker() string {
	if w == nil || len(w.OutsideHolds) == 0 {
		return ""
	}
	return w.OutsideHolds[0]
}

func (w *QueueWindow) describe() string {
	if w == nil {
		return ""
	}
	text := fmt.Sprintf("Queue selection %s · %d of %d supplied trains · sequences %d–%d\n", w.Mode, w.Selected, w.Available, w.First, w.Last)
	if w.blocker() != "" {
		text += fmt.Sprintf("HOLD outside the selection · %d trains · first %s · keep the whole queue on hold\n", len(w.OutsideHolds), w.blocker())
	}
	return text
}

func (w *QueueWindow) validate(items []Item) error {
	if w == nil {
		return nil
	}
	invalid := errors.New("inconsistent saved queue window")
	if w.Mode != "LAST" && w.Mode != "TRAIN" || w.Mode == "TRAIN" && w.Selected != 1 ||
		w.Selected != len(items) || w.Selected < 1 || w.Available < w.Selected || w.Available > 4096 ||
		w.First < 1 || w.First != items[0].QueueSequence || w.Last != items[len(items)-1].QueueSequence ||
		len(w.OutsideHolds) > w.Available-w.Selected {
		return invalid
	}
	ids := make(map[string]bool)
	for _, item := range items {
		if !state.Hex(item.ID, 32) {
			return invalid
		}
		ids[item.ID] = true
	}
	for _, id := range w.OutsideHolds {
		if !state.Hex(id, 32) || ids[id] {
			return invalid
		}
		ids[id] = true
	}
	return nil
}

func (w *QueueWindow) refusal(err error) error {
	if err == nil || w.blocker() == "" {
		return err
	}
	return fmt.Errorf("retain historical HOLD outside the selection on %s and the whole queue · %w", w.blocker(), err)
}

func readWindow(ctx context.Context, dir string, selection QueueSelection, limit int) (map[string][]qualification.QueueEntry, *QueueWindow, error) {
	if selection.Last < 0 || selection.Last > limit || selection.Train != "" && (selection.Last != 0 || !state.Hex(selection.Train, 32)) {
		return nil, nil, fmt.Errorf("select --last 1 to %d or --train with one 32-digit lowercase hexadecimal ticket", limit)
	}
	histories, err := qualification.ReadQueueHistory(ctx, dir)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, errors.New("queue observation cancelled")
		}

		if root, _, openErr := state.OpenReadRoot(dir); openErr == nil {
			_, lockErr := root.Lstat(".queue.lock")
			root.Close()
			if errors.Is(lockErr, os.ErrNotExist) {
				return nil, nil, errors.New("saved queue copy is missing its retained .queue.lock (0600) · use an intact private copy")
			}
		}
		return nil, nil, errors.New("queue history unavailable, unstable or malformed · check the private 0700 root, retained 0600 .queue.lock and immutable 0444 revisions")
	}
	selected, w, err := selectWindow(histories, selection, limit)
	if err != nil {
		return nil, nil, historyRefusal(histories, err)
	}
	return selected, w, nil
}

func selectWindow(histories map[string][]qualification.QueueEntry, selection QueueSelection, limit int) (map[string][]qualification.QueueEntry, *QueueWindow, error) {
	ids := make([]string, 0, len(histories))
	revisions := 0
	for id, rows := range histories {
		if len(rows) == 0 {
			return nil, nil, errors.New("empty revision history")
		}
		revisions += len(rows)
		if revisions > 4096 {
			return nil, nil, errors.New("supplied queue exceeds 4096 revisions")
		}
		ids = append(ids, id)
	}
	if selection == (QueueSelection{}) {
		if len(ids) > limit {
			return nil, nil, fmt.Errorf("queue contains %d trains, limit %d · select --last N or --train ID", len(ids), limit)
		}
		return histories, nil, nil
	}

	sort.Slice(ids, func(i, j int) bool { return histories[ids[i]][0].Sequence < histories[ids[j]][0].Sequence })
	chosen := ids
	mode := "LAST"
	if selection.Train != "" {
		if _, ok := histories[selection.Train]; !ok {
			return nil, nil, errors.New("requested train is absent from the supplied queue")
		}
		mode = "TRAIN"
		chosen = []string{selection.Train}
	} else if selection.Last < len(ids) {
		chosen = ids[len(ids)-selection.Last:]
	}
	if len(chosen) == 0 {
		return nil, nil, errors.New("no trains in the supplied queue")
	}
	w := &QueueWindow{Mode: mode, Available: len(ids), Selected: len(chosen), First: histories[chosen[0]][0].Sequence, Last: histories[chosen[len(chosen)-1]][0].Sequence}
	selected := make(map[string][]qualification.QueueEntry, len(chosen))
	plans, results := map[string]bool{}, map[string]bool{}
	for _, id := range chosen {
		selected[id] = histories[id]
		for _, row := range histories[id] {
			plans[row.PlanSHA256] = true
			if row.QualificationSHA256 != "" {
				results[row.QualificationSHA256] = true
			}
		}
	}
	for _, id := range ids {
		if _, keep := selected[id]; keep {
			continue
		}
		held := false
		for _, row := range histories[id] {
			if plans[row.PlanSHA256] || results[row.QualificationSHA256] {
				return nil, nil, errors.New("selected plan or qualification also belongs to an omitted ticket")
			}
			held = held || row.State == "HOLD"
		}
		if held {
			w.OutsideHolds = append(w.OutsideHolds, id)
		}
	}
	return selected, w, nil
}

func ExplainSelected(ctx context.Context, dir string, rawPlan, rawRecord []byte, selection QueueSelection) (Explanation, error) {
	histories, w, err := readWindow(ctx, dir, selection, 512)
	if err != nil {
		return Explanation{}, err
	}
	report, err := explainHistory(histories, rawPlan, rawRecord)
	if err != nil {
		return Explanation{}, w.refusal(err)
	}
	report.includeWindow(w)
	return report, nil
}

func (e *Explanation) includeWindow(w *QueueWindow) {
	e.Window = w.copy()
	if id := w.blocker(); id != "" {
		e.HoldIDs = append(e.HoldIDs, w.OutsideHolds...)
		if e.FirstBlocker == "" {
			e.FirstBlocker = id
		}
	}
}

func CaptureSelected(ctx context.Context, queue, plans, records string, includePaths bool, selection QueueSelection) (Snapshot, error) {
	histories, w, err := readWindow(ctx, queue, selection, 64)
	if err != nil {
		return Snapshot{}, err
	}
	s, err := captureHistory(ctx, histories, plans, records, includePaths)
	if err != nil {
		return Snapshot{}, w.refusal(err)
	}
	s.Window = w
	if err := s.Validate(); err != nil {
		return Snapshot{}, w.refusal(err)
	}
	return s, nil
}

func sameWindow(x, y *QueueWindow) bool {
	if x == nil || y == nil {
		return x == y
	}
	return x.Mode == y.Mode && x.Available == y.Available && x.Selected == y.Selected && x.First == y.First && x.Last == y.Last && slices.Equal(x.OutsideHolds, y.OutsideHolds)
}
