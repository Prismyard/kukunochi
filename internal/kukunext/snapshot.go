package kukunext

const SnapshotSchema = "kuku.next.snapshot.v1"

type Snapshot struct {
	Window          *QueueWindow `json:"window,omitempty"`
	Schema          string       `json:"schema"`
	Base            string       `json:"base"`
	Operation       string       `json:"operation"`
	ProfileSHA256   string       `json:"profile_sha256"`
	ToolchainSHA256 string       `json:"toolchain_sha256"`
	Items           []Item       `json:"items"`
}

type Item struct {
	ID                  string `json:"id"`
	Head                string `json:"head"`
	Tree                string `json:"tree"`
	PlanSHA256          string `json:"plan_sha256"`
	QualificationSHA256 string `json:"qualification_sha256,omitempty"`
	HistorySHA256       string `json:"history_sha256,omitempty"`
	QueueSequence       int    `json:"queue_sequence,omitempty"`

	QueueStates []string `json:"queue_states,omitempty"`

	ExecutionMode             string        `json:"execution_mode,omitempty"`
	SourceQualificationSHA256 string        `json:"source_qualification_sha256,omitempty"`
	ReportedDurationMS        *int64        `json:"reported_duration_ms,omitempty"`
	DeliberateRed             bool          `json:"deliberate_red,omitempty"`
	Revision                  int           `json:"revision"`
	State                     string        `json:"state"`
	CostMS                    int64         `json:"cost_ms"`
	DependsOn                 []string      `json:"depends_on,omitempty"`
	Parents                   []string      `json:"parents,omitempty"`
	Changes                   []Change      `json:"changes,omitempty"`
	Requirements              []Requirement `json:"requirements,omitempty"`
}

type Change struct {
	Path  string `json:"path"`
	From  string `json:"from,omitempty"`
	Kind  string `json:"kind"`
	Start int    `json:"start,omitempty"`
	End   int    `json:"end,omitempty"`
}

type Requirement struct {
	Name            string `json:"name"`
	Status          string `json:"status"`
	CheckSHA256     string `json:"check_sha256,omitempty"`
	EvidenceSHA256  string `json:"evidence_sha256,omitempty"`
	OutputTruncated bool   `json:"output_truncated,omitempty"`
}

