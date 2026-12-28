package kukuhost

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/prismyard/kukunochi/internal/kukupolicy"
)

const (
	WireVersion     = 1
	MaxHeaderSize   = 8 << 10
	MaxResponseSize = 256 << 10
	wireMagic       = "KUKU-STONES/1\n"
)

type Operation string

const (
	OpSubmit Operation = "submit"
	OpQuery  Operation = "query"
)

// Request has no executable, check, receipt-root, or arbitrary argument fields.
// A query deliberately needs only the durable request ID and authorization
// binding, so an interrupted author can recover without retaining the bundle.
type Request struct {
	Version      int       `json:"version"`
	Operation    Operation `json:"operation"`
	RequestID    string    `json:"request_id"`
	Actor        string    `json:"actor"`
	Repository   string    `json:"repository"`
	Line         string    `json:"line"`
	Candidate    string    `json:"candidate,omitempty"`
	Expected     string    `json:"expected,omitempty"`
	BundleSize   int64     `json:"bundle_size,omitempty"`
	BundleSHA256 string    `json:"bundle_sha256,omitempty"`
}

type Response struct {
	Version   int       `json:"version"`
	Operation Operation `json:"operation"`
	Result    Result    `json:"result,omitzero"`
	Absent    *Request  `json:"absent,omitempty"`
	Blocked   *Blocked  `json:"blocked,omitempty"`
}

const (
	blockedCode  = "LINE_UNCERTAIN"
	blockedRoute = "LOCAL_OPERATOR_RECONCILE"
)

// Blocked is the transient answer to a submit that the designated line cannot take now, because another request on
// it ended UNCERTAIN. The hold is evaluated before admission, so the answer is generic: it binds the caller's own
// request and names neither the blocking request nor how many there are. It is exclusive with a Result and with an
// absence, belongs to no journal record, and is neither a refusal nor a landing: the same submit may be repeated
// once the host operator has reconciled the blocker. The blocker appears only on the host's local operator surface.
type Blocked struct {
	Code    string `json:"code"`
	Request string `json:"request"`
	Route   string `json:"route"`
}

// NewBlocked answers the submit of request.
func NewBlocked(request string) Blocked {
	return Blocked{Code: blockedCode, Request: request, Route: blockedRoute}
}

func (b Blocked) validate() error {
	if b.Code != blockedCode || b.Route != blockedRoute {
		return errors.New("unknown blocked answer")
	}
	if !portableToken(b.Request, 128) {
		return errors.New("invalid blocked answer binding")
	}
	return nil
}

// NewSubmission chooses a deterministic request ID. Operators may instead
// retain their own validated stable ID; the host detects reuse for other bytes.
func NewSubmission(actor, repository, line, candidate, expected string, bundle []byte) (Submission, error) {
	digest := sha256.Sum256(bundle)
	s := Submission{Actor: actor, Repository: repository, Line: line, Candidate: candidate, Expected: expected, BundleSize: int64(len(bundle)), BundleSHA256: hex.EncodeToString(digest[:])}
	s.RequestID = s.Fingerprint()
	if err := s.Validate(); err != nil {
		return Submission{}, err
	}
	return s, nil
}

func NewSubmitRequest(s Submission) Request {
	return Request{Version: WireVersion, Operation: OpSubmit, RequestID: s.RequestID, Actor: s.Actor, Repository: s.Repository, Line: s.Line, Candidate: s.Candidate, Expected: s.Expected, BundleSize: s.BundleSize, BundleSHA256: s.BundleSHA256}
}

func NewQueryRequest(s Submission) Request {
	return Request{Version: WireVersion, Operation: OpQuery, RequestID: s.RequestID, Actor: s.Actor, Repository: s.Repository, Line: s.Line}
}

func (r Request) Submission() Submission {
	return Submission{RequestID: r.RequestID, Actor: r.Actor, Repository: r.Repository, Line: r.Line, Candidate: r.Candidate, Expected: r.Expected, BundleSize: r.BundleSize, BundleSHA256: r.BundleSHA256}
}

func (r Request) Validate() error {
	if r.Version != WireVersion {
		return errors.New("unsupported Stones wire version")
	}
	if err := validateBinding(r.RequestID, r.Actor, r.Repository, r.Line); err != nil {
		return err
	}
	switch r.Operation {
	case OpSubmit:
		return r.Submission().Validate()
	case OpQuery:
		if r.Candidate != "" || r.Expected != "" || r.BundleSize != 0 || r.BundleSHA256 != "" {
			return errors.New("query contains submit-only fields")
		}
		return nil
	default:
		return errors.New("unknown Stones operation")
	}
}

func validateBinding(id, actor, repository, line string) error {
	for _, item := range []struct {
		name, value string
		max         int
	}{{"request ID", id, 128}, {"actor", actor, 128}, {"repository", repository, 128}} {
		if !portableToken(item.value, item.max) {
			return fmt.Errorf("invalid %s", item.name)
		}
	}
	if !validLine(line) {
		return errors.New("invalid line")
	}
	return nil
}

// validLine is the single Stones line grammar. Kuku's portable bookmark
// grammar excludes remote and shell-shaped names; the additional rules are
// the relevant git-check-ref-format restrictions for refs/heads/<line>.
func validLine(line string) bool {
	if !kukupolicy.ValidBookmark(line) || strings.Contains(line, "..") {
		return false
	}
	for _, component := range strings.Split(line, "/") {
		if strings.HasSuffix(component, ".") || strings.HasSuffix(component, ".lock") {
			return false
		}
	}
	return true
}

// portableToken excludes paths, flags, whitespace, Unicode confusables, shell
// syntax, and control bytes. A leading alphanumeric is mandatory.
func portableToken(value string, max int) bool {
	if len(value) == 0 || len(value) > max {
		return false
	}
	for i := range value {
		b := value[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			continue
		}
		if i == 0 || (b != '-' && b != '_' && b != '.') {
			return false
		}
	}
	return value != "." && value != ".."
}

// EncodeRequest validates the complete bundle before emitting any frame bytes.
// Exactly one frame occupies a connection; trailing bytes always refuse.
func EncodeRequest(w io.Writer, request Request, bundle io.Reader) error {
	if err := request.Validate(); err != nil {
		return err
	}
	var body []byte
	if request.Operation == OpSubmit {
		if bundle == nil {
			return errors.New("submit bundle is absent")
		}
		var err error
		body, err = io.ReadAll(io.LimitReader(bundle, request.BundleSize+1))
		if err != nil {
			return fmt.Errorf("read submit bundle: %w", err)
		}
		if err := validateBundle(request, body); err != nil {
			return err
		}
	} else if bundle != nil {
		var one [1]byte
		n, err := io.ReadFull(bundle, one[:])
		if n != 0 || (err != nil && err != io.EOF) {
			return errors.New("query must have no body")
		}
	}
	header, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if err := writeFrame(w, header, MaxHeaderSize); err != nil {
		return err
	}
	return writeAll(w, body)
}

func DecodeRequest(r io.Reader) (Request, []byte, error) {
	request, err := DecodeRequestHeader(r)
	if err != nil {
		return Request{}, nil, err
	}
	body, err := DecodeRequestBody(r, request)
	if err != nil {
		return Request{}, nil, err
	}
	return request, body, nil
}

// DecodeRequestHeader consumes exactly the bounded frame header. A receiver
// can authorize its validated binding before requesting any body bytes.
func DecodeRequestHeader(r io.Reader) (Request, error) {
	header, err := readFrame(r, MaxHeaderSize)
	if err != nil {
		return Request{}, err
	}
	var request Request
	if err := decodeCanonical(header, &request); err != nil {
		return Request{}, err
	}
	if err := request.Validate(); err != nil {
		return Request{}, err
	}
	return request, nil
}

// DecodeRequestBody checks the remaining stream against the validated request,
// including exact length, digest, and the absence of any trailing data.
func DecodeRequestBody(r io.Reader, request Request) ([]byte, error) {
	if err := request.Validate(); err != nil {
		return nil, err
	}
	if request.Operation == OpQuery {
		return nil, requireEOF(r)
	}
	body, err := io.ReadAll(io.LimitReader(r, request.BundleSize+1))
	if err != nil {
		return nil, err
	}
	if err := validateBundle(request, body); err != nil {
		return nil, err
	}
	return body, nil
}

func validateBundle(r Request, body []byte) error {
	if int64(len(body)) != r.BundleSize {
		return errors.New("bundle length differs from request")
	}
	digest := sha256.Sum256(body)
	if hex.EncodeToString(digest[:]) != r.BundleSHA256 {
		return errors.New("bundle digest differs from request")
	}
	return nil
}

func (r Response) Validate() error {
	if r.Version != WireVersion {
		return errors.New("unsupported Stones response version")
	}
	if r.Operation != OpSubmit && r.Operation != OpQuery {
		return errors.New("unknown Stones response operation")
	}
	if r.Blocked != nil {
		if r.Operation != OpSubmit || r.Absent != nil || !r.Result.isZero() {
			return errors.New("a blocked answer requires an exclusive submit binding")
		}
		return r.Blocked.validate()
	}
	if r.Absent != nil {
		if r.Operation != OpQuery || r.Absent.Operation != OpQuery || !r.Result.isZero() {
			return errors.New("absence requires an exclusive query binding")
		}
		return r.Absent.Validate()
	}
	if err := r.Result.Validate(); err != nil {
		return err
	}
	for _, ch := range r.Result.Detail {
		if unicode.IsControl(ch) {
			return errors.New("host result detail contains a control character")
		}
	}
	return nil
}

// ValidateFor prevents a valid response for another author, repository, line,
// request, or submit payload from being mistaken for this operation's result.
func (r Response) ValidateFor(request Request) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if err := r.Validate(); err != nil {
		return err
	}
	if r.Blocked != nil {
		if r.Operation != request.Operation || r.Blocked.Request != request.RequestID {
			return errors.New("blocked answer binding differs from request")
		}
		return nil
	}
	if r.Absent != nil {
		if *r.Absent != request {
			return errors.New("absence binding differs from query")
		}
		return nil
	}
	s := r.Result.Submission
	if r.Operation != request.Operation || s.RequestID != request.RequestID || s.Actor != request.Actor || s.Repository != request.Repository || s.Line != request.Line {
		return errors.New("response authorization binding differs from request")
	}
	if request.Operation == OpSubmit && s != request.Submission() {
		return errors.New("response submission differs from request")
	}
	return nil
}

func EncodeResponse(w io.Writer, response Response) error {
	if err := response.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(response)
	if err != nil {
		return err
	}
	return writeFrame(w, raw, MaxResponseSize)
}

func DecodeResponse(r io.Reader) (Response, error) {
	raw, err := readFrame(r, MaxResponseSize)
	if err != nil {
		return Response{}, err
	}
	if err := requireEOF(r); err != nil {
		return Response{}, err
	}
	var response Response
	if err := decodeCanonical(raw, &response); err != nil {
		return Response{}, err
	}
	if err := response.Validate(); err != nil {
		return Response{}, err
	}
	return response, nil
}

func decodeCanonical(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("invalid Stones JSON: %w", err)
	}
	canonical, err := json.Marshal(out)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, canonical) {
		return errors.New("Stones JSON must use the canonical closed encoding")
	}
	return nil
}

func writeFrame(w io.Writer, raw []byte, limit int) error {
	if len(raw) == 0 || len(raw) > limit {
		return errors.New("Stones frame exceeds size bound")
	}
	if err := writeAll(w, []byte(wireMagic)); err != nil {
		return err
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
	if err := writeAll(w, size[:]); err != nil {
		return err
	}
	return writeAll(w, raw)
}

func readFrame(r io.Reader, limit int) ([]byte, error) {
	magic := make([]byte, len(wireMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return nil, err
	}
	if string(magic) != wireMagic {
		return nil, errors.New("invalid Stones frame magic")
	}
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > uint32(limit) {
		return nil, errors.New("Stones frame exceeds size bound")
	}
	raw := make([]byte, int(n))
	_, err := io.ReadFull(r, raw)
	return raw, err
}

func requireEOF(r io.Reader) error {
	var one [1]byte
	n, err := io.ReadFull(r, one[:])
	if n != 0 || err != io.EOF {
		return errors.New("trailing Stones frame bytes")
	}
	return nil
}

func writeAll(w io.Writer, raw []byte) error {
	for len(raw) > 0 {
		n, err := w.Write(raw)
		if n < 0 || n > len(raw) {
			return errors.New("invalid writer count")
		}
		raw = raw[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
