package hranadriver

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Config configures a stdlib-only Hrana v2/v3 HTTPS database/sql connector.
// AuthToken is held explicitly in memory and is never logged or included in errors.
type Config struct {
	Endpoint          string
	AuthToken         string
	ProtocolVersion   string
	AllowLoopbackHTTP bool
	MaxResponseBytes  int64
	Timeout           time.Duration
	TLSConfig         *tls.Config
	HTTPClient        *http.Client
}

// String returns the sanitized endpoint only and never exposes AuthToken.
func (c Config) String() string {
	_, sanitized, err := ValidateEndpoint(c.Endpoint, c.AllowLoopbackHTTP)
	if err != nil {
		return "<invalid-hrana-endpoint>"
	}
	return sanitized
}

type connector struct {
	baseURL           string
	sanitized         string
	pipelinePath      string
	authToken         string
	allowLoopbackHTTP bool
	maxResponseBytes  int64
	client            *http.Client
}

// OpenConnector validates cfg and returns a driver.Connector ready for sql.OpenDB.
func OpenConnector(cfg Config) (driver.Connector, error) {
	baseURL, sanitized, err := ValidateEndpoint(cfg.Endpoint, cfg.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(cfg.AuthToken, "\r\n\x00") {
		return nil, fmt.Errorf("%w: auth token contains control characters", ErrInvalidConfig)
	}
	proto := cfg.ProtocolVersion
	if proto == "" {
		proto = "v3"
	}
	if proto != "v2" && proto != "v3" {
		return nil, fmt.Errorf("%w: unsupported protocol version %q", ErrInvalidConfig, proto)
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxResponseBytes
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	client := buildHTTPClient(cfg.HTTPClient, cfg.TLSConfig, timeout)
	return &connector{
		baseURL:           baseURL,
		sanitized:         sanitized,
		pipelinePath:      "/" + proto + "/pipeline",
		authToken:         cfg.AuthToken,
		allowLoopbackHTTP: cfg.AllowLoopbackHTTP,
		maxResponseBytes:  maxResp,
		client:            client,
	}, nil
}

// OpenDB opens a *sql.DB backed by the stdlib-only Hrana HTTPS connector.
func OpenDB(cfg Config) (*sql.DB, error) {
	conn, err := OpenConnector(cfg)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(conn), nil
}

// NewDriver returns a stateless driver.Driver accepting credential-free HTTPS/libsql DSNs.
func NewDriver() driver.Driver { return hranaDriver{} }

type hranaDriver struct{}

func (hranaDriver) Open(dsn string) (driver.Conn, error) {
	c, err := OpenConnector(Config{Endpoint: dsn})
	if err != nil {
		return nil, err
	}
	return c.Connect(context.Background())
}

func buildHTTPClient(base *http.Client, tlsCfg *tls.Config, timeout time.Duration) *http.Client {
	var tr *http.Transport
	if base != nil && base.Transport != nil {
		if existing, ok := base.Transport.(*http.Transport); ok {
			tr = existing.Clone()
		}
	}
	if tr == nil {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg.Clone()
	} else if tr.TLSClientConfig != nil {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	} else {
		tr.TLSClientConfig = &tls.Config{}
	}
	if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("hranadriver: HTTP redirects refused")
		},
	}
}

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &hranaConn{
		connector: c,
		streamURL: c.baseURL,
	}, nil
}

func (c *connector) Driver() driver.Driver { return hranaDriver{} }

type hranaConn struct {
	connector *connector

	mu        sync.Mutex
	closed    bool
	broken    bool
	inTx      bool
	baton     string
	streamURL string
}

var (
	_ driver.Conn               = (*hranaConn)(nil)
	_ driver.ConnBeginTx        = (*hranaConn)(nil)
	_ driver.ConnPrepareContext = (*hranaConn)(nil)
	_ driver.ExecerContext      = (*hranaConn)(nil)
	_ driver.QueryerContext     = (*hranaConn)(nil)
	_ driver.Pinger             = (*hranaConn)(nil)
	_ driver.SessionResetter    = (*hranaConn)(nil)
	_ driver.Validator          = (*hranaConn)(nil)
)

func (c *hranaConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *hranaConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateArchiveSQL(query); err != nil {
		return nil, err
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, driver.ErrBadConn
	}
	return &hranaStmtHandle{conn: c, query: query}, nil
}

func (c *hranaConn) Ping(ctx context.Context) error {
	_, err := c.execute(ctx, "SELECT 1", nil, false)
	return err
}

func (c *hranaConn) ResetSession(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.broken || c.inTx || c.baton != "" {
		return driver.ErrBadConn
	}
	return ctx.Err()
}

func (c *hranaConn) IsValid() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && !c.broken
}

func (c *hranaConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *hranaConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if opts.Isolation != driver.IsolationLevel(sql.LevelDefault) &&
		opts.Isolation != driver.IsolationLevel(sql.LevelSerializable) {
		return nil, fmt.Errorf("%w: unsupported isolation level %v", ErrProtocol, opts.Isolation)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.broken {
		return nil, driver.ErrBadConn
	}
	if c.inTx {
		return nil, fmt.Errorf("%w: nested transaction refused", ErrProtocol)
	}
	resp, err := c.sendLocked(ctx, []streamEntry{
		{Type: "execute", Stmt: &hranaStmt{SQL: "BEGIN", WantRows: false}},
	})
	if err != nil {
		return nil, err
	}
	if resp.Baton == "" {
		c.broken = true
		return nil, fmt.Errorf("%w: server returned empty baton on BEGIN", ErrProtocol)
	}
	c.inTx = true
	return &hranaTx{conn: c}, nil
}

func (c *hranaConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	res, err := c.execute(ctx, query, args, false)
	if err != nil {
		return nil, err
	}
	lastID, err := parseLastInsertRowID(res.LastInsertRowID)
	if err != nil {
		return nil, err
	}
	return hranaResult{affected: res.AffectedRowCount, lastID: lastID}, nil
}

func (c *hranaConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	res, err := c.execute(ctx, query, args, true)
	if err != nil {
		return nil, err
	}
	cols := make([]string, len(res.Cols))
	for i, col := range res.Cols {
		cols[i] = col.Name
	}
	return &hranaRows{cols: cols, rows: res.Rows}, nil
}

func (c *hranaConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	baton := c.baton
	streamURL := c.streamURL
	c.closed = true
	c.inTx = false
	c.baton = ""
	c.mu.Unlock()

	if baton != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = c.connector.postPipeline(ctx, streamURL, pipelineRequest{
			Baton:    baton,
			Requests: []streamEntry{{Type: "close"}},
		})
	}
	return nil
}

func (c *hranaConn) execute(ctx context.Context, query string, args []driver.NamedValue, wantRows bool) (*stmtResult, error) {
	if err := validateArchiveSQL(query); err != nil {
		return nil, err
	}
	pos, named, err := encodeNamedValues(args)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.broken {
		return nil, driver.ErrBadConn
	}
	reqs := []streamEntry{
		{
			Type: "execute",
			Stmt: &hranaStmt{
				SQL:       query,
				Args:      pos,
				NamedArgs: named,
				WantRows:  wantRows,
			},
		},
	}
	if !c.inTx {
		reqs = append(reqs, streamEntry{Type: "close"})
	}
	resp, err := c.sendLocked(ctx, reqs)
	if err != nil {
		return nil, err
	}
	if c.inTx && c.baton == "" {
		c.broken = true
		return nil, fmt.Errorf("%w: server dropped transaction baton", ErrProtocol)
	}
	if len(resp.Results) == 0 || resp.Results[0].Response == nil || resp.Results[0].Response.Result == nil {
		return nil, fmt.Errorf("%w: missing execute result", ErrProtocol)
	}
	return resp.Results[0].Response.Result, nil
}

func (c *hranaConn) finishTx(sqlStmt string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.inTx {
		return sql.ErrTxDone
	}
	if c.broken || c.baton == "" {
		c.inTx = false
		c.baton = ""
		c.broken = true
		c.streamURL = c.connector.baseURL
		return driver.ErrBadConn
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.connector.client.Timeout)
	defer cancel()
	_, err := c.sendLocked(ctx, []streamEntry{
		{Type: "execute", Stmt: &hranaStmt{SQL: sqlStmt, WantRows: false}},
		{Type: "close"},
	})
	c.inTx = false
	c.baton = ""
	c.streamURL = c.connector.baseURL
	if err != nil {
		c.broken = true
		return err
	}
	return nil
}

func (c *hranaConn) sendLocked(ctx context.Context, reqs []streamEntry) (*pipelineResponse, error) {
	resp, err := c.connector.postPipeline(ctx, c.streamURL, pipelineRequest{
		Baton:    c.baton,
		Requests: reqs,
	})
	if err != nil {
		return nil, err
	}
	if resp.BaseURL != "" {
		validated, err := validateStickyBaseURL(c.connector.baseURL, resp.BaseURL, c.connector.allowLoopbackHTTP)
		if err != nil {
			c.broken = true
			c.baton = ""
			return nil, err
		}
		c.streamURL = validated
	}
	c.baton = resp.Baton
	for _, r := range resp.Results {
		if r.Type == "error" {
			msg := "remote statement error"
			if r.Error != nil && r.Error.Message != "" {
				msg = redactToken(r.Error.Message, c.connector.authToken)
			}
			return nil, fmt.Errorf("%w: %s", ErrProtocol, msg)
		}
		if r.Type != "ok" {
			return nil, fmt.Errorf("%w: unexpected result type %q", ErrProtocol, r.Type)
		}
	}
	return resp, nil
}

func (c *connector) postPipeline(ctx context.Context, baseURL string, reqBody pipelineRequest) (*pipelineResponse, error) {
	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+c.pipelinePath, bytes.NewReader(rawReq))
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrProtocol, redactToken(err.Error(), c.authToken))
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}

	httpResp, err := c.client.Do(httpReq)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: request to %s failed: %s", ErrProtocol, c.sanitized, redactToken(err.Error(), c.authToken))
	}
	defer httpResp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(httpResp.Body, c.maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read response: %s", ErrProtocol, redactToken(err.Error(), c.authToken))
	}
	if int64(len(rawResp)) > c.maxResponseBytes {
		return nil, ErrResponseTooLarge
	}
	if httpResp.StatusCode == http.StatusUnauthorized || httpResp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w: HTTP %d from %s", ErrAuthFailed, httpResp.StatusCode, c.sanitized)
	}
	if httpResp.StatusCode != http.StatusOK {
		preview := redactToken(strings.TrimSpace(string(rawResp)), c.authToken)
		if len(preview) > 200 {
			preview = preview[:200]
		}
		return nil, fmt.Errorf("%w: HTTP %d from %s: %s", ErrProtocol, httpResp.StatusCode, c.sanitized, preview)
	}

	var parsed pipelineResponse
	dec := json.NewDecoder(bytes.NewReader(rawResp))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("%w: malformed JSON response: %v", ErrProtocol, err)
	}
	return &parsed, nil
}

type hranaTx struct {
	conn *hranaConn
}

func (t *hranaTx) Commit() error   { return t.conn.finishTx("COMMIT") }
func (t *hranaTx) Rollback() error { return t.conn.finishTx("ROLLBACK") }

type hranaStmtHandle struct {
	conn  *hranaConn
	query string
}

func (s *hranaStmtHandle) Close() error  { return nil }
func (s *hranaStmtHandle) NumInput() int { return -1 }

func (s *hranaStmtHandle) Exec(args []driver.Value) (driver.Result, error) {
	return s.conn.ExecContext(context.Background(), s.query, toNamedValues(args))
}

func (s *hranaStmtHandle) Query(args []driver.Value) (driver.Rows, error) {
	return s.conn.QueryContext(context.Background(), s.query, toNamedValues(args))
}

func (s *hranaStmtHandle) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.conn.ExecContext(ctx, s.query, args)
}

func (s *hranaStmtHandle) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.conn.QueryContext(ctx, s.query, args)
}

func toNamedValues(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}

type hranaResult struct {
	affected int64
	lastID   int64
}

func (r hranaResult) LastInsertId() (int64, error) { return r.lastID, nil }
func (r hranaResult) RowsAffected() (int64, error) { return r.affected, nil }

type hranaRows struct {
	cols []string
	rows [][]hranaValue
	idx  int
}

func (r *hranaRows) Columns() []string { return r.cols }
func (r *hranaRows) Close() error      { return nil }

func (r *hranaRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	row := r.rows[r.idx]
	if len(row) != len(dest) {
		return fmt.Errorf("%w: column count mismatch (%d != %d)", ErrProtocol, len(row), len(dest))
	}
	for i, cell := range row {
		val, err := decodeHranaValue(cell)
		if err != nil {
			return err
		}
		dest[i] = val
	}
	r.idx++
	return nil
}
