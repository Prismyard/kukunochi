package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/kukuhost"
)

type stonesAccount struct{ name, home string }

type stonesRuntime struct {
	stdin   io.Reader
	account func() (stonesAccount, error)
	runner  kukuhost.CommandRunner
}

func authenticatedStonesAccount() (stonesAccount, error) {
	if os.Getuid() != os.Geteuid() {
		return stonesAccount{}, errors.New("Stones does not accept a changed effective account")
	}
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return stonesAccount{}, err
	}
	if account.Username == "" || !filepath.IsAbs(account.HomeDir) || filepath.Clean(account.HomeDir) != account.HomeDir {
		return stonesAccount{}, errors.New("authenticated OS account has no usable username and home")
	}
	return stonesAccount{name: account.Username, home: account.HomeDir}, nil
}

func runStones(ctx context.Context, args []string, out, diag io.Writer) int {
	return runStonesWith(ctx, args, out, diag, stonesRuntime{stdin: os.Stdin, account: authenticatedStonesAccount})
}

// The runtime seam substitutes only local I/O and the OS account lookup in
// disposable tests. No flag or wire field can supply receive's account/config.
func runStonesWith(ctx context.Context, args []string, out, diag io.Writer, runtime stonesRuntime) int {
	// Only the submit branch sets remoteDebt. Its closed-grammar lines are
	// unverified remote diagnostics, written after this command's own report
	// so they never mask it. A failed write stops them and changes nothing.
	var remoteDebt *kukuhost.CleanupDebtReport
	defer func() {
		lines := remoteDebt.Lines()
		if len(lines) == 0 {
			return
		}

		signal.Ignore(syscall.SIGPIPE)
		for _, debtLine := range lines {
			if _, err := fmt.Fprintln(diag, "kuku: STONES_UNVERIFIED_REMOTE_DIAGNOSTIC: "+debtLine); err != nil {
				return
			}
		}
	}()
	if len(args) == 0 {
		return usageRefusal(diag, "stones needs submit, query, reconcile or receive", "run kuku stones --help")
	}
	if args[0] == "receive" {
		if len(args) != 1 {
			return usageRefusal(diag, "stones receive accepts no arguments", "use the fixed SSH endpoint kuku stones receive")
		}
		return receiveStones(ctx, runtime, out, diag)
	}
	if args[0] == "reconcile" {
		return reconcileStones(ctx, args[1:], runtime, out, diag)
	}
	if args[0] != "submit" && args[0] != "query" {
		return usageRefusal(diag, "unknown stones operation: "+args[0], "run kuku stones --help")
	}
	operation := args[0]
	fs := flag.NewFlagSet("stones "+operation, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "private Stones client config")
	repository := fs.String("repository", "", "host repository alias")
	line := fs.String("line", "main", "host protected line")
	requestID := fs.String("request-id", "", "retained request ID")
	asJSON := fs.Bool("json", false, "JSON result")
	var git, gitDir, candidate, expected *string
	if operation == "submit" {
		git = fs.String("git", "/usr/bin/git", "absolute local Git executable")
		gitDir = fs.String("git-dir", "", "absolute local Git object directory")
		candidate = fs.String("candidate", "", "full committed candidate ID")
		expected = fs.String("expected", "", "full expected host tip")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp("stones"))
		}
		return usageRefusal(diag, err.Error(), "run kuku stones "+operation+" --help")
	}
	if fs.NArg() != 0 {
		return usageRefusal(diag, "stones "+operation+" accepts no positional arguments", "pass the documented flags")
	}
	account, err := runtime.account()
	if err != nil {
		return writeStonesReport(out, diag, *asJSON, stonesReport{State: "UNAVAILABLE", RequestID: *requestID, Detail: err.Error()})
	}
	if *configPath == "" {
		*configPath, err = kukuhost.DefaultClientConfigPath(account.home)
		if err != nil {
			return writeStonesReport(out, diag, *asJSON, stonesReport{State: "UNAVAILABLE", RequestID: *requestID, Detail: err.Error()})
		}
		if _, err := os.Lstat(*configPath); errors.Is(err, os.ErrNotExist) {
			return writeStonesReport(out, diag, *asJSON, stonesReport{State: "OFF", RequestID: *requestID, Detail: "Stones is off; configure a pinned SSH client to enable it"})
		}
	}
	config, err := kukuhost.LoadClientConfig(*configPath)
	if err != nil {
		return writeStonesReport(out, diag, *asJSON, stonesReport{State: "UNAVAILABLE", RequestID: *requestID, Detail: "client configuration: " + err.Error()})
	}

	if !config.Enabled() {
		return writeStonesReport(out, diag, *asJSON, stonesReport{State: "OFF", RequestID: *requestID, Detail: "Stones is off"})
	}
	client, err := kukuhost.NewClient(config, runtime.runner)
	if err != nil {
		return writeStonesReport(out, diag, *asJSON, stonesReport{State: "UNAVAILABLE", RequestID: *requestID, Detail: err.Error()})
	}
	submission := kukuhost.Submission{RequestID: *requestID, Actor: config.Actor, Repository: *repository, Line: *line}
	var result kukuhost.Result
	if operation == "query" {
		if err := kukuhost.NewQueryRequest(submission).Validate(); err != nil {
			return usageRefusal(diag, err.Error(), "supply the same --request-id, --repository and --line used for submit")
		}
		result, err = client.Query(ctx, submission)
	} else {
		if !filepath.IsAbs(*git) || filepath.Clean(*git) != *git || !filepath.IsAbs(*gitDir) || filepath.Clean(*gitDir) != *gitDir {
			return usageRefusal(diag, "submit requires clean absolute --git and --git-dir paths", "pass the local Git executable and object directory explicitly")
		}

		probe := submission
		probe.Candidate, probe.Expected, probe.BundleSize, probe.BundleSHA256 = *candidate, *expected, 1, "0000000000000000000000000000000000000000000000000000000000000000"
		if probe.RequestID == "" {
			probe.RequestID = "pending"
		}
		if err := probe.Validate(); err != nil {
			return usageRefusal(diag, err.Error(), "supply --repository, --candidate and --expected with full committed IDs")
		}
		repo := kukuhost.GitRepository{Executable: *git, GitDir: *gitDir, Reference: "refs/heads/" + *line,
			Environment: []string{"HOME=" + account.home, "PATH=/usr/bin:/bin", "LC_ALL=C"}, Timeout: 30 * time.Second}
		pack, buildErr := kukuhost.BuildPack(ctx, repo, *expected, *candidate)
		if buildErr != nil {
			state := "UNAVAILABLE"
			if errors.Is(buildErr, kukuhost.ErrCandidateTopology) {
				state = string(kukuhost.Refused)
			}
			return writeStonesReport(out, diag, *asJSON, stonesReport{State: state, RequestID: *requestID, Detail: "committed pack: " + buildErr.Error()})
		}
		submission, err = kukuhost.NewSubmission(config.Actor, *repository, *line, *candidate, *expected, pack)
		if err != nil {
			return writeStonesReport(out, diag, *asJSON, stonesReport{State: "UNAVAILABLE", RequestID: *requestID, Detail: err.Error()})
		}
		if *requestID != "" {
			submission.RequestID = *requestID
		}
		var submitCtx context.Context
		submitCtx, remoteDebt = kukuhost.WithCleanupDebtReport(ctx)
		result, err = client.Submit(submitCtx, submission, pack)
	}
	if err != nil {
		if errors.Is(err, kukuhost.ErrQueryAbsent) {
			return writeStonesReport(out, diag, *asJSON, stonesReport{State: "ABSENT", RequestID: submission.RequestID, Detail: "No host record for this request and authorization."})
		}
		var blocked *kukuhost.BlockedError
		if errors.As(err, &blocked) {
			return writeStonesReport(out, diag, *asJSON, stonesReport{State: "BLOCKED", RequestID: submission.RequestID, Detail: blocked.Error(), Blocked: &blocked.Blocked})
		}
		var refused *kukuhost.RemoteRefusal
		if !errors.As(err, &refused) {
			var transport *kukuhost.TransportError
			state := "UNAVAILABLE"
			if errors.As(err, &transport) {
				state = string(kukuhost.Uncertain)
			}
			return writeStonesReport(out, diag, *asJSON, stonesReport{State: state, RequestID: submission.RequestID, Detail: err.Error()})
		}
	}
	return writeStonesReport(out, diag, *asJSON, stonesReport{State: string(result.State), RequestID: submission.RequestID, Detail: result.Detail, Result: &result})
}

type stonesReport struct {
	State     string            `json:"state"`
	RequestID string            `json:"request_id"`
	Detail    string            `json:"detail"`
	Result    *kukuhost.Result  `json:"result,omitempty"`
	Blocked   *kukuhost.Blocked `json:"blocked,omitempty"`
	Recovery  string            `json:"recovery"`
}

func (r stonesReport) recoveryAction() (string, string) {
	switch r.State {
	case "ABSENT", string(kukuhost.Received), string(kukuhost.Admitted):
		return "submit_same_request", "Repeat the exact submit with the same request ID and input bytes to continue."
	case string(kukuhost.Uncertain):
		if r.Result == nil {
			return "query_same_id", "Query the same request ID to learn the host outcome."
		}
		s := r.Result.Submission
		return "inspect_host_ref", fmt.Sprintf("This host record is unresolved. Ask the host operator to inspect line %s against candidate %s and expected tip %s; the operator can then run kuku stones reconcile with this request ID.", s.Line, s.Candidate, s.Expected)
	case "BLOCKED":
		return "wait_for_operator", "The designated line is held by an unresolved request. A host operator must reconcile it (kuku stones reconcile --list on the host names it); then repeat this exact submit with the same request ID and input bytes."
	case string(kukuhost.Reconciled):
		return "reconciled_not_landed", "The host operator reconciled this request. It is not a landing receipt; send a new request if the change is still wanted."
	default:
		return "none", ""
	}
}

func writeStonesReport(out, diag io.Writer, asJSON bool, report stonesReport) int {
	recovery, instruction := report.recoveryAction()
	report.Recovery = recovery
	var err error
	if asJSON {
		err = json.NewEncoder(out).Encode(report)
	} else {
		_, err = fmt.Fprintf(out, "Stones %s request=%s", report.State, strconv.QuoteToGraphic(report.RequestID))
		if err == nil && report.Detail != "" {
			_, err = fmt.Fprintf(out, ": %s", strconv.QuoteToGraphic(report.Detail))
		}
		if err == nil {
			_, err = fmt.Fprintln(out)
		}
		if err == nil && instruction != "" {
			_, err = fmt.Fprintln(out, instruction)
		}
	}
	if err != nil {
		return reportWriteFailure(diag, err)
	}
	switch report.State {
	case string(kukuhost.Landed):
		return 0
	case string(kukuhost.Refused):
		return 1
	case "BLOCKED":
		return 2
	case string(kukuhost.Reconciled):
		return 3
	default:
		return 4
	}
}

func receiveStones(ctx context.Context, runtime stonesRuntime, out, diag io.Writer) int {
	// Only the submit branch sets debt. Its lines go last on every return
	// path, after the response or the failure line, so they never mask either.
	// Emission is best effort: a failed write stops it and changes neither the
	// exit code nor out.
	var debt *kukuhost.CleanupDebtReport
	defer func() {
		lines := debt.Lines()
		if len(lines) == 0 {
			return
		}

		signal.Ignore(syscall.SIGPIPE)
		for _, line := range lines {
			if _, err := fmt.Fprintln(diag, line); err != nil {
				return
			}
		}
	}()
	fail := func(err error) int {
		if _, writeErr := fmt.Fprintf(diag, "kuku: STONES_RECEIVE_UNAVAILABLE: %s; fix: check the Stones host configuration and account custody on the receiving host\n", strconv.QuoteToGraphic(err.Error())); writeErr != nil {
			return reportWriteFailure(diag, writeErr)
		}
		return 4
	}
	account, err := runtime.account()
	if err != nil {
		return fail(err)
	}
	path, err := kukuhost.DefaultHostConfigPath(account.home)
	if err != nil {
		return fail(err)
	}
	config, err := kukuhost.LoadHostConfig(path)
	if err != nil {
		return fail(err)
	}
	request, err := kukuhost.DecodeRequestHeader(runtime.stdin)
	if err != nil {
		return fail(err)
	}
	if err := kukuhost.Authorize(config.Authorizations, account.name, request); err != nil {
		return fail(err)
	}
	pack, err := kukuhost.DecodeRequestBody(runtime.stdin, request)
	if err != nil {
		return fail(err)
	}
	response := kukuhost.Response{Version: kukuhost.WireVersion, Operation: request.Operation}
	if request.Operation == kukuhost.OpSubmit {
		service, err := config.Open(account.home)
		if err != nil {
			return fail(err)
		}
		var submitCtx context.Context
		submitCtx, debt = kukuhost.WithCleanupDebtReport(ctx)
		response.Result, err = service.Submit(submitCtx, request.Submission(), pack)
		var held *kukuhost.LineBlocked
		if errors.As(err, &held) {

			envelope := kukuhost.NewBlocked(request.RequestID)
			response.Result, response.Blocked, err = kukuhost.Result{}, &envelope, nil
		}
		if err != nil && !(errors.Is(err, kukuhost.ErrRequestConflict) && response.Result.State == kukuhost.Refused) {
			return fail(err)
		}
	} else {
		response, err = config.QueryFor(ctx, account.home, request)
		if err != nil {
			return fail(err)
		}
	}
	if err := response.ValidateFor(request); err != nil {
		return fail(err)
	}
	if err := kukuhost.EncodeResponse(out, response); err != nil {
		return fail(err)
	}
	switch {
	case response.Blocked != nil:
		return 2
	case response.Result.State == kukuhost.Refused:
		return 1
	case response.Result.State == kukuhost.Reconciled:
		return 3
	}
	return 0
}

// reconcileStones is the explicit local operator command that resolves one UNCERTAIN request. It runs as the host
// account against the fixed host config in that account's home, over no network and no SSH: no flag or input
// can name another config, repository or account. It performs no landing, admission, import or reset.
func reconcileStones(ctx context.Context, args []string, runtime stonesRuntime, out, diag io.Writer) int {
	fs := flag.NewFlagSet("stones reconcile", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	requestID := fs.String("request-id", "", "UNCERTAIN host request to reconcile")
	abandon := fs.Bool("abandon", false, "give up an UNCERTAIN request whose line is durably at its expected tip")
	list := fs.Bool("list", false, "list the UNCERTAIN requests that hold the line, for the local operator")
	asJSON := fs.Bool("json", false, "JSON result")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp("stones"))
		}
		return usageRefusal(diag, err.Error(), "run kuku stones --help")
	}
	if fs.NArg() != 0 || (*list && (*requestID != "" || *abandon)) || (!*list && *requestID == "") {
		return usageRefusal(diag, "stones reconcile needs --request-id, or --list alone, and no positional arguments", "pass the documented flags")
	}
	unavailable := func(err error) int {
		return writeStonesReport(out, diag, *asJSON, stonesReport{State: "UNAVAILABLE", RequestID: *requestID, Detail: err.Error()})
	}
	account, err := runtime.account()
	if err != nil {
		return unavailable(err)
	}
	path, err := kukuhost.DefaultHostConfigPath(account.home)
	if err != nil {
		return unavailable(err)
	}
	config, err := kukuhost.LoadHostConfig(path)
	if err != nil {
		return unavailable(err)
	}
	service, err := config.Open(account.home)
	if err != nil {
		return unavailable(err)
	}
	if *list {

		ids, err := service.Unresolved(ctx)
		if err != nil {
			return unavailable(err)
		}
		if ids == nil {
			ids = []string{}
		}
		if *asJSON {
			err = json.NewEncoder(out).Encode(struct {
				Unresolved []string `json:"unresolved"`
			}{ids})
		} else {
			for _, id := range ids {
				if _, err = fmt.Fprintln(out, id); err != nil {
					break
				}
			}
		}
		if err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	result, err := service.Reconcile(ctx, *requestID, account.name, *abandon)
	var deferred *kukuhost.ReconcileDeferred
	switch {
	case err == nil:

		return writeStonesReport(out, diag, *asJSON, stonesReport{State: string(result.State), RequestID: *requestID, Detail: result.Detail, Result: &result})
	case errors.As(err, &deferred):

		report := stonesReport{State: "UNAVAILABLE", RequestID: *requestID, Detail: deferred.Error()}
		if result.State != "" {
			report.State, report.Result = string(kukuhost.Uncertain), &result
		}
		return writeStonesReport(out, diag, *asJSON, report)
	case errors.Is(err, kukuhost.ErrNothingToReconcile):
		return writeStonesReport(out, diag, *asJSON, stonesReport{State: string(result.State), RequestID: *requestID, Detail: err.Error(), Result: &result})
	default:
		return unavailable(err)
	}
}
