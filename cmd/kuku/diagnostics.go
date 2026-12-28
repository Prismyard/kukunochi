package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukucheck"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/nativehelperport"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type diagnosticLine struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
}

type diagnosticReport struct {
	Schema      string           `json:"schema"`
	Profile     string           `json:"profile"`
	ReadOnly    bool             `json:"read_only"`
	Main        string           `json:"main,omitempty"`
	Finished    string           `json:"finished,omitempty"`
	LandCommand string           `json:"land_command,omitempty"`
	Lines       []diagnosticLine `json:"lines"`
}

func runDiagnostics(ctx context.Context, args []string, out, diag io.Writer) int {
	command := args[0]
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reference := fs.String("profile", "", "immutable settings FILE@SHA256")
	asJSON := fs.Bool("json", false, "write observations as JSON")
	var root, proxy, closure string
	if command == "doctor" {
		for key, dst := range map[string]*string{"cargo-root": &root, "proxy-sha256": &proxy, "closure-sha256": &closure} {
			fs.Func(key, "Cargo toolchain measurement", func(v string) error {
				if *dst != "" || v == "" {
					return errors.New("expected one nonempty value")
				}
				*dst = v
				return nil
			})
		}
	}
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp(command))
		}
		return usageRefusal(diag, err.Error(), "run kuku "+command+" --help")
	}
	if fs.NArg() != 0 {
		return usageRefusal(diag, command+" takes no positional arguments", "run kuku "+command+" --help")
	}
	profiled := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "profile" {
			profiled = true
		}
	})
	if root != "" || proxy != "" || closure != "" {
		if profiled || root == "" || (proxy == "") != (closure == "") {
			return usageRefusal(diag, "invalid Cargo diagnostic options", "supply --cargo-root alone or with both digests, without --profile")
		}
		return diagnoseCargo(ctx, root, proxy, closure, *asJSON, out, diag)
	}
	if !profiled {

		discovered, err := publicBoughReference("")
		if err != nil {
			return boughFailure(diag, "PROJECT_CONFIG_REFUSED", err, "run from a trusted kuku init project or pass --profile FILE@SHA256")
		}
		*reference = discovered
	}
	ref, err := state.ParseReference(*reference)
	if err != nil {
		return usageRefusal(diag, "invalid --profile: "+err.Error(), "pass the exact FILE@SHA256 reference printed by kuku init")
	}
	report := diagnosticReport{Schema: "kuku." + command + ".v1", Profile: *reference, ReadOnly: true, Lines: []diagnosticLine{}}
	configuration, err := settings.Load(ref)
	if err != nil {
		report.Lines = append(report.Lines, diagnosticLine{"profile", "PROBLEM", err.Error(), "run kuku init again, then pass its exact FILE@SHA256 reference"})
	} else {
		collectDiagnostics(ctx, command, configuration, *reference, &report)
	}
	if *asJSON {
		err = json.NewEncoder(out).Encode(report)
	} else {
		err = writeDiagnosticText(out, report)
	}
	if err != nil {
		return reportWriteFailure(diag, err)
	}
	for _, line := range report.Lines {
		if line.Status == "PROBLEM" || line.Status == "UNAVAILABLE" {
			return 1
		}
	}
	return 0
}

func collectDiagnostics(ctx context.Context, command string, configuration settings.Configuration, reference string, report *diagnosticReport) {
	d := configuration.View()
	init := reinitializeCommand(d)
	add := func(name string, err error, healthy, fix string) bool {
		line := diagnosticLine{Name: name, Status: "OK", Message: healthy}
		if err != nil {
			line.Status, line.Message, line.Fix = "PROBLEM", diagnosticError(err), fix
		}
		report.Lines = append(report.Lines, line)
		return err == nil
	}
	if d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.JJ.Provenance != settings.LocalBytePin {
		add("profile", errors.New("diagnostics require a local Kukunochi profile"), "", "run kuku init for this repository and pass its new profile reference")
		return
	}
	if command == "doctor" {
		report.Lines = append(report.Lines, checkStorage(os.TempDir()))
	}
	var repoErr error
	if d.RepositoryIdentity == nil {
		repoErr = errors.New("profile has no repository identity")
	} else {
		repoErr = settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity)
	}
	repoOK := add("repository", repoErr, d.Roots.Repository+" is a colocated Jujutsu/Git repository", init)
	homeErr := settings.VerifyConfigHome(d)
	homeUsable := homeErr == nil
	homeFix := init
	if homeErr == nil && d.ConfigHomeIdentity.Mode&0077 != 0 {
		homeErr = errors.New("kuku's settings folder is accessible to other users")
		homeFix = "chmod 700 " + shellWord(d.ConfigHome) + "; " + init
	}
	add("folder", homeErr, "kuku's private settings folder is "+d.ConfigHome, homeFix)
	toolOK := add("jj", settings.VerifyLocalToolchain(configuration), d.JJ.Binary+"; "+d.JJ.Version+" (tested: "+kukulocal.QualifiedJJ+")", init)
	if toolOK && d.JJ.Version != kukulocal.QualifiedJJ {
		report.Lines[len(report.Lines)-1] = diagnosticLine{"jj", "NOTICE", d.JJ.Version + "; this release was tested with " + kukulocal.QualifiedJJ, init}
	}
	path, err := configuration.ExecutionPath()
	if err != nil || !repoOK || !homeUsable || !toolOK {
		return
	}
	environment := []string{"PATH=" + path, "HOME=" + d.ConfigHome, "LC_ALL=C", "TZ=UTC"}
	protected, err := nativehelperport.ProtectedProfile(d.Lines().Primary, d.Lines().BoughPrefix)
	if err == nil {
		_, err = (nativehelperport.ConfigSource{Environment: environment}).Capture(d.Roots.Repository, protected)
	}

	if !add("settings", err, "kuku's existing Jujutsu settings can be read", init) {
		return
	}
	reader := jj.Reader{Executable: d.JJ.Binary, Env: environment, Dir: d.Roots.Repository}
	observer := kukulocal.ReadOnlyObserver(configuration, reader)
	tip, err := observer.ObserveTip(ctx)
	primary := d.Lines().Primary
	if err == nil && tip.Primary != tip.Git {
		err = errors.New(primary + " is at " + tip.Primary + " but " + primary + "@git is at " + tip.Git)
	}
	healthy := primary + " and " + primary + "@git agree at " + tip.Primary
	if observer.PhysicalGit != nil {
		healthy = primary + ", " + primary + "@git and physical Git agree at " + tip.Primary
	}
	recoveryFix := diagnosticRecoveryFix(d.JJ.Provenance, reference)
	if !add(primary, err, healthy, "inspect jj -R "+shellWord(d.Roots.Repository)+" bookmark list "+shellWord(primary)+" --all-remotes and the physical Git ref; reconcile the intended tip, then "+recoveryFix) {
		return
	}
	report.Main = tip.Primary
	originLabel := primary + " origin"
	origin, originErr := kukulocal.DiagnosticTipOriginObserved(ctx, configuration, tip, reader)
	originOK := originErr == nil && origin != kukulocal.TipExternal
	if originErr != nil {
		add(originLabel, originErr, "", diagnosticOriginFix(originErr, d.Roots.Receipts, recoveryFix))
	} else if origin == kukulocal.TipExternal {
		report.Lines = append(report.Lines, diagnosticLine{originLabel, "NOTICE", kukulocal.ExternalTipNotice(primary, tip.Primary), recoveryFix})
	} else if origin == kukulocal.TipAtInit {
		add(originLabel, nil, "this tip was recorded at init", "")
	} else if origin == kukulocal.TipLegacy {
		report.Lines = append(report.Lines, diagnosticLine{originLabel, "NOTICE", "legacy profile: JJ reference agreement is available, but the complete physical Git and original-operation history proof is not established", init})
	} else {
		add(originLabel, nil, "a validated Kuku receipt and protected-line operation history name this tip", "")
	}
	collectBoughDiagnostics(ctx, configuration, reference, report)
	if command == "status" {
		collectFinished(ctx, reader, d, tip.Operation, reference, report)
		if !originOK {
			report.LandCommand = ""
		}
		return
	}
	values, err := (nativehelperport.ConfigSource{Environment: environment}).ObserveConfigStrings(d.Roots.Repository, []string{"user", "name"}, []string{"user", "email"})
	if err == nil && (strings.TrimSpace(values[0]) == "" || strings.TrimSpace(values[1]) == "") {
		err = errors.New("kuku's Jujutsu identity needs a non-empty name and email")
	}
	add("identity", err, "kuku's Jujutsu name and email are non-empty", init)
	for _, set := range d.Qualification.CheckSets {
		for _, check := range set.Checks {
			executed, _, err := kukulocal.CheckCommand(check.Argv, []string{})
			if err == nil {
				err = kukucheck.ConcreteTool(executed[0])
			}
			if err == nil {
				var digest string
				digest, err = qualification.ExecutableDigest(executed[0])
				if err == nil && digest != check.SHA256 {
					err = errors.New("check executable bytes changed")
				}
			}
			if pin, ok := d.CheckInterpreters[check.ID]; err == nil && ok {
				_, interpreter, code := qualification.AdviceCommand(executed)
				if code != "" || interpreter != pin.Path {
					err = errors.New("consented check interpreter path changed")
				} else if digest, pinErr := qualification.ExecutableDigest(interpreter); pinErr != nil || digest != pin.SHA256 {
					err = errors.New("consented check interpreter bytes changed")
				} else {
					err = kukucheck.ConcreteTool(interpreter)
				}
			}
			add("check", err, "check executable and configured interpreter pins still match: "+strings.Join(check.Argv, " "), init)
		}
	}
	alias := "bookmarks(exact:" + strconv.Quote(d.Lines().Primary) + ")"
	values, err = (nativehelperport.ConfigSource{Environment: os.Environ()}).ObserveConfigStrings(d.Roots.Repository, []string{"revset-aliases", "trunk()"})
	if err == nil && values[0] != alias {
		err = errors.New("your everyday jj does not have trunk() set to " + alias)
	}
	add("trunk()", err, "your everyday jj sees trunk() = "+alias, "jj -R "+shellWord(d.Roots.Repository)+" config set --repo "+shellWord(`revset-aliases."trunk()"`)+" "+shellWord(alias))
}

// Doctor stays observational. An access check, a filesystem snapshot and
// this process's inherited limit cannot prove that a future build will fit.
func checkStorage(root string) diagnosticLine {
	problem := func(err error) diagnosticLine {
		return diagnosticLine{"temporary storage", "PROBLEM", "TMPDIR " + root + ": " + err.Error(), kukucheck.StorageFix}
	}
	info, err := os.Stat(root)
	if err != nil {
		return problem(err)
	}
	if !filepath.IsAbs(root) || !info.IsDir() {
		return problem(errors.New("private checks need an absolute directory"))
	}
	if err := syscall.Access(root, 3); err != nil {
		return problem(err)
	}
	var disk syscall.Statfs_t
	if err := syscall.Statfs(root, &disk); err != nil {
		return problem(err)
	}
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		return problem(err)
	}
	return storageCapacity(root, disk, storageFileSizeLimit(limit.Cur))
}

func storageCapacity(root string, disk syscall.Statfs_t, limit uint64) diagnosticLine {
	block := sysport.FragmentSize(&disk)
	if block <= 0 {
		block = int64(disk.Bsize)
	}
	line := diagnosticLine{Name: "temporary storage", Status: "OK", Message: "TMPDIR " + root}
	if block <= 0 || disk.Bavail > ^uint64(0)/uint64(block) {
		line.Status, line.Fix = "UNAVAILABLE", kukucheck.StorageFix
		line.Message += " has no usable capacity reading"
		return line
	}
	available := disk.Bavail * uint64(block)
	line.Message += fmt.Sprintf(" has %d available bytes", available)
	if limit != ^uint64(0) {
		line.Message += fmt.Sprintf(", file size limit %d bytes", limit)
	}
	switch {
	case disk.Flags&1 != 0:
		line.Status, line.Message = "PROBLEM", line.Message+" on a read-only filesystem"
	case available == 0 || disk.Files > 0 && disk.Ffree == 0 || limit == 0:
		line.Status, line.Message = "PROBLEM", line.Message+" and cannot stage ordinary check files"
	case limit != ^uint64(0) || available < uint64(bundle.DefaultPortableMaxBytes):
		line.Status, line.Message = "NOTICE", line.Message+". Verify the tree and build output fit these machine limits"
	}
	if line.Status != "OK" {
		line.Fix = kukucheck.StorageFix
	}
	return line
}

func collectFinished(ctx context.Context, reader jj.Reader, d settings.DTO, operation, reference string, report *diagnosticReport) {
	cwd, err := os.Getwd()
	var workspace string
	if err == nil {
		_, workspace, err = kukulocal.CallerDirectory(cwd, d.Roots.Repository)
	}
	if workspace == "" {
		workspace = d.Roots.Repository
	}
	rooms, roomErr := reader.RegisteredRoomsDiagnosed(ctx, d.Roots.Repository, operation)
	registered := false
	for _, room := range rooms {
		registered = registered || room.Root != nil && *room.Root == workspace
	}
	if err == nil && roomErr == nil && !registered {
		err = errors.New("invoke status from a workspace registered in the selected repository")
	}
	if err == nil {
		err = roomErr
	}
	if err == nil && workspace != d.Roots.Repository {
		var protected string
		protected, err = nativehelperport.ProtectedProfile(d.Lines().Primary, d.Lines().BoughPrefix)
		if err == nil {
			_, err = (nativehelperport.ConfigSource{Environment: reader.Env}).Capture(workspace, protected)
		}
	}
	var raw, diagnostic []byte
	if err == nil {
		raw, diagnostic, err = reader.QueryWithDiagnostics(ctx, workspace, operation, "log", "--no-graph", "-r", "@-", "-T", `commit_id ++ "\n"`)
	}
	finished := strings.TrimSuffix(string(raw), "\n")
	if err == nil && (len(diagnostic) != 0 || !state.Hex(finished, 40)) {
		err = errors.New("@- does not name exactly one finished commit")
	}
	if err != nil {
		report.Lines = append(report.Lines, diagnosticLine{"finished", "PROBLEM", diagnosticError(err), "run jj describe -m 'what changed', then jj new; run kuku status --profile " + shellWord(reference)})
		return
	}
	report.Finished = finished
	if finished == report.Main {
		report.Lines = append(report.Lines, diagnosticLine{"finished", "NOTICE", "nothing to land: @- is already main", "finish your change with jj describe -m 'what changed' and jj new, then run kuku status --profile " + shellWord(reference)})
		return
	}
	report.LandCommand = "kuku land --profile " + shellWord(reference) + " --expected " + report.Main + " " + finished
}

func collectBoughDiagnostics(ctx context.Context, configuration settings.Configuration, reference string, report *diagnosticReport) {
	legacy, err := kukulocal.LegacyPrimary(configuration)
	if err != nil {
		report.Lines = append(report.Lines, diagnosticLine{
			Name:    "boughs",
			Status:  "PROBLEM",
			Message: diagnosticError(err),
			Fix:     "inspect public Bough custody before running Bough or primary-line commands",
		})
		return
	}
	if legacy {
		return
	}
	roots, snapshot, snapErr := kukulocal.PublicBoughSnapshot(ctx, configuration)
	if snapErr != nil {
		report.Lines = append(report.Lines, diagnosticLine{
			Name:    "boughs",
			Status:  "PROBLEM",
			Message: diagnosticError(snapErr),
			Fix:     "inspect public Bough custody or run kuku bough list --profile " + shellWord(reference),
		})
		return
	}
	gens := snapshot.Generations()
	if len(gens) == 0 {
		report.Lines = append(report.Lines, diagnosticLine{
			Name:    "boughs",
			Status:  "OK",
			Message: "public Bough store initialized; 0 live Boughs",
		})
		return
	}
	var names []string
	var incomplete []publicBoughRow
	for _, g := range gens {
		row := publicBoughInspection(g, roots)
		names = append(names, row.Name)
		if row.Phase != "complete" {
			incomplete = append(incomplete, row)
		}
	}
	sort.Strings(names)
	if len(incomplete) > 0 {
		for _, row := range incomplete {
			report.Lines = append(report.Lines, diagnosticLine{
				Name:    "boughs",
				Status:  "PROBLEM",
				Message: fmt.Sprintf("Bough %s is in incomplete phase %s (%s)", row.Name, row.Phase, row.Operation),
				Fix:     row.Recovery,
			})
		}
		return
	}
	report.Lines = append(report.Lines, diagnosticLine{
		Name:    "boughs",
		Status:  "OK",
		Message: fmt.Sprintf("%d live Bough(s): %s", len(names), strings.Join(names, ", ")),
	})
}

func reinitializeCommand(d settings.DTO) string {
	tool := d.JJ.Binary
	if d.JJ.LocalReceipt != nil {
		if raw, err := d.JJ.LocalReceipt.Read(64 << 10); err == nil {
			var record settings.LocalJJReceipt
			if state.Decode(raw, &record) == nil && record.SourcePath != "" {
				tool = record.SourcePath
			}
		}
	}
	command := "kuku init --repo " + shellWord(d.Roots.Repository) + " --home " + shellWord(d.ConfigHome) + " --jj " + shellWord(tool)
	for _, set := range d.Qualification.CheckSets {
		if len(set.Checks) > 0 && len(set.Checks[0].Argv) > 0 {
			argv := set.Checks[0].Argv
			command += " --check-tool " + shellWord(argv[0])
			for _, arg := range argv[1:] {
				command += " --check-arg " + shellWord(arg)
			}
			break
		}
	}
	if d.Qualification.Qualification != nil && d.Qualification.Qualification.GreenReuse != "" {
		command += " --green-reuse"
	}
	if d.JJGuards != nil {
		command += " --jj-guards"
		if d.JJGuards.Git != nil {
			command += " --git " + shellWord(d.JJGuards.Git.Path)
		}
	}
	return command
}

func shellWord(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func diagnosticRecoveryFix(provenance, reference string) string {
	rollback := "run kuku rollback --profile " + shellWord(reference) + " --expected FULL_TIP_ID --to FULL_GOOD_ID"
	if provenance != settings.LocalBytePin {
		return "this signed profile has no qualify adapter; " + rollback + "; use full commit IDs, then re-land the intended change normally"
	}
	return "run kuku qualify --profile " + shellWord(reference) + " or " + rollback
}

func diagnosticOriginFix(originErr error, receiptsRoot, recoveryFix string) string {
	var legacy interface{ LegacyRootTransactions() []string }
	if errors.As(originErr, &legacy) {
		return kukulocal.LegacyRootRecoveryRemedy(originErr)
	}
	if errors.Is(originErr, receipt.ErrReceiptValidation) ||
		errors.Is(originErr, receipt.ErrReceiptRecordUnsafe) ||
		errors.Is(originErr, receipt.ErrReceiptRootUnreadable) ||
		errors.Is(originErr, receipt.ErrReceiptInventory) {
		if strings.Contains(originErr.Error(), "unknown effects") {
			return "the retained local receipt history is held after an uncertain mutation attempt in " + shellWord(receiptsRoot) + "; inspect and preserve the retained intent and terminal receipts (see kuku help receipt); kuku qualify and kuku rollback refuse held history, so do not replay, delete receipts, or force refs"
		}
		return "the retained local receipt history is held in " + shellWord(receiptsRoot) + "; inspect and preserve the retained intent and terminal receipts (see kuku help receipt); kuku qualify and kuku rollback refuse held history, so do not delete receipts or force refs"
	}
	if errors.Is(originErr, jj.ErrProtectedHistory) {
		return "inspect the retained guard history; " + recoveryFix
	}
	return "inspect the retained guard history and reported origin error before retrying (see kuku help receipt)"
}

func diagnosticError(err error) string {
	var diagnostic interface{ Diagnostic() []byte }
	if errors.As(err, &diagnostic) {
		return err.Error() + ": " + string(diagnostic.Diagnostic())
	}
	return err.Error()
}

func writeDiagnosticText(out io.Writer, report diagnosticReport) error {
	for _, line := range report.Lines {
		message := line.Message
		if _, err := fmt.Fprintf(out, "%s %s: %s", line.Status, line.Name, strconv.QuoteToGraphic(message)); err != nil {
			return err
		}
		if line.Fix != "" {
			if _, err := fmt.Fprintf(out, "; fix: %s", line.Fix); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(out); err != nil {
			return err
		}
	}
	if report.Finished != "" {
		if _, err := fmt.Fprintln(out, "finished @-:", report.Finished); err != nil {
			return err
		}
	}
	if report.LandCommand != "" {
		_, err := fmt.Fprintln(out, report.LandCommand)
		return err
	}
	return nil
}

func diagnoseCargo(ctx context.Context, root, proxy, closure string, asJSON bool, out, diag io.Writer) int {
	for _, digest := range []string{proxy, closure} {
		if digest != "" && (len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "") {
			return usageRefusal(diag, "invalid Cargo digest", "use 64 lowercase hexadecimal digits per digest")
		}
	}
	measurement, err := qualification.InspectCargo(ctx, root)
	code, status := 0, "MEASURED"
	switch {
	case err != nil:
		code, status = 1, "CARGO_TOOLCHAIN_UNAVAILABLE"
	case proxy != "":
		switch {
		case proxy != measurement.ProxySHA256:
			code, status = 1, "CARGO_PROXY_DRIFT"
		case closure != measurement.ClosureSHA256:
			code, status = 1, "CARGO_CLOSURE_DRIFT"
		default:
			status = "MATCH"
		}
	}
	if asJSON {
		err = json.NewEncoder(out).Encode(struct {
			Schema      string                       `json:"schema"`
			Status      string                       `json:"status"`
			Measurement qualification.CargoToolchain `json:"measurement"`
		}{"kuku.doctor-cargo.v1", status, measurement})
	} else {
		_, err = fmt.Fprintf(out, "%s proxy_sha256=%s closure_sha256=%s files=%d\n", status, measurement.ProxySHA256, measurement.ClosureSHA256, measurement.Files)
	}
	if err != nil {
		return reportWriteFailure(diag, err)
	}
	if code != 0 {
		fmt.Fprintln(diag, "fix: check the installed Cargo proxy and the selected Rust bin, lib and libexec trees against a trusted installation")
	}
	return code
}
