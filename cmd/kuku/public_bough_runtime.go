package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/switchgate"
)

type heldProjectObservation struct {
	disposition       kukusetup.PublicBoughDisposition
	mainUsable        bool
	finished          bool
	classification    boughpublic.InitState
	classificationErr error
	err               error
}

func heldResultConfiguration(result kukusetup.Result) (settings.Configuration, error) {
	ref, err := state.ParseReference(result.ProfileReference)
	if err != nil || ref != result.Profile || ref.Path+"@"+ref.SHA256 != result.ProfileReference {
		return settings.Configuration{}, errors.Join(err, errors.New("held result profile and canonical reference differ"))
	}
	return publicBoughProfile(result.ProfileReference)
}

func observeHeldProject(ctx context.Context, result kukusetup.Result, held *kukusetup.ErrPublicBoughsHeld) heldProjectObservation {
	cfg, err := heldResultConfiguration(result)
	if err != nil {
		return heldProjectObservation{err: err}
	}
	lease, release, err := receipt.AcquireExistingGenerationLease(ctx, cfg.View().Roots.Receipts)
	if err != nil {
		return heldProjectObservation{err: err}
	}
	return observeHeldProjectLease(ctx, cfg, result.Profile, held, lease, release)
}

// The final disposition is consumed only after the real read-side acquisition
// has been rechecked and released. No setup or writer is opened here.
func observeHeldProjectLease(ctx context.Context, cfg settings.Configuration, ref state.Reference, held *kukusetup.ErrPublicBoughsHeld, lease *receipt.GenerationLease, release func() error) (out heldProjectObservation) {
	if lease == nil || release == nil {
		out.err = errors.New("held-result observation requires its existing receipt lease")
		return out
	}
	defer func() {
		var contextErr error
		if ctx != nil {
			contextErr = ctx.Err()
		}
		out.err = errors.Join(out.err, contextErr, lease.Recheck(), release())
		if out.err != nil {
			out.mainUsable, out.finished = false, false
		}
	}()
	out.disposition, out.err = kukusetup.ObservePublicBoughDisposition(ctx, cfg, ref, lease)
	if !out.disposition.Valid() {
		out.err = errors.Join(out.err, errors.New("public Bough disposition is invalid"))
		return out
	}
	if held != nil && held.Check == "EXISTING_INSTALLATION_WITHOUT_ATTEMPT" {

		d := cfg.View()
		if d.RepositoryIdentity == nil {
			out.classificationErr = errors.New("repository identity is unavailable")
		} else if raw, err := state.Encode(*d.RepositoryIdentity); err != nil {
			out.classificationErr = err
		} else {
			out.classification, out.classificationErr = boughpublic.ClassifyInit(boughpublic.Roots{Boughs: d.Roots.Boughs, State: d.Roots.State, RepositorySHA256: state.Digest(raw)})
		}
		out.err = errors.Join(out.err, out.classificationErr)
		if out.disposition.Kind() == kukusetup.PublicBoughNoSetup && out.classification != boughpublic.InitNone && out.classification != boughpublic.InitLegacyOnly {
			out.err = errors.Join(out.err, errors.New("public Bough classification no longer agrees with the no-setup observation"))
		}
	}
	if out.err != nil {
		return out
	}
	switch out.disposition.Kind() {
	case kukusetup.PublicBoughNeverCreated, kukusetup.PublicBoughNoSetup:
		out.mainUsable = true
	case kukusetup.PublicBoughInitialized:
		_, _, out.err = kukulocal.PublicBoughSnapshot(ctx, cfg)
		out.mainUsable, out.finished = out.err == nil, out.err == nil
	default:
		out.err = errors.New("public Bough disposition does not admit the main line")
	}
	return out
}

const heldBoughLimit = "This is about making a copy ready for Boughs, which happens once. It does not limit creating Boughs: on a ready copy you create one whenever you need it.\n\n" +
	"A copy is made ready for Boughs by its first kuku init, or by running it again to recover a setup that the first run recorded. If the first run stops before it records the setup, or stops after it recorded that it was starting and before it had done anything toward making the copy ready, or kuku cannot prove where it stopped, the way to Boughs on that repository is a fresh copy in another folder.\n\n" +
	"In a few rare states left by an interrupted setup, the main line on that copy also waits for good. There too, a fresh copy of the repository in another folder is the way on.\n\n" +
	"Where the reason lies with this machine or this project rather than this copy, a fresh copy cannot be made ready for Boughs either. That happens when the project has been in a Stones group, when its group check cannot pass here, or when the machine is not Linux.\n\n" +
	"Moving or re-homing a copy starts its Boughs fresh: fold or retire Boughs before a planned move; otherwise restore the old location to inspect or recover the old Boughs.\n"

const heldBoughWaitRemedy = "\nWhat to do: run \"kuku init\" again. It is safe, and it never makes a second project. If setup was interrupted, that finishes it when kuku can prove where it stopped. If you restored or replaced files in kuku's folders, put them back as they were first. If it still says this, the way on for the main line is a fresh copy of the repository in another folder, unless the reason above says a fresh copy would meet it too.\n" +
	"Any Boughs already made on this copy stay with it; they do not come along to a fresh copy.\n" +
	"If this project's settings changed while setting up Boughs was unfinished, the way to Boughs is a fresh copy in another folder. On this copy the main line keeps waiting.\n"

func heldProjectReason(held *kukusetup.ErrPublicBoughsHeld, observed heldProjectObservation) string {
	if held == nil {
		return "kuku could not verify the Boughs on this copy."
	}
	check := held.Check
	var witness *switchgate.NeverEnrolledError
	if errors.As(held.Cause, &witness) && witness != nil && held.Check == witness.Reason+"/"+witness.Check {
		if witness.Reason == "ENROLLMENT_HISTORY" {
			check = "ENROLLED"
		} else if witness.Reason == "NEVER_ENROLLED_UNPROVEN" {
			check = "NEVER_ENROLLED_UNPROVEN"
		}
	}
	qhold, _ := observed.disposition.Hold()
	switch check {
	case "EXISTING_INSTALLATION_WITHOUT_ATTEMPT":
		if qhold.Reason == "LOST_RECORD" {
			return "kuku's record of setting up Boughs on this copy is missing or can't be read, so it can't tell whether a Bough was ever made here."
		}
		if observed.classificationErr != nil || qhold.Reason == "INIT_CLASSIFICATION" {
			return "kuku cannot read this copy's folders for Boughs safely, and there is no record of setting Boughs up on this copy."
		}
		switch observed.classification {
		case boughpublic.InitNone:
			return "This copy was set up without Boughs, and kuku begins making a copy ready for Boughs only when it first sets the copy up."
		case boughpublic.InitLegacyOnly:
			return "This copy already has Boughs from an earlier kuku. They are not moved automatically."
		case boughpublic.InitMarkerOnly, boughpublic.InitExactBatchUnanchored, boughpublic.InitAnchoredSeq0Exact:
			return "kuku's record of setting up Boughs on this copy is missing or can't be read, so it can't tell whether a Bough was ever made here."
		case boughpublic.InitOther:
			return "The folder kuku keeps Boughs in holds something kuku does not recognise, and there is no record of setting Boughs up on this copy."
		default:
			return "kuku could not verify the Boughs on this copy."
		}
	case "PLATFORM_UNAVAILABLE":
		if observed.mainUsable {
			return "Boughs need Linux in this build. A fresh copy on this machine does not change that."
		}
		return "Boughs need Linux in this build. A fresh copy on this machine does not get Boughs either, but its main line works."
	case "INITIAL_CUSTODY_NOT_FRESH":
		return "kuku could not confirm that the folder it keeps Boughs in was empty when this copy was first set up, so it did not make this copy ready for Boughs."
	case "STATE_CUSTODY", "BOUGHS_CUSTODY":
		return "kuku could not read this copy's folders for Boughs safely, so it did not make this copy ready for Boughs."
	case "IDENTITY_ENCODING", "PROJECT_ID", "ATTEMPT_ID", "ATTEMPT_DURABILITY", "JOURNAL_REOPEN":
		return "kuku could not complete a check it needs before making this copy ready for Boughs, so it did not start."
	case "ENROLLED", "ENROLLED_DUTY_REQUIRES_D_T2":
		if observed.disposition.Kind() == kukusetup.PublicBoughNoSetup && observed.mainUsable {
			return "This project has been part of a Stones group on this machine, so its Boughs follow the group, and that path isn't in this build yet. A fresh copy does not change that. Continue using kuku check and kuku land on main here (pass --allow-boughs-held to kuku init if a script needs exit 0), or use a separate, never-enrolled repository for local Boughs."
		}
		return "This project has been part of a Stones group on this machine, so its Boughs follow the group, and that path isn't in this build yet. A fresh copy does not get Boughs either, but its main line works. Use kuku check and kuku land on main in a fresh copy (pass --allow-boughs-held to kuku init if a script needs exit 0), or use a separate, never-enrolled repository for local Boughs."
	case "NEVER_ENROLLED_UNPROVEN":
		if observed.mainUsable && !observed.finished {
			return "kuku could not confirm that this project was never in a Stones group on this machine, so it will not create Boughs here. A fresh copy does not get past this check either. Continue using kuku check and kuku land on main here (pass --allow-boughs-held to kuku init if a script needs exit 0); to enable local Boughs, inspect the Check and Path below (for example, unexpected files or permissions under /etc/kukunochi or /var/lib/kukunochi)."
		}
		return "kuku could not confirm that this project was never in a Stones group on this machine, so it will not continue here. A fresh copy does not get Boughs either, but its main line works. Use kuku check and kuku land on main in a fresh copy (pass --allow-boughs-held to kuku init if a script needs exit 0); to enable local Boughs, inspect the Check and Path below (for example, unexpected files or permissions under /etc/kukunochi or /var/lib/kukunochi)."
	case "ATTEMPT_BINDING", "REPOSITORY_CHANGED", "HOME_CHANGED":
		return "This copy's folders, or the settings it was set up with (such as the main line's name or the Bough prefix), no longer match kuku's record of setting up Boughs here."
	case "ATTEMPT_PROFILE_CHANGED":
		return "This project's settings changed while setting up Boughs was unfinished, so kuku will not continue that setup."
	case "RETAINED_PROFILE_INVALID":
		return "kuku cannot check the settings it saved when it began setting up Boughs here."
	case "JOURNAL_WITHOUT_CURRENT_PROFILE":
		return "kuku has a record of setting up Boughs here, but this project has no current settings to go with it."
	case "ORIGIN_CHECKPOINT_MISSING":
		return "kuku's record of setting up Boughs here is incomplete, so it can't tell what was prepared."
	case "JOURNAL_UNREADABLE", "LOST_RECORD":
		return "kuku's record of setting up Boughs on this copy is missing or can't be read, so it can't tell whether a Bough was ever made here."
	case "SETUP_ORIGIN_BINDING", "SETUP_ORIGIN_CHECKPOINT", "ORIGIN_INDEX_MISMATCH":
		return "The Boughs on this copy don't match the setup kuku recorded. kuku will not continue from them."
	case "INIT_RETRY_UNCERTAIN":
		if observed.disposition.Kind() == kukusetup.PublicBoughNeverCreated || held.NoPublicBoughEverCreated {
			return "Setup had recorded that it was starting and stopped before it changed anything else for Boughs, so kuku will not start it again on this copy."
		}
		return "An earlier kuku init on this copy stopped partway, and kuku cannot prove how far it got, so it will not guess."
	case "INITIALIZE_UNCERTAIN", "PRE_INITIALIZE_RECHECK", "STARTED_DURABILITY", "INTERRUPTED":
		if observed.disposition.Kind() == kukusetup.PublicBoughNeverCreated || held.NoPublicBoughEverCreated {
			return "Setup stopped after writing its record and before it changed anything else for Boughs. Running kuku init again tells you whether it can continue."
		}
		if qhold.Reason == "SETUP_RECOVERY_REQUIRED" {
			return "Setup stopped partway through making this copy ready for Boughs. Run kuku init again: it finishes the setup if it can prove where it stopped, and says so if it cannot. Until then the main line waits."
		}
		return "An earlier kuku init on this copy stopped partway, and kuku cannot prove how far it got, so it will not guess."
	case "INIT_CLASSIFICATION":
		return "An earlier kuku init on this copy stopped partway, and kuku cannot prove how far it got, so it will not guess."
	case "SETUP_RECOVERY_REQUIRED":
		return "Setup stopped partway through making this copy ready for Boughs. Run kuku init again: it finishes the setup if it can prove where it stopped, and says so if it cannot. Until then the main line waits."
	default:
		return "kuku could not verify the Boughs on this copy."
	}
}

func writeHeldProjectDiagnostic(diag io.Writer, retained *retainedPublicBoughHold, observed heldProjectObservation) error {
	if retained == nil || retained.held == nil {
		return errors.New("held setup reporting result is unavailable")
	}
	held := retained.held
	message := "Your settings are saved, but on this copy both Boughs and the main line are waiting.\n\nA Bough keeps some folders to itself. Until kuku can be sure which folders those are, it will not let the main line change any folder, because it might be one of them. It will not guess.\nNothing was shared. Your files and commits are untouched. Only kuku's commands that change the main line wait: \"kuku land\", \"kuku rollback\" and \"kuku qualify\".\n"
	if !retained.saved {
		message = "On this copy both Boughs and the main line are waiting.\n"
	}
	if observed.finished {
		message = "Setup is complete, and this copy is ready for Boughs.\nThe main line works: \"kuku land\" lands as before.\nThe last step of this run did not finish. Run \"kuku init\" again to complete it. It is safe, and it never makes a second project.\n"
	} else if observed.mainUsable {
		message = "Setup is complete for the main line, not for Boughs: they are waiting on this copy.\n\nThe main line works: \"kuku land\" lands as before.\nBoughs cannot be created on this copy yet. Nothing was shared.\nkuku begins making a copy ready for Boughs only when it first sets the copy up. Running \"kuku init\" again is safe, never makes a second project, and tells you whether this copy can still get them. If it cannot, the way to Boughs is a fresh copy of the repository in another folder, unless the reason below says a fresh copy does not change it.\n"
	}
	if _, err := fmt.Fprint(diag, message); err != nil {
		return err
	}
	if !observed.finished {
		if _, err := fmt.Fprintln(diag, heldProjectReason(held, observed)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(diag, "Path: %s\nCheck: %s\n", strconv.QuoteToGraphic(held.Path), strconv.QuoteToGraphic(held.Check)); err != nil {
		return err
	}
	if held.NoPublicBoughEverCreated {
		if now, ok := observed.disposition.Hold(); ok {
			second := &kukusetup.ErrPublicBoughsHeld{Path: now.Path, Check: now.Reason}
			if _, err := fmt.Fprintf(diag, "Checking again now: %s\nPath: %s\nCheck: %s\n", heldProjectReason(second, observed), strconv.QuoteToGraphic(now.Path), strconv.QuoteToGraphic(now.Check)); err != nil {
				return err
			}
		}
	}
	if !observed.mainUsable {
		freshHold, _ := observed.disposition.Hold()
		if held.Check == "INITIAL_CUSTODY_NOT_FRESH" || held.Check == "EXISTING_INSTALLATION_WITHOUT_ATTEMPT" && (observed.classificationErr != nil || freshHold.Reason == "INIT_CLASSIFICATION") {
			if _, err := fmt.Fprintln(diag, "If a folder above it has the setgid bit, every new copy inherits it: clear that bit first."); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprint(diag, heldBoughWaitRemedy); err != nil {
			return err
		}
	}
	if !observed.finished {
		if _, err := fmt.Fprint(diag, "\n"+heldBoughLimit); err != nil {
			return err
		}
	}
	if retained.persistenceErr != nil {
		if _, err := fmt.Fprintf(diag, "Could not confirm complete project settings/trust persistence: %s\n", strconv.QuoteToGraphic(retained.persistenceErr.Error())); err != nil {
			return err
		}
	}
	if observed.err != nil {
		_, err := fmt.Fprintf(diag, "Observation: %s\n", strconv.QuoteToGraphic(observed.err.Error()))
		return err
	}
	return nil
}

type publicBoughDiagnosticError struct {
	code  string
	fix   string
	cause error
}

func (e *publicBoughDiagnosticError) Error() string { return e.cause.Error() }
func (e *publicBoughDiagnosticError) Unwrap() error { return e.cause }

func diagnoseUninitializedPublicBoughs(ctx context.Context, cfg settings.Configuration, profileRef, action string, snapErr error) *publicBoughDiagnosticError {
	return diagnoseUninitializedPublicBoughsWith(ctx, cfg, profileRef, action, snapErr, runtime.GOOS, switchgate.CaptureNeverEnrolled)
}

// diagnoseUninitializedPublicBoughsWith distinguishes an uninitialized public
// Bough copy (InitNone / InitLegacyOnly) from an interrupted or damaged store,
// without creating any files, directories, or locks.
func diagnoseUninitializedPublicBoughsWith(
	ctx context.Context,
	cfg settings.Configuration,
	profileRef, action string,
	snapErr error,
	platform string,
	neverEnrolled func(context.Context, string) (*switchgate.NeverEnrolledWitness, error),
) *publicBoughDiagnosticError {
	var fault *boughpublic.Fault
	if !errors.As(snapErr, &fault) || fault == nil || fault.Code != "INCOMPLETE" || fault.Reason != "public store" {
		return nil
	}
	d := cfg.View()
	if d.RepositoryIdentity == nil {
		return nil
	}
	raw, err := state.Encode(*d.RepositoryIdentity)
	if err != nil {
		return nil
	}
	roots := boughpublic.Roots{Boughs: d.Roots.Boughs, State: d.Roots.State, RepositorySHA256: state.Digest(raw)}
	initState, classErr := boughpublic.ClassifyInit(roots)
	if classErr != nil || (initState != boughpublic.InitNone && initState != boughpublic.InitLegacyOnly) {
		return nil
	}
	const prefix = "Boughs are not initialized on this copy (no public Bough store exists; nothing was changed). "
	if platform != "linux" {
		return &publicBoughDiagnosticError{
			code:  "BOUGH_NOT_INITIALIZED",
			cause: errors.New(prefix + "Boughs need Linux in this build."),
			fix:   "no Bough operation was started, so do not run kuku bough recover; the main line still works here, and local Boughs require Linux",
		}
	}
	if initState == boughpublic.InitLegacyOnly {
		return &publicBoughDiagnosticError{
			code:  "BOUGH_NOT_INITIALIZED",
			cause: errors.New(prefix + "This copy already has Boughs from an earlier kuku; they are not moved automatically."),
			fix:   "no Bough operation was started, so do not run kuku bough recover; the main line still works here, and public Boughs require a fresh copy of the repository in another folder",
		}
	}
	if ref, parseErr := state.ParseReference(profileRef); parseErr == nil {
		if lease, release, leaseErr := receipt.AcquireExistingGenerationLease(ctx, d.Roots.Receipts); leaseErr == nil {
			disp, dispErr := kukusetup.ObservePublicBoughDisposition(ctx, cfg, ref, lease)
			recheckErr := errors.Join(lease.Recheck(), release())
			if recheckErr == nil && disp.Kind() == kukusetup.PublicBoughHeld {
				if hold, ok := disp.Hold(); ok {
					held := &kukusetup.ErrPublicBoughsHeld{Path: hold.Path, Check: hold.Check, Cause: dispErr}
					reason := heldProjectReason(held, heldProjectObservation{disposition: disp})
					return &publicBoughDiagnosticError{
						code:  "BOUGH_NOT_INITIALIZED",
						cause: fmt.Errorf("%s%s (Check: %s, Path: %s)", prefix, reason, strconv.QuoteToGraphic(hold.Check), strconv.QuoteToGraphic(hold.Path)),
						fix:   "no Bough operation was started, so do not run kuku bough recover; run kuku init to inspect why Boughs are held on this copy",
					}
				}
			}
		}
	}
	if neverEnrolled != nil {
		w, wErr := neverEnrolled(ctx, roots.RepositorySHA256)
		if w != nil {
			_ = w.Close()
		}
		if wErr != nil {
			held := &kukusetup.ErrPublicBoughsHeld{Path: d.Roots.State, Check: "NEVER_ENROLLED_UNPROVEN", Cause: wErr}
			var ne *switchgate.NeverEnrolledError
			if errors.As(wErr, &ne) && ne != nil {
				held.Path = ne.Path
				held.Check = ne.Reason + "/" + ne.Check
			}
			reason := heldProjectReason(held, heldProjectObservation{mainUsable: true})
			return &publicBoughDiagnosticError{
				code:  "BOUGH_NOT_INITIALIZED",
				cause: fmt.Errorf("%s%s (Check: %s, Path: %s)", prefix, reason, strconv.QuoteToGraphic(held.Check), strconv.QuoteToGraphic(held.Path)),
				fix:   "no Bough operation was started, so do not run kuku bough recover; run kuku init to inspect the init-time Bough hold on this copy. The main line still works, and Boughs cannot be created on a machine or project that does not pass the Stones-group check",
			}
		}
	}
	fix := "no Bough operation was started, so do not run kuku bough recover; run kuku init to inspect Bough readiness on this copy, or initialize a fresh copy of the repository in another folder for Boughs"
	if action == "list" || action == "show" {
		fix = "this copy has no initialized Bough store; run kuku init to inspect Bough readiness on this copy, or initialize a fresh copy of the repository in another folder for Boughs"
	}
	return &publicBoughDiagnosticError{
		code:  "BOUGH_NOT_INITIALIZED",
		cause: errors.New(prefix + "This copy was set up without Boughs, and kuku begins making a copy ready for Boughs only when it first sets the copy up."),
		fix:   fix,
	}
}
