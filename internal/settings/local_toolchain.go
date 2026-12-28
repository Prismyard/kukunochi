package settings

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

const LocalBytePin = "local-byte-pin-v1"
const LocalJJReceiptSchema = "kuku.local-tool-retention.v1"

// LocalJJReceipt makes no package-signature or upstream provenance claim.
// The operator selected these locally measured bytes for this node.
type LocalJJReceipt struct {
	Schema               string `json:"schema"`
	Authority            bool   `json:"authority"`
	Kind                 string `json:"kind"`
	Node                 string `json:"node"`
	SourcePath           string `json:"source_path"`
	Binary               Tool   `json:"binary"`
	Version              string `json:"version"`
	UpstreamVerification string `json:"upstream_verification"`
}

type LocalToolchainError struct{ Cause error }

func (e *LocalToolchainError) Error() string {
	return "local byte-pinned toolchain refused: " + e.Cause.Error()
}
func (e *LocalToolchainError) Unwrap() error { return e.Cause }
func (*LocalToolchainError) StopsJJ() bool   { return true }

func validateLocalJJSettings(d DTO) error {
	j := d.JJ
	if j.Provenance == "" {
		if j.LocalReceipt != nil {
			return errors.New("signed JJ settings cannot carry a local byte-retention receipt")
		}
		return nil
	}
	if j.Provenance != LocalBytePin || d.Policy != "wild" || d.Mode() != LandingLocal || !absolute(j.Binary) || !strings.HasPrefix(j.Binary, d.Roots.Install+"/") || !state.Hex(j.BinarySHA256, 64) || !strings.HasPrefix(j.Version, "jj ") || len(j.Version) > 128 || strings.ContainsAny(j.Version, "\x00\r\n") || j.LocalReceipt == nil || !absolute(j.LocalReceipt.Path) || !strings.HasPrefix(j.LocalReceipt.Path, d.Roots.Install+"/") || !state.Hex(j.LocalReceipt.SHA256, 64) || j.PackageSHA256 != "" || j.SignatureSHA256 != "" || j.PackageName != "" || len(j.Members) != 0 {
		return errors.New("local JJ requires explicit retained byte pins, an honest local receipt, and no signed-package claims")
	}
	return nil
}

func VerifyLocalToolchain(configuration Configuration) error {
	fail := func(err error) error { return &LocalToolchainError{Cause: err} }
	d := configuration.View()
	if d.JJ.Provenance != LocalBytePin {
		return fail(errors.New("the portable path requires local-byte-pin-v1 provenance"))
	}
	if err := validateLocalJJSettings(d); err != nil {
		return fail(err)
	}
	raw, err := d.JJ.LocalReceipt.Read(64 << 10)
	if err != nil {
		return fail(err)
	}
	var receipt LocalJJReceipt
	if err := state.Decode(raw, &receipt); err != nil {
		return fail(err)
	}
	node, err := os.Hostname()
	if err != nil {
		return fail(err)
	}
	canonical, err := state.Encode(receipt)
	if err != nil || string(canonical) != string(raw) || receipt.Schema != LocalJJReceiptSchema || receipt.Authority || receipt.Kind != "jj" || receipt.Node != node || !absolute(receipt.SourcePath) || receipt.Binary.Path != d.JJ.Binary || receipt.Binary.SHA256 != d.JJ.BinarySHA256 || receipt.Version != d.JJ.Version || receipt.UpstreamVerification != "not-performed" {
		return fail(errors.New("the local retention record differs from the exact selected tool, version or node"))
	}
	jjDigest, err := state.DigestExecutable(filepath.Dir(d.JJ.Binary), filepath.Base(d.JJ.Binary), 256<<20)
	if err != nil || jjDigest != d.JJ.BinarySHA256 {
		return fail(fmt.Errorf("retained JJ executable bytes or custody changed: %v", err))
	}
	if d.JJGuards != nil && d.JJGuards.Git != nil {
		pin := d.JJGuards.Git
		gitDigest, err := state.DigestExecutable(filepath.Dir(pin.Path), filepath.Base(pin.Path), 256<<20)
		if err != nil || gitDigest != pin.SHA256 {
			return fail(errors.New("retained Git executable bytes or custody changed"))
		}
	}
	return nil
}
