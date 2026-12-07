package main

import (
	"context"
	"fmt"
	"io"

	"github.com/prismyard/kukunochi/internal/kukubranch"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukuwork"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
)

var installedWorkAdmission kukulocal.AdmissionFactory
var installedBranchPromote kukubranch.Promote

func runWorkCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) >= 3 && args[0] == "branch" && args[1] == "promote" {
		fmt.Fprintln(diag, "kuku: BOUGH_SCOPE_UNVERIFIED: branch promotion requires serialized primary scope admission before its promotion intent")
		return 1
	}
	return kukuwork.Run(ctx, args, guardruntime.Streams{Stdout: out, Stderr: diag}, kukuwork.Hooks{Admit: installedWorkAdmission, Promote: installedBranchPromote})
}

