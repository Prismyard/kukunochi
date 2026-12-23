package main

import (
	"context"
	"io"

	"github.com/prismyard/kukunochi/internal/kukubranch"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukuwork"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
)

var installedWorkAdmission kukulocal.AdmissionFactory
var installedBranchPromote kukubranch.Promote

func runWorkCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	return kukuwork.Run(ctx, args, guardruntime.Streams{Stdout: out, Stderr: diag}, kukuwork.Hooks{
		Admit:           installedWorkAdmission,
		ResolveNames:    resolveProfileNames,
		Promote:         installedBranchPromote,
		DiscoverProfile: func() (string, error) { return publicBoughReference("") },
	})
}
