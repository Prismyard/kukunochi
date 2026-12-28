package switchgate

import (
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// CaptureIdentity reuses the existing no-follow, retained-directory capture.
// Its digest is the canonical settings.RepositoryIdentity, including its paths.
func CaptureIdentity(root string) (IdentityFacts, error) {
	captured, err := settings.CaptureRepositoryIdentity(root)
	if err != nil {
		return IdentityFacts{}, err
	}
	raw, err := state.Encode(captured)
	if err != nil {
		return IdentityFacts{}, err
	}
	return IdentityFacts{Identity: Identity{
		Repository:   DevIno{captured.Repository.Device, captured.Repository.Inode},
		JJRepository: DevIno{captured.JJRepository.Device, captured.JJRepository.Inode},
		GitDirectory: DevIno{captured.GitDirectory.Device, captured.GitDirectory.Inode},
	}, SHA256: state.Digest(raw)}, nil
}

func matchingRow(in Inputs, lock *Lock) (*Project, string) {
	if in.RowFault != "" {
		return nil, in.RowFault
	}
	if in.Identity == nil || in.Identity.Fault != "" || !validIdentity(in.Identity.Identity) {
		for i := range lock.Projects {
			if lock.Projects[i].RepositoryRoot == in.Settings.RepositoryRoot {
				return nil, "REPOSITORY_REPLACED"
			}
		}
		return nil, "MARKER_PRESENT"
	}
	for i := range lock.Projects {
		row := &lock.Projects[i]
		if row.RepositoryRoot == in.Settings.RepositoryRoot {
			if row.Identity != in.Identity.Identity || row.RepositoryIdentitySHA256 != in.Identity.SHA256 {
				return nil, "REPOSITORY_REPLACED"
			}
			if in.Row != nil && *in.Row != *row {
				return nil, "REPOSITORY_REPLACED"
			}
			return row, ""
		}
	}
	for _, row := range lock.Projects {
		if row.Identity == in.Identity.Identity {
			return nil, "REPOSITORY_MOVED"
		}
	}
	if in.Row != nil {
		return nil, "REPOSITORY_REPLACED"
	}
	if in.Marker.State != "ENOENT" {
		return nil, "MARKER_PRESENT"
	}
	return nil, ""
}
