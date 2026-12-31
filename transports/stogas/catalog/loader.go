package catalog

import (
	"bytes"
	"crypto/sha512"
	"embed"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sync/atomic"
	"time"
)

const (
	catalogSchema       = "stogas.catalog.v1"
	catalogPartSchema   = "stogas.catalog.part.v1"
	catalogChainsSchema = "stogas.catalog.chains.v1"
	// Evidence approves a release by the digest of its root, and the root names each file by
	// digest and size. The build refuses a larger root, part, file of chain hashes or catalog, so
	// the gateway refuses one before it downloads it.
	rootSizeLimit     = 16 * 1024 * 1024
	partSizeLimit     = 1024 * 1024
	chainsSizeLimit   = 32 * 1024 * 1024
	catalogSizeLimit  = 256 * 1024 * 1024
	maxAliasesPerNode = 8
)

// The fallback is a build's root and every file that it names.
//
//go:embed fallback
var fallbackFiles embed.FS

// Fallback returns the build that the gateway embeds: its root and every file that it names, by
// SHA-512 in hex.
func Fallback() ([]byte, map[string][]byte, error) {
	files, err := fs.Sub(fallbackFiles, "fallback")
	if err != nil {
		return nil, nil, err
	}
	return ReadBuild(files)
}

// ReadBuild reads a build's root and every file that it names, by SHA-512 in hex, from the files
// that the catalog's build writes.
func ReadBuild(build fs.FS) ([]byte, map[string][]byte, error) {
	root, err := fs.ReadFile(build, "catalog.json")
	if err != nil {
		return nil, nil, fmt.Errorf("read catalog root: %w", err)
	}
	named, err := namedFiles(root)
	if err != nil {
		return nil, nil, err
	}
	files := make(map[string][]byte, len(named.Parts)+1)
	for _, file := range named.all() {
		if files[file.SHA512], err = fs.ReadFile(build, "catalog.parts/"+file.SHA512+".json"); err != nil {
			return nil, nil, fmt.Errorf("read catalog file: %w", err)
		}
	}
	return root, files, nil
}

// loadSnapshot reads the fallback with every record, so that no date can stop a gateway from
// starting; requests still refuse each record once it retires.
func loadSnapshot() (*snapshot, error) {
	root, files, err := Fallback()
	if err != nil {
		return nil, err
	}
	return snapshotFromFiles(root, files, Identity{}, time.Time{})
}

// File names a file of a release by the SHA-512, in hex, and size of its bytes.
type File struct {
	SHA512 string `json:"sha512"`
	Size   int64  `json:"size"`
}

// partFile names a part, with the latest date that one of its records retires, or none while one
// of them never does, and how Stogas serves its records; the gateway never reads a part of
// records that Stogas does not serve.
type partFile struct {
	File
	Through *string `json:"through"`
	Serving
}

// rootFiles are the files that a root names: its parts and its file of chain hashes.
type rootFiles struct {
	Schema string     `json:"schema"`
	Parts  []partFile `json:"parts"`
	Chains File       `json:"chains"`
}

// all lists every file.
func (f rootFiles) all() []File {
	files := make([]File, 0, len(f.Parts)+1)
	for _, part := range f.Parts {
		files = append(files, part.File)
	}
	return append(files, f.Chains)
}

// namedFiles reads the files that a root names, after checking the root's size and schema, each
// file's name and size, each part's date, and the size of the root with every file.
func namedFiles(root []byte) (rootFiles, error) {
	if len(root) == 0 || len(root) > rootSizeLimit {
		return rootFiles{}, errors.New("catalog root size is outside the accepted range")
	}
	var named rootFiles
	if err := json.Unmarshal(root, &named); err != nil {
		return rootFiles{}, fmt.Errorf("decode catalog root: %w", err)
	}
	if named.Schema != catalogSchema {
		return rootFiles{}, fmt.Errorf("catalog schema %q is unsupported", named.Schema)
	}
	seen := make(map[string]bool, len(named.Parts)+1)
	total := int64(len(root))
	valid := func(file File, limit int64) bool {
		decoded, err := hex.DecodeString(file.SHA512)
		if err != nil || len(decoded) != sha512.Size || hex.EncodeToString(decoded) != file.SHA512 ||
			seen[file.SHA512] || file.Size < 1 || file.Size > limit {
			return false
		}
		seen[file.SHA512] = true
		total += file.Size
		return true
	}
	for _, part := range named.Parts {
		if !valid(part.File, partSizeLimit) || part.Through != nil && !validDate(*part.Through) {
			return rootFiles{}, errors.New("catalog root names an invalid part")
		}
	}
	if !valid(named.Chains, chainsSizeLimit) {
		return rootFiles{}, errors.New("catalog root names an invalid file of chain hashes")
	}
	if total > catalogSizeLimit {
		return rootFiles{}, errors.New("catalog exceeds the accepted size")
	}
	return named, nil
}

// FilesInEffect lists the files of a root that the gateway reads at an instant: the chain hashes,
// and each part that holds records that Stogas serves, not all of which retire by then.
func FilesInEffect(root []byte, at time.Time) ([]File, error) {
	named, err := namedFiles(root)
	if err != nil {
		return nil, err
	}
	named.Parts = slices.DeleteFunc(named.Parts, func(part partFile) bool { return !part.inEffect(at) })
	return named.all(), nil
}

// inEffect says whether the gateway reads a part at an instant.
func (f partFile) inEffect(at time.Time) bool {
	return f.Serves() && !retiredAt(f.Through, at)
}

// retiredAt says whether a record that retires on a date, or never when there is none, has
// retired at an instant.
func retiredAt(date *string, at time.Time) bool {
	return date != nil && *date <= endedDay(at)
}

// endedDay is the last date that has ended everywhere on Earth at an instant, which each date
// does at 12:00 UTC on the next day. A provider that names a date can mean its start or its end
// in any time zone, so the gateway never stops a record before the provider does.
func endedDay(at time.Time) string {
	day := at.Add(-36 * time.Hour).Truncate(24 * time.Hour)
	if last := lastEndedDay.Load(); last != nil && last.Equal(day) {
		return last.date
	}
	ended := &endedDate{day, day.UTC().Format(time.DateOnly)}
	lastEndedDay.Store(ended)
	return ended.date
}

// lastEndedDay is the last answer of endedDay, which a request asks for each deployment that it looks at.
var lastEndedDay atomic.Pointer[endedDate]

// endedDate is the start of a day in UTC and its date.
type endedDate struct {
	time.Time
	date string
}

// snapshotFromFiles reads a release at an instant from its root and files, which holds some of
// the files that the root names, by SHA-512 in hex, including each one in effect then. The
// snapshot serves the files that it was given.
func snapshotFromFiles(root []byte, files map[string][]byte, identity Identity, at time.Time) (*snapshot, error) {
	named, err := namedFiles(root)
	if err != nil {
		return nil, err
	}
	if digest := "sha512:" + hexDigest(root); identity.Digest == "" {
		identity.Digest = digest
	} else if identity.Digest != digest {
		return nil, errors.New("catalog root digest does not match the signed release")
	}
	given := 0
	for _, file := range named.all() {
		data, ok := files[file.SHA512]
		if !ok {
			continue
		}
		if int64(len(data)) != file.Size || hexDigest(data) != file.SHA512 {
			return nil, errors.New("catalog file differs from the root")
		}
		given++
	}
	if given != len(files) {
		return nil, errors.New("catalog file is not in the root")
	}
	compiled, err := assemble(root, named, files, at)
	if err != nil {
		return nil, err
	}
	base, err := snapshotFromCompiled(compiled)
	if err != nil {
		return nil, err
	}
	base.identity, base.served, base.files = identity, newDocument(servedRoot(root, identity)), fileDocuments(files)
	return base, nil
}

func hexDigest(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

// servedRoot is a root as readers fetch it: the identity of its release, then the root's own
// members, which follow its opening brace.
func servedRoot(root []byte, identity Identity) []byte {
	header, _ := json.Marshal(identity)
	members := bytes.TrimLeft(root, " \t\r\n")[1:]
	return slices.Concat(header[:len(header)-1], []byte{','}, members)
}
