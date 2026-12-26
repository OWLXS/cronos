// Package payload parses Android OTA payload.bin files (update_engine
// DeltaArchiveManifest format) and applies install operations to
// reconstruct raw partition images. No external protobuf dependency:
// a minimal wire-format decoder is implemented here.
package payload

import (
	"compress/bzip2"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// LogFunc receives one-line progress messages.
type LogFunc = func(format string, args ...any)

// Install operation types from update_engine/update_metadata.proto.
const (
	OpReplace         = 0
	OpReplaceBZ2      = 1
	OpMove            = 2
	OpBsdiff          = 3
	OpSourceCopy      = 4
	OpSourceBsdiff    = 5
	OpZero            = 6
	OpDiscard         = 7
	OpReplaceXZ       = 8
	OpPuffdiff        = 9
	OpBrotliBsdiff    = 10
	OpZucchini        = 11
	OpLZ4DiffBsdiff   = 12
	OpLZ4DiffPuffdiff = 13
	OpReplaceZstd     = 14
)

func opName(t uint32) string {
	switch t {
	case OpReplace:
		return "REPLACE"
	case OpReplaceBZ2:
		return "REPLACE_BZ2"
	case OpMove:
		return "MOVE"
	case OpBsdiff:
		return "BSDIFF"
	case OpSourceCopy:
		return "SOURCE_COPY"
	case OpSourceBsdiff:
		return "SOURCE_BSDIFF"
	case OpZero:
		return "ZERO"
	case OpDiscard:
		return "DISCARD"
	case OpReplaceXZ:
		return "REPLACE_XZ"
	case OpPuffdiff:
		return "PUFFDIFF"
	case OpBrotliBsdiff:
		return "BROTLI_BSDIFF"
	case OpZucchini:
		return "ZUCCHINI"
	case OpLZ4DiffBsdiff:
		return "LZ4DIFF_BSDIFF"
	case OpLZ4DiffPuffdiff:
		return "LZ4DIFF_PUFFDIFF"
	case OpReplaceZstd:
		return "REPLACE_ZSTD"
	}
	return fmt.Sprintf("OP_%d", t)
}

// Extent is a contiguous run of blocks.
type Extent struct {
	StartBlock uint64
	NumBlocks  uint64
}

// InstallOperation is one update_engine install operation.
type InstallOperation struct {
	Type       uint32
	DataOffset uint64
	DataLength uint64
	DstExtents []Extent
}

// PartitionUpdate describes the operations for one partition.
type PartitionUpdate struct {
	Name    string
	NewSize uint64
	NewHash []byte
	Ops     []InstallOperation
}

// Manifest is the parsed DeltaArchiveManifest.
type Manifest struct {
	BlockSize  uint32
	Partitions []PartitionUpdate
}

// ---- minimal protobuf wire decoder ----

type wireField struct {
	num     int
	varint  uint64
	isBytes bool
	raw     []byte
}

func readVarint(b []byte, i *int) (uint64, error) {
	var v uint64
	for s := uint(0); ; s += 7 {
		if *i >= len(b) {
			return 0, fmt.Errorf("truncated varint in manifest")
		}
		c := b[*i]
		*i++
		v |= uint64(c&0x7f) << s
		if c < 0x80 {
			return v, nil
		}
		if s >= 63 {
			return 0, fmt.Errorf("varint too long in manifest")
		}
	}
}

func parseFields(b []byte) ([]wireField, error) {
	var out []wireField
	i := 0
	for i < len(b) {
		tag, err := readVarint(b, &i)
		if err != nil {
			return nil, err
		}
		f := wireField{num: int(tag >> 3)}
		switch tag & 7 {
		case 0: // varint
			v, err := readVarint(b, &i)
			if err != nil {
				return nil, err
			}
			f.varint = v
		case 1: // fixed64
			if i+8 > len(b) {
				return nil, fmt.Errorf("truncated fixed64 in manifest")
			}
			f.varint = binary.LittleEndian.Uint64(b[i:])
			i += 8
		case 2: // length-delimited
			l, err := readVarint(b, &i)
			if err != nil {
				return nil, err
			}
			if l > uint64(len(b)-i) {
				return nil, fmt.Errorf("length-delimited field exceeds manifest")
			}
			f.isBytes = true
			f.raw = b[i : i+int(l)]
			i += int(l)
		case 5: // fixed32
			if i+4 > len(b) {
				return nil, fmt.Errorf("truncated fixed32 in manifest")
			}
			f.varint = uint64(binary.LittleEndian.Uint32(b[i:]))
			i += 4
		default:
			return nil, fmt.Errorf("unsupported wire type %d in manifest", tag&7)
		}
		out = append(out, f)
	}
	return out, nil
}

func parseExtent(b []byte) (Extent, error) {
	var e Extent
	fs, err := parseFields(b)
	if err != nil {
		return e, err
	}
	for _, f := range fs {
		switch f.num {
		case 1:
			e.StartBlock = f.varint
		case 2:
			e.NumBlocks = f.varint
		}
	}
	return e, nil
}

func parseOperation(b []byte) (InstallOperation, error) {
	var op InstallOperation
	fs, err := parseFields(b)
	if err != nil {
		return op, err
	}
	for _, f := range fs {
		switch f.num {
		case 1:
			op.Type = uint32(f.varint)
		case 2:
			op.DataOffset = f.varint
		case 3:
			op.DataLength = f.varint
		case 6: // dst_extents
			if f.isBytes {
				e, err := parseExtent(f.raw)
				if err != nil {
					return op, err
				}
				op.DstExtents = append(op.DstExtents, e)
			}
		}
	}
	return op, nil
}

func parsePartition(b []byte) (PartitionUpdate, error) {
	var p PartitionUpdate
	fs, err := parseFields(b)
	if err != nil {
		return p, err
	}
	for _, f := range fs {
		switch f.num {
		case 1: // partition_name
			p.Name = string(f.raw)
		case 7: // new_partition_info
			infos, err := parseFields(f.raw)
			if err != nil {
				return p, err
			}
			for _, inf := range infos {
				switch inf.num {
				case 1:
					p.NewSize = inf.varint
				case 2:
					p.NewHash = inf.raw
				}
			}
		case 8: // operations
			if f.isBytes {
				op, err := parseOperation(f.raw)
				if err != nil {
					return p, err
				}
				p.Ops = append(p.Ops, op)
			}
		}
	}
	return p, nil
}

// ParseManifest decodes a DeltaArchiveManifest protobuf blob.
func ParseManifest(b []byte) (*Manifest, error) {
	m := &Manifest{BlockSize: 4096}
	fs, err := parseFields(b)
	if err != nil {
		return nil, err
	}
	for _, f := range fs {
		switch f.num {
		case 3: // block_size
			if f.varint != 0 {
				m.BlockSize = uint32(f.varint)
			}
		case 13: // partitions
			if f.isBytes {
				p, err := parsePartition(f.raw)
				if err != nil {
					return nil, err
				}
				m.Partitions = append(m.Partitions, p)
			}
		}
	}
	return m, nil
}

// ---- payload.bin container ----

// Image is an open payload.bin with its parsed manifest.
type Image struct {
	f          *os.File
	dataOffset int64
	Manifest   *Manifest
}

// Open validates the payload header and parses the manifest.
func Open(path string) (*Image, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var hdr [24]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		f.Close()
		return nil, fmt.Errorf("payload.bin too small: %w", err)
	}
	if string(hdr[0:4]) != "CrAU" {
		f.Close()
		return nil, fmt.Errorf("invalid magic in %s: expected 'CrAU'", path)
	}
	if v := binary.BigEndian.Uint64(hdr[4:12]); v != 2 {
		f.Close()
		return nil, fmt.Errorf("unsupported payload version %d (expected 2)", v)
	}
	manifestSize := binary.BigEndian.Uint64(hdr[12:20])
	sigSize := binary.BigEndian.Uint32(hdr[20:24])
	if manifestSize > 1<<30 {
		f.Close()
		return nil, fmt.Errorf("manifest too large (%d bytes), suspicious file", manifestSize)
	}
	buf := make([]byte, manifestSize)
	if _, err := io.ReadFull(f, buf); err != nil {
		f.Close()
		return nil, fmt.Errorf("failed reading manifest: %w", err)
	}
	m, err := ParseManifest(buf)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("corrupt manifest: %w", err)
	}
	return &Image{
		f:          f,
		dataOffset: 24 + int64(manifestSize) + int64(sigSize),
		Manifest:   m,
	}, nil
}

// Close releases the underlying file.
func (im *Image) Close() error { return im.f.Close() }

// PartResult describes one reconstructed partition image.
type PartResult struct {
	Name   string
	Path   string
	Size   uint64
	SHA256 string
}

// Extract applies partitions' operations into dstDir (<name>.img each).
// If only is non-empty, only partitions whose names are in only are extracted.
func (im *Image) Extract(dstDir string, only map[string]bool, logf LogFunc) ([]PartResult, error) {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	var out []PartResult
	for _, p := range im.Manifest.Partitions {
		if len(only) > 0 && !only[p.Name] {
			continue
		}
		res, err := im.extractPartition(p, dstDir, logf)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (im *Image) extractPartition(p PartitionUpdate, dstDir string, logf LogFunc) (PartResult, error) {
	res := PartResult{Name: p.Name, Path: filepath.Join(dstDir, p.Name+".img")}
	f, err := os.Create(res.Path)
	if err != nil {
		return res, err
	}
	defer f.Close()
	if err := f.Truncate(int64(p.NewSize)); err != nil {
		return res, err
	}
	bs := int64(im.Manifest.BlockSize)
	for i, op := range p.Ops {
		switch op.Type {
		case OpZero, OpDiscard:
			// fresh file is already zero-filled
		case OpReplace, OpReplaceBZ2, OpReplaceXZ, OpReplaceZstd:
			sr := io.NewSectionReader(im.f, im.dataOffset+int64(op.DataOffset), int64(op.DataLength))
			var r io.Reader = sr
			var cmd *exec.Cmd
			var toolName string
			switch op.Type {
			case OpReplaceBZ2:
				r = bzip2.NewReader(sr)
			case OpReplaceXZ, OpReplaceZstd:
				toolName = "xz"
				if op.Type == OpReplaceZstd {
					toolName = "zstd"
				}
				bin, err := exec.LookPath(toolName)
				if err != nil {
					return res, fmt.Errorf("partition %s op #%d (%s): '%s' binary not found in PATH", p.Name, i, opName(op.Type), toolName)
				}
				cmd = exec.Command(bin, "-d", "-c")
				cmd.Stdin = sr
				stdout, err := cmd.StdoutPipe()
				if err != nil {
					return res, err
				}
				if err := cmd.Start(); err != nil {
					return res, fmt.Errorf("failed starting %s: %w", toolName, err)
				}
				r = stdout
			}
			err := writeExtents(f, op.DstExtents, bs, r)
			if cmd != nil {
				if werr := cmd.Wait(); werr != nil && err == nil {
					err = fmt.Errorf("%s failed: %w", toolName, werr)
				}
			}
			if err != nil {
				return res, fmt.Errorf("partition %s op #%d (%s): %w", p.Name, i, opName(op.Type), err)
			}
		case OpBsdiff, OpSourceBsdiff, OpBrotliBsdiff, OpPuffdiff,
			OpLZ4DiffBsdiff, OpLZ4DiffPuffdiff, OpZucchini:
			if _, lerr := exec.LookPath("bspatch"); lerr != nil {
				return res, fmt.Errorf("partition %s op #%d (%s): delta OTA requires base partition image; 'bspatch' not found in PATH", p.Name, i, opName(op.Type))
			}
			return res, fmt.Errorf("partition %s op #%d (%s): delta operations require base partition image (unsupported; use a full OTA)", p.Name, i, opName(op.Type))
		default:
			return res, fmt.Errorf("partition %s op #%d: unsupported op type %s", p.Name, i, opName(op.Type))
		}
	}
	st, err := f.Stat()
	if err != nil {
		return res, err
	}
	if uint64(st.Size()) != p.NewSize {
		return res, fmt.Errorf("partition %s: final size %d differs from manifest (%d)", p.Name, st.Size(), p.NewSize)
	}
	res.Size = p.NewSize
	sum, err := hashFile(f)
	if err != nil {
		return res, err
	}
	res.SHA256 = sum
	switch {
	case len(p.NewHash) == 0:
		logf("partition %-14s %9.1f MB  sha256=%s", p.Name, float64(p.NewSize)/(1<<20), sum)
	case hex.EncodeToString(p.NewHash) == sum:
		logf("partition %-14s %9.1f MB  sha256=%s (matches manifest)", p.Name, float64(p.NewSize)/(1<<20), sum)
	default:
		logf("partition %-14s %9.1f MB  sha256=%s (WARNING: differs from manifest)", p.Name, float64(p.NewSize)/(1<<20), sum)
	}
	return res, nil
}

// writeExtents streams r into the destination extents, in order.
func writeExtents(w io.WriterAt, extents []Extent, blockSize int64, r io.Reader) error {
	ei := 0
	var off, end int64
	if len(extents) > 0 {
		off = int64(extents[0].StartBlock) * blockSize
		end = off + int64(extents[0].NumBlocks)*blockSize
	}
	buf := make([]byte, 1<<20)
	for {
		n, rerr := r.Read(buf)
		data := buf[:n]
		for len(data) > 0 {
			if ei >= len(extents) {
				return fmt.Errorf("data exceeds destination extents")
			}
			if off >= end {
				ei++
				if ei >= len(extents) {
					return fmt.Errorf("data exceeds destination extents")
				}
				off = int64(extents[ei].StartBlock) * blockSize
				end = off + int64(extents[ei].NumBlocks)*blockSize
				continue
			}
			chunk := int64(len(data))
			if chunk > end-off {
				chunk = end - off
			}
			if _, err := w.WriteAt(data[:chunk], off); err != nil {
				return err
			}
			off += chunk
			data = data[chunk:]
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

func hashFile(f *os.File) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
