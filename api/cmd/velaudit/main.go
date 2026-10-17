// Command velaudit verifies Vel audit evidence without trusting the server that produced it.
//
//	velaudit chain [-tenant UUID] export.ndjson     recompute the hash chain of an export (use - for stdin)
//	velaudit proof [-ots file.ots] [-bitcoin URL|off] bundle.json
//	                                                check an entry's proof bundle: entry hash, Merkle inclusion,
//	                                                OpenTimestamps proof, and the Bitcoin block header
//	velaudit ots   [-file path] [-bitcoin URL|off] file.ots
//	                                                check any OpenTimestamps proof against a file
//
// Exit status: 0 verified, 1 verification failed, 2 usage or I/O error. Only the Bitcoin step needs the network
// (an Esplora-compatible API such as https://blockstream.info, or your own node's); everything else is offline.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/auditlog"
	"github.com/vel-app/vel/pkg/buildinfo"
	"github.com/vel-app/vel/pkg/safenet"
)

const defaultExplorer = "https://blockstream.info"

// blockFactory builds a BlockSource for an explorer URL (replaced in tests).
type blockFactory func(url string) auditlog.BlockSource

func netBlocks(url string) auditlog.BlockSource {
	return &auditlog.Blockstream{HTTP: safenet.NewHTTPClient(safenet.ClientOptions{}), BaseURL: url}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, netBlocks))
}

func run(args []string, stdin io.Reader, out, errw io.Writer, blocks blockFactory) int {
	if len(args) == 0 {
		usage(errw)
		return 2
	}
	switch args[0] {
	case "version", "-version", "--version":
		_, _ = fmt.Fprintln(out, buildinfo.Version)
		return 0
	case "chain":
		return runChain(args[1:], stdin, out, errw)
	case "proof":
		return runProof(args[1:], stdin, out, errw, blocks)
	case "ots":
		return runOTS(args[1:], out, errw, blocks)
	}
	usage(errw)
	return 2
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: velaudit chain [-tenant UUID] export.ndjson | velaudit proof [-ots f] [-bitcoin URL|off] bundle.json | velaudit ots [-file f] [-bitcoin URL|off] file.ots")
}

func open(path string, stdin io.Reader) (io.ReadCloser, error) {
	if path == "-" {
		return io.NopCloser(stdin), nil
	}
	return os.Open(path) // #nosec G304 -- the operator names the file to verify
}

func runChain(args []string, stdin io.Reader, out, errw io.Writer) int {
	fs := flag.NewFlagSet("chain", flag.ContinueOnError)
	fs.SetOutput(errw)
	tenantFlag := fs.String("tenant", "", "expected tenant UUID (default: the first entry's)")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		usage(errw)
		return 2
	}
	r, err := open(fs.Arg(0), stdin)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "error:", err)
		return 2
	}
	defer func() { _ = r.Close() }()

	var v *auditlog.Verifier
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var n int64
	for sc.Scan() {
		var j auditlog.EntryJSON
		if err := json.Unmarshal(sc.Bytes(), &j); err != nil {
			_, _ = fmt.Fprintf(errw, "FAILED: line %d is not an audit entry: %v\n", n+1, err)
			return 1
		}
		e, err := j.Entry()
		if err != nil {
			_, _ = fmt.Fprintf(errw, "FAILED: line %d: %v\n", n+1, err)
			return 1
		}
		if v == nil {
			want := e.TenantID
			if *tenantFlag != "" {
				if want, err = uuid.Parse(*tenantFlag); err != nil {
					_, _ = fmt.Fprintln(errw, "error: -tenant is not a UUID")
					return 2
				}
			}
			v = auditlog.NewVerifier(want, auditlog.Checkpoint{})
		}
		if p := v.Add(e); p != nil {
			_, _ = fmt.Fprintf(errw, "FAILED: %v\n", p)
			return 1
		}
		n++
	}
	if err := sc.Err(); err != nil {
		_, _ = fmt.Fprintln(errw, "error:", err)
		return 2
	}
	if v == nil {
		_, _ = fmt.Fprintln(errw, "FAILED: the file contains no entries")
		return 1
	}
	h := v.Head()
	_, _ = fmt.Fprintf(out, "OK: %d entries, chain intact. Head: seq %d, hash %x\n", n, h.Seq, h.Hash)
	_, _ = fmt.Fprintln(out, "Note: a chain only proves internal consistency. Dropping the newest entries is invisible to it; compare the head with one you recorded earlier, and verify proof bundles for anchoring.")
	return 0
}

// checkBitcoin verifies every Bitcoin attestation in p and prints the result. It returns false on any failure.
func checkBitcoin(p *auditlog.Proof, bitcoin string, out io.Writer, blocks blockFactory) bool {
	leaves := p.Leaves()
	pending, btc := 0, 0
	for _, l := range leaves {
		if l.Att.Kind == auditlog.AttBitcoin {
			btc++
		} else {
			pending++
		}
	}
	if btc == 0 {
		_, _ = fmt.Fprintf(out, "PENDING: the OpenTimestamps proof has no Bitcoin attestation yet (%d pending). It usually completes within a few hours; the server upgrades it automatically.\n", pending)
		return true
	}
	if bitcoin == "off" {
		_, _ = fmt.Fprintf(out, "NOT CHECKED: %s (block header lookup disabled)\n", p)
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ok := false
	for _, r := range auditlog.VerifyBitcoin(ctx, p, blocks(bitcoin)) {
		if r.OK {
			_, _ = fmt.Fprintf(out, "OK: the digest is committed in Bitcoin block %d (Merkle root matches the block header).\n", r.Height)
			ok = true
		} else {
			_, _ = fmt.Fprintf(out, "FAILED: Bitcoin block %d: %v\n", r.Height, r.Err)
		}
	}
	return ok
}

func runProof(args []string, stdin io.Reader, out, errw io.Writer, blocks blockFactory) int {
	fs := flag.NewFlagSet("proof", flag.ContinueOnError)
	fs.SetOutput(errw)
	otsPath := fs.String("ots", "", "OpenTimestamps file to use instead of the one in the bundle")
	bitcoin := fs.String("bitcoin", defaultExplorer, "Esplora-compatible API for block headers, or off")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		usage(errw)
		return 2
	}
	r, err := open(fs.Arg(0), stdin)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "error:", err)
		return 2
	}
	data, err := io.ReadAll(io.LimitReader(r, 2<<20))
	_ = r.Close()
	if err != nil {
		_, _ = fmt.Fprintln(errw, "error:", err)
		return 2
	}
	b, err := auditlog.ParseBundle(data)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "FAILED:", err)
		return 1
	}
	if *otsPath != "" {
		raw, err := os.ReadFile(*otsPath) // #nosec G304 -- operator-supplied file
		if err != nil {
			_, _ = fmt.Fprintln(errw, "error:", err)
			return 2
		}
		b.OTSB64 = base64.StdEncoding.EncodeToString(raw)
	}
	chk, err := b.Verify()
	if err != nil {
		_, _ = fmt.Fprintln(errw, "FAILED:", err)
		return 1
	}
	_, _ = fmt.Fprintf(out, "OK: entry %s seq %d hashes to its entry_hash.\n", b.Entry.TenantID, b.Entry.Seq)
	_, _ = fmt.Fprintf(out, "OK: it is leaf %d of %d in the hourly batch %s (root %x).\n", b.Batch.LeafIndex, b.Batch.LeafCount, b.Batch.Hour, chk.Root)
	if chk.OTS == nil {
		_, _ = fmt.Fprintln(out, "PENDING: this batch has not been stamped yet; fetch the bundle again later.")
		return 0
	}
	if !checkBitcoin(chk.OTS, *bitcoin, out, blocks) {
		return 1
	}
	return 0
}

func runOTS(args []string, out, errw io.Writer, blocks blockFactory) int {
	fs := flag.NewFlagSet("ots", flag.ContinueOnError)
	fs.SetOutput(errw)
	file := fs.String("file", "", "the stamped file: its SHA-256 must equal the proof's digest")
	bitcoin := fs.String("bitcoin", defaultExplorer, "Esplora-compatible API for block headers, or off")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		usage(errw)
		return 2
	}
	raw, err := os.ReadFile(fs.Arg(0)) // #nosec G304 -- operator-supplied file
	if err != nil {
		_, _ = fmt.Fprintln(errw, "error:", err)
		return 2
	}
	p, err := auditlog.ParseProof(raw)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "FAILED:", err)
		return 1
	}
	if *file != "" {
		f, err := os.Open(*file) // #nosec G304 -- operator-supplied file
		if err != nil {
			_, _ = fmt.Fprintln(errw, "error:", err)
			return 2
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			_, _ = fmt.Fprintln(errw, "error:", err)
			return 2
		}
		if string(h.Sum(nil)) != string(p.Digest[:]) {
			_, _ = fmt.Fprintln(errw, "FAILED: the file's SHA-256 is not the digest this proof was made for")
			return 1
		}
		_, _ = fmt.Fprintln(out, "OK: the file matches the digest in the proof.")
	} else {
		_, _ = fmt.Fprintf(out, "Digest in the proof: %x (pass -file to check it against a file)\n", p.Digest)
	}
	if !checkBitcoin(p, *bitcoin, out, blocks) {
		return 1
	}
	return 0
}
