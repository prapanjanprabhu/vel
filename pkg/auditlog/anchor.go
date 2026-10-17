package auditlog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
)

const (
	calendarMime = "application/vnd.opentimestamps.v1"
	maxBody      = 64 << 10
)

// Calendar talks to OpenTimestamps calendar servers (public, free; run by the OpenTimestamps project and others).
// Calendars aggregate many digests into one Bitcoin transaction, so a new proof is "pending" for a few hours
// before it can be upgraded to a Bitcoin attestation.
//
// HTTP should be an SSRF-safe client (safenet.NewHTTPClient); the calendar list is operator configuration, and
// upgrade requests are only ever sent to calendars on that list, never to a URL found inside a proof.
type Calendar struct {
	HTTP *http.Client
	URLs []string // https://alice.btc.calendar.opentimestamps.org and friends
}

func (c *Calendar) allowed(uri string) bool {
	uri = strings.TrimRight(uri, "/")
	for _, u := range c.URLs {
		if strings.TrimRight(u, "/") == uri {
			return true
		}
	}
	return false
}

func (c *Calendar) do(ctx context.Context, method, u string, body []byte) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", calendarMime)
	req.Header.Set("User-Agent", "vel-audit-anchor")
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(data) > maxBody {
		return nil, resp.StatusCode, errors.New("calendar response too large")
	}
	return data, resp.StatusCode, nil
}

// Stamp submits digest to every configured calendar and returns a pending proof carrying all the answers. It
// succeeds if at least one calendar answered, and returns how many did.
func (c *Calendar) Stamp(ctx context.Context, digest Hash) (*Proof, int, error) {
	p := NewProof(digest)
	ok := 0
	var errs []error
	for _, base := range c.URLs {
		data, status, err := c.do(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/digest", digest[:])
		if err == nil && status != http.StatusOK {
			err = fmt.Errorf("status %d", status)
		}
		var ts *Timestamp
		if err == nil {
			ts, err = ParseTimestamp(digest[:], data)
		}
		if err == nil {
			err = p.Merge(ts)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", hostOf(base), err))
			continue
		}
		ok++
	}
	if ok == 0 {
		return nil, 0, fmt.Errorf("no calendar accepted the digest: %w", errors.Join(errs...))
	}
	return p, ok, nil
}

func hostOf(u string) string {
	if pu, err := url.Parse(u); err == nil && pu.Host != "" {
		return pu.Host
	}
	return "calendar"
}

// Upgrade asks the calendars for the Bitcoin attestation behind each pending one. Calendars answer 404 until their
// transaction is confirmed, which is normal and not an error. It returns whether the proof changed.
func (c *Calendar) Upgrade(ctx context.Context, p *Proof) (bool, error) {
	changed := false
	var errs []error
	for _, leaf := range p.Leaves() {
		if leaf.Att.Kind != AttPending {
			continue
		}
		if !c.allowed(leaf.Att.URI) {
			errs = append(errs, fmt.Errorf("pending attestation names an unlisted calendar %q; ignored", hostOf(leaf.Att.URI)))
			continue
		}
		data, status, err := c.do(ctx, http.MethodGet, strings.TrimRight(leaf.Att.URI, "/")+"/timestamp/"+hex.EncodeToString(leaf.Msg), nil)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", hostOf(leaf.Att.URI), err))
			continue
		case status == http.StatusNotFound:
			continue // not confirmed yet
		case status != http.StatusOK:
			errs = append(errs, fmt.Errorf("%s: status %d", hostOf(leaf.Att.URI), status))
			continue
		}
		ts, err := ParseTimestamp(leaf.Msg, data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", hostOf(leaf.Att.URI), err))
			continue
		}
		if p.replacePending(leaf.Msg, leaf.Att.URI, ts) {
			changed = true
		}
	}
	return changed, errors.Join(errs...)
}

// ---- Bitcoin ----------------------------------------------------------------------------------

// BlockSource returns the 80-byte header of the best-chain block at a height.
type BlockSource interface {
	Header(ctx context.Context, height uint64) ([]byte, error)
}

// Blockstream reads headers from a Blockstream Esplora-compatible API (blockstream.info, mempool.space and
// self-hosted instances speak it). Trusting a third party for headers is a compromise: HeaderOK below checks that
// the header is internally consistent and carries the proof of work it claims, so a lying explorer needs real
// hash power to forge a block at the claimed difficulty, but it cannot be told apart from a private fork built at
// low difficulty. For high-stakes checks point BaseURL at your own node's Esplora or compare against two sources.
type Blockstream struct {
	HTTP    *http.Client
	BaseURL string // https://blockstream.info
}

func (b *Blockstream) get(ctx context.Context, path string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(b.BaseURL, "/")+path, nil)
	if err != nil {
		return "", err
	}
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("block source answered %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return strings.TrimSpace(string(data)), err
}

// Header implements BlockSource.
func (b *Blockstream) Header(ctx context.Context, height uint64) ([]byte, error) {
	hash, err := b.get(ctx, fmt.Sprintf("/api/block-height/%d", height))
	if err != nil {
		return nil, err
	}
	if len(hash) != 64 {
		return nil, errors.New("unexpected block hash from block source")
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return nil, errors.New("unexpected block hash from block source")
	}
	raw, err := b.get(ctx, "/api/block/"+hash+"/header")
	if err != nil {
		return nil, err
	}
	hdr, err := hex.DecodeString(raw)
	if err != nil || len(hdr) != 80 {
		return nil, errors.New("unexpected block header from block source")
	}
	// The header must hash to the block id we asked for.
	if got := blockID(hdr); got != hash {
		return nil, errors.New("block header does not match the block id")
	}
	return hdr, nil
}

// blockID is the display form of the double-SHA-256 of a header (byte-reversed hex).
func blockID(hdr []byte) string {
	a := sha256.Sum256(hdr)
	b := sha256.Sum256(a[:])
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return hex.EncodeToString(b[:])
}

// HeaderOK checks that an 80-byte header meets the proof-of-work target it declares.
func HeaderOK(hdr []byte) error {
	if len(hdr) != 80 {
		return errors.New("bad header length")
	}
	bits := binary.LittleEndian.Uint32(hdr[72:76])
	exp, mant := bits>>24, bits&0x007fffff
	if exp < 3 || mant == 0 || bits&0x00800000 != 0 {
		return errors.New("invalid difficulty bits")
	}
	target := new(big.Int).Lsh(big.NewInt(int64(mant)), 8*(uint(exp)-3))
	a := sha256.Sum256(hdr)
	b := sha256.Sum256(a[:])
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	if new(big.Int).SetBytes(b[:]).Cmp(target) > 0 {
		return errors.New("header does not meet its proof-of-work target")
	}
	return nil
}

// BitcoinResult is the outcome of checking one Bitcoin attestation.
type BitcoinResult struct {
	Height uint64
	OK     bool
	Err    error
}

// VerifyBitcoin checks every Bitcoin attestation: the message the proof derives must equal the Merkle root
// stored in the header of the block at the attested height. Pending attestations are skipped.
func VerifyBitcoin(ctx context.Context, p *Proof, src BlockSource) []BitcoinResult {
	var out []BitcoinResult
	for _, leaf := range p.Leaves() {
		if leaf.Att.Kind != AttBitcoin {
			continue
		}
		r := BitcoinResult{Height: leaf.Att.Height}
		hdr, err := src.Header(ctx, leaf.Att.Height)
		if err == nil {
			err = HeaderOK(hdr)
		}
		switch {
		case err != nil:
			r.Err = err
		case !bytes.Equal(hdr[36:68], leaf.Msg): // header stores the Merkle root in internal byte order, as OpenTimestamps does
			r.Err = errors.New("proof does not commit to this block's Merkle root")
		default:
			r.OK = true
		}
		out = append(out, r)
	}
	return out
}
