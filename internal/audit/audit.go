// Package audit records a tamper-aware log of who accessed what, when, and
// whether it succeeded (docs/DESIGN.md §3.7).
//
// An [Entry] is fanned out by a [Broker] to one or more [Device]s. Auditing is
// fail-closed: if no device can record a request entry, the broker returns an
// error and the caller refuses the request, so nothing proceeds unaudited. One
// device that works is enough (ADR D-027).
//
// Devices never write the client token in the clear. Sensitive fields are
// HMAC'd with a key the vault keeps in its barrier (see [Broker.SetHMACKey]), so
// the log can correlate activity by token — across restarts and replicas —
// without exposing the credential itself. While no key is set (the vault is
// sealed) the token is omitted entirely.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

// Entry is a single audited event. The engine populates it; the device decides
// how to render it (in particular, it HMACs ClientToken rather than writing it).
type Entry struct {
	Time        time.Time
	Type        string // "request" or "response"
	RequestID   string // shared by a request's two entries
	Operation   string // read, list, create, update, delete, ...
	Path        string
	ClientToken string // raw token; NEVER written — only its HMAC is
	RemoteAddr  string
	StatusCode  int       // responses only
	Auth        *Identity // the caller; nil without a valid token
	Issued      *Identity // responses only: the token the request created
}

// Identity describes a token to a reader of the log. The accessor identifies the
// token, to look it up or revoke it, but cannot be used as it.
type Identity struct {
	Accessor    string   `json:"accessor"`
	DisplayName string   `json:"display_name,omitempty"`
	EntityID    string   `json:"entity_id,omitempty"`
	Policies    []string `json:"policies"`
}

// Device records audit entries somewhere durable.
type Device interface {
	Log(ctx context.Context, e *Entry) error
	Close() error
}

// KeyedDevice is a [Device] that HMACs tokens with a key supplied by the vault.
type KeyedDevice interface {
	Device
	// SetHMACKey sets the key; nil clears it (tokens are then omitted).
	SetHMACKey(key []byte)
}

// logLine is the JSON shape of an entry. Note the absence of a raw-token field.
type logLine struct {
	Time       string    `json:"time"`
	Type       string    `json:"type"`
	RequestID  string    `json:"request_id,omitempty"`
	Operation  string    `json:"operation,omitempty"`
	Path       string    `json:"path,omitempty"`
	TokenHMAC  string    `json:"token_hmac,omitempty"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	StatusCode int       `json:"status_code,omitempty"`
	Auth       *Identity `json:"auth,omitempty"`
	Issued     *Identity `json:"issued,omitempty"`
}

// StreamDevice writes newline-delimited JSON entries to a stream, such as standard
// output for a container's log collector.
type StreamDevice struct {
	name    string
	mu      sync.Mutex
	w       io.Writer
	hmacKey []byte
}

// NewStreamDevice returns a device named name, for metrics and the server log,
// that writes to w. Tokens are omitted from entries until
// [StreamDevice.SetHMACKey] supplies the vault's HMAC key.
func NewStreamDevice(name string, w io.Writer) *StreamDevice {
	return &StreamDevice{name: name, w: w}
}

// Name identifies the device.
func (d *StreamDevice) Name() string { return d.name }

// SetHMACKey installs the key used to HMAC tokens; nil clears it.
func (d *StreamDevice) SetHMACKey(key []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if key == nil {
		d.hmacKey = nil
		return
	}
	d.hmacKey = append([]byte(nil), key...)
}

// Log writes one entry as a JSON line, HMACing the client token.
func (d *StreamDevice) Log(_ context.Context, e *Entry) error {
	line := logLine{
		Time:       e.Time.UTC().Format(time.RFC3339Nano),
		Type:       e.Type,
		RequestID:  e.RequestID,
		Operation:  e.Operation,
		Path:       e.Path,
		RemoteAddr: e.RemoteAddr,
		StatusCode: e.StatusCode,
		Auth:       e.Auth,
		Issued:     e.Issued,
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if e.ClientToken != "" && d.hmacKey != nil {
		line.TokenHMAC = hmacToken(d.hmacKey, e.ClientToken)
	}
	data, err := json.Marshal(line)
	if err != nil {
		return fmt.Errorf("audit: marshal: %w", err)
	}
	if _, err := d.w.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	return nil
}

// Close does nothing: the stream belongs to the caller.
func (d *StreamDevice) Close() error { return nil }

// FileDevice appends newline-delimited JSON entries to a file.
type FileDevice struct {
	StreamDevice
	path string
	f    *os.File // guarded by StreamDevice.mu
}

// NewFileDevice opens (or creates) path for appending.
func NewFileDevice(path string) (*FileDevice, error) {
	f, err := openLog(path)
	if err != nil {
		return nil, err
	}
	return &FileDevice{StreamDevice: StreamDevice{name: "file", w: f}, path: path, f: f}, nil
}

func openLog(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: operator-configured audit path
	if err != nil {
		return nil, fmt.Errorf("audit: open %q: %w", path, err)
	}
	return f, nil
}

// Reopen opens the path again and moves to it, so that a log rotated by renaming it
// starts afresh. If it cannot, the device keeps the file it has.
func (d *FileDevice) Reopen() error {
	f, err := openLog(d.path)
	if err != nil {
		return err
	}
	d.mu.Lock()
	old := d.f
	d.f, d.w = f, f
	d.mu.Unlock()
	if err := old.Close(); err != nil { // the move is done, so this is not a failure to reopen
		log.Printf("audit: closing the old log after moving to the new one: %v", err)
	}
	return nil
}

// Close closes the underlying file.
func (d *FileDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.f.Close()
}

func hmacToken(key []byte, token string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

// Broker fans an entry out to every configured device. It is safe for concurrent
// use (devices must be too).
type Broker struct {
	devices   []Device
	now       func() time.Time
	onFailure func(device string)

	mu      sync.Mutex
	failing map[int]bool // by index in devices: its last entry was not recorded
}

// NewBroker returns a broker over the given devices.
func NewBroker(devices ...Device) *Broker {
	return &Broker{devices: devices, now: func() time.Time { return time.Now().UTC() }, failing: map[int]bool{}}
}

// OnFailure sets a function called with a device's name for each entry it could not
// record. Set it before the first entry.
func (b *Broker) OnFailure(fn func(device string)) { b.onFailure = fn }

// SetHMACKey hands key to every [KeyedDevice]; nil clears it. The vault calls it
// once unsealed, with the key it keeps in the barrier, and with nil on seal.
func (b *Broker) SetHMACKey(key []byte) {
	for _, d := range b.devices {
		if kd, ok := d.(KeyedDevice); ok {
			kd.SetHMACKey(key)
		}
	}
}

// LogRequest records a request entry. It is fail-closed: if no device records it,
// an error is returned and the request must be refused.
func (b *Broker) LogRequest(ctx context.Context, e *Entry) error {
	e.Type = "request"
	return b.log(ctx, e)
}

// LogResponse records a response entry.
func (b *Broker) LogResponse(ctx context.Context, e *Entry) error {
	e.Type = "response"
	return b.log(ctx, e)
}

// log offers e to every device, and fails only if none records it.
func (b *Broker) log(ctx context.Context, e *Entry) error {
	if e.Time.IsZero() {
		e.Time = b.now()
	}
	var errs []error
	for i, d := range b.devices {
		err := d.Log(ctx, e)
		b.note(i, err)
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) < len(b.devices) {
		return nil
	}
	return errors.Join(errs...)
}

// note reports a device's result: every failure to onFailure, and the first of a
// run of failures and its end to the server log, which a line for each would flood.
func (b *Broker) note(i int, err error) {
	name := deviceName(b.devices[i])
	if err != nil && b.onFailure != nil {
		b.onFailure(name)
	}
	b.mu.Lock()
	was := b.failing[i]
	b.failing[i] = err != nil
	b.mu.Unlock()
	switch {
	case err != nil && !was:
		log.Printf("audit: the %s device is failing, entries are missing from it: %v", name, err)
	case err == nil && was:
		log.Printf("audit: the %s device is recording again", name)
	}
}

func deviceName(d Device) string {
	if n, ok := d.(interface{ Name() string }); ok {
		return n.Name()
	}
	return "other"
}

// Close closes every device, returning the first error.
func (b *Broker) Close() error {
	var first error
	for _, d := range b.devices {
		if err := d.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
