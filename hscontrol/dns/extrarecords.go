package dns

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/cenkalti/backoff/v5"
	"github.com/fsnotify/fsnotify"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/set"
)

// ErrPathIsDirectory is returned when a directory path is provided where a file is expected.
var ErrPathIsDirectory = errors.New("path is a directory, only file is supported")

type ExtraRecordsMan struct {
	mu      sync.RWMutex
	records set.Set[tailcfg.DNSRecord]
	watcher *fsnotify.Watcher
	path    string

	updateCh chan []tailcfg.DNSRecord
	closeCh  chan struct{}
	hash     [32]byte
	log      zerolog.Logger
}

// NewExtraRecordsManager creates a new [ExtraRecordsMan] and starts watching the file at the given path.
func NewExtraRecordsManager(path string) (*ExtraRecordsMan, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("creating watcher: %w", err)
	}

	closeWatcher := func() {
		_ = watcher.Close()
	}

	fi, err := os.Stat(path)
	if err != nil {
		closeWatcher()
		return nil, fmt.Errorf("getting file info: %w", err)
	}

	if fi.IsDir() {
		closeWatcher()
		return nil, fmt.Errorf("%w: %s", ErrPathIsDirectory, path)
	}

	records, hash, err := ReadExtraRecordsFromPath(path)
	if err != nil {
		closeWatcher()
		return nil, fmt.Errorf("reading extra records from path: %w", err)
	}

	er := &ExtraRecordsMan{
		watcher:  watcher,
		path:     path,
		records:  set.SetOf(records),
		hash:     hash,
		closeCh:  make(chan struct{}),
		updateCh: make(chan []tailcfg.DNSRecord),
		log: log.With().
			Caller().
			Str(zf.Component, "extrarecords").
			Logger(),
	}

	err = watcher.Add(path)
	if err != nil {
		closeWatcher()

		return nil, fmt.Errorf("adding path to watcher: %w", err)
	}

	er.log.Trace().Strs(zf.Watching, watcher.WatchList()).Msg("started filewatcher")

	return er, nil
}

func (e *ExtraRecordsMan) Records() []tailcfg.DNSRecord {
	e.mu.RLock()
	defer e.mu.RUnlock()

	return e.records.Slice()
}

func (e *ExtraRecordsMan) Run() {
	for {
		select {
		case <-e.closeCh:
			return
		case event, ok := <-e.watcher.Events:
			if !ok {
				e.log.Error().Msg("file watcher event channel closing")
				return
			}

			switch event.Op {
			case fsnotify.Create, fsnotify.Write, fsnotify.Chmod:
				e.log.Trace().
					Str(zf.Path, event.Name).
					Str(zf.Op, event.Op.String()).
					Msg("received filewatch event")

				if event.Name != e.path {
					continue
				}

				e.updateRecords()

				// If a file is removed or renamed, fsnotify will lose track of it
				// and not watch it. We will therefore attempt to re-add it with a backoff.
			case fsnotify.Remove, fsnotify.Rename:
				err := e.waitUntilPathExists()
				if err != nil {
					select {
					case <-e.closeCh:
						return
					default:
					}

					e.log.Error().Err(err).Msg("retrying to find file after delete")

					addErr := e.watcher.Add(filepath.Dir(e.path))
					if addErr != nil {
						e.log.Error().
							Err(addErr).
							Msg("watching parent after delete failed")
					}

					continue
				}

				err = e.watcher.Add(e.path)
				if err != nil {
					e.log.Error().
						Err(err).
						Msg("re-adding file after delete failed, giving up")

					return
				} else {
					e.log.Trace().Str(zf.Path, e.path).Msg("file re-added after delete")
					e.updateRecords()
				}
			}

		case err, ok := <-e.watcher.Errors:
			if !ok {
				e.log.Error().Msg("file watcher error channel closing")
				return
			}

			e.log.Error().Err(err).Msg("filewatcher returned error")
		}
	}
}

func (e *ExtraRecordsMan) Close() {
	e.watcher.Close()
	close(e.closeCh)
}

func (e *ExtraRecordsMan) waitUntilPathExists() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		select {
		case <-e.closeCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	_, err := backoff.Retry(ctx, func() (struct{}, error) {
		if _, err := os.Stat(e.path); err != nil { //nolint:noinlineerr
			return struct{}{}, err
		}

		return struct{}{}, nil
	}, backoff.WithBackOff(backoff.NewExponentialBackOff()))

	return err
}

func (e *ExtraRecordsMan) UpdateCh() <-chan []tailcfg.DNSRecord {
	return e.updateCh
}

func (e *ExtraRecordsMan) updateRecords() {
	records, newHash, err := ReadExtraRecordsFromPath(e.path)
	if err != nil {
		e.log.Error().Err(err).Str(zf.Path, e.path).Msg("reading extra records")
		return
	}

	// If there are no records, ignore the update.
	if records == nil {
		return
	}

	e.mu.Lock()

	// If there has not been any change, ignore the update.
	if newHash == e.hash {
		e.mu.Unlock()

		return
	}

	oldCount := e.records.Len()

	e.records = set.SetOf(records)
	e.hash = newHash
	toSend := e.records.Slice()

	e.log.Trace().
		Interface(zf.Records, e.records).
		Msgf("extra records updated, count old: %d, new: %d", oldCount, e.records.Len())

	// Release the lock before the (potentially blocking) send so a slow or
	// absent consumer cannot stall Records() readers, and abort the send on
	// shutdown instead of leaking this goroutine on the closed-down channel.
	e.mu.Unlock()

	select {
	case e.updateCh <- toSend:
	case <-e.closeCh:
	}
}

// ReadExtraRecordsFromPath reads a file of [tailcfg.DNSRecord] in the format its
// extension names (see [util.UnmarshalByExt]) and returns the records and the
// hash of the file.
func ReadExtraRecordsFromPath(path string) ([]tailcfg.DNSRecord, [32]byte, error) {
	var zero [32]byte

	b, err := os.ReadFile(path)
	if err != nil {
		return nil, zero, fmt.Errorf("reading path: %s, err: %w", path, err)
	}

	// If the read was triggered too fast, and the file is not complete, ignore the update
	// if the file is empty. A consecutive update will be triggered when the file is complete.
	if len(b) == 0 {
		return nil, zero, nil
	}

	// Hash first: decoding HuJSON may rewrite comments in b.
	hash := sha256.Sum256(b)

	records, err := ParseExtraRecords(path, filepath.Ext(path), b)
	if err != nil {
		return nil, zero, err
	}

	for _, warning := range ExtraRecordWarnings(path, records) {
		log.Warn().Msg(warning)
	}

	return records, hash, nil
}

// ParseExtraRecords decodes extra records in the format ext names; name
// names them in errors.
func ParseExtraRecords(name, ext string, b []byte) ([]tailcfg.DNSRecord, error) {
	// YAML skips null elements when decoding into a slice of structs.
	items, err := util.UnmarshalAs[[]*tailcfg.DNSRecord](name, ext, b, true)
	if err != nil {
		return nil, fmt.Errorf("unmarshalling records: %w", err)
	}

	if items == nil {
		return nil, fmt.Errorf("%s: %w", name, errRecordList)
	}

	records := make([]tailcfg.DNSRecord, len(items))
	for i, item := range items {
		if item == nil {
			return nil, fmt.Errorf("%s[%d] %w", name, i, errRecordObject)
		}

		records[i] = *item
	}

	err = ValidateExtraRecords(name, records)
	if err != nil {
		return nil, err
	}

	return records, nil
}

var (
	errRecordList   = errors.New("expected a list of DNS records")
	errRecordObject = errors.New("must be a DNS record")
	errRecordName   = errors.New("must be a nonempty DNS name")
	errRecordType   = errors.New("must be A, AAAA or empty")
	errRecordValue  = errors.New("must be an IP address")
)

// ValidateExtraRecords checks inline and file records before clients silently drop them.
func ValidateExtraRecords(source string, records []tailcfg.DNSRecord) error {
	for i, record := range records {
		// ToFQDN treats a missing name as the DNS root.
		_, err := dnsname.ToFQDN(record.Name)
		if err != nil || record.Name == "" {
			return fmt.Errorf("%s[%d].name %w", source, i, errRecordName)
		}

		switch record.Type {
		case "", "A", "AAAA":
		default:
			return fmt.Errorf("%s[%d].type %w", source, i, errRecordType)
		}

		_, err = netip.ParseAddr(record.Value)
		if err != nil {
			return fmt.Errorf("%s[%d].value %w", source, i, errRecordValue)
		}
	}

	return nil
}

// ExtraRecordWarnings reports type mismatches that clients resolve from the IP.
func ExtraRecordWarnings(source string, records []tailcfg.DNSRecord) []string {
	var warnings []string

	for i, record := range records {
		if record.Type != "A" && record.Type != "AAAA" {
			continue
		}

		ip, err := netip.ParseAddr(record.Value)
		if err != nil {
			continue
		}

		inferred := "A"
		if ip.Is6() {
			inferred = "AAAA"
		}

		if record.Type != inferred {
			warnings = append(warnings, fmt.Sprintf(
				"%s[%d].type is %s but clients infer %s from the address",
				source,
				i,
				record.Type,
				inferred,
			))
		}
	}

	return warnings
}
