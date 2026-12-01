// Package jail shares jails between middleware instances, and keeps a jail in
// sync with a file.
//
// The jail file holds one ban per line: "<ip>[,<RFC 3339 time>]". The time is
// when the ban started. A line without a time starts the ban when the plugin
// reads the line. Empty lines and lines that start with "#" are skipped.
//
// The plugin appends a line for each new ban, and reads the lines that other
// tools append (for example fail2ban or CrowdSec). The plugin never removes a
// line: rotate or truncate the file to clean it up.
package jail

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tomMoulard/fail2ban/pkg/fail2ban"
	"github.com/tomMoulard/fail2ban/pkg/logger"
	utime "github.com/tomMoulard/fail2ban/pkg/utils/time"
)

// reloadInterval is the time between two reads of a jail file.
const reloadInterval = 10 * time.Second

// fileMode is the mode of a jail file that the plugin creates.
const fileMode = 0o600

// banQueueSize is the number of bans that can wait to be written to a jail
// file. When the queue is full, the new bans stay in memory only.
const banQueueSize = 1024

var (
	jailsMu sync.Mutex
	jails   = make(map[string]*fail2ban.Jail)
)

// Get returns the jail for path, and creates it on the first call. All the
// callers with the same path share the same jail. When path is empty, the
// jail is in memory only. Otherwise, the jail loads the bans from the file at
// path, writes the new bans to it, and reads it again every reloadInterval.
func Get(path string) (*fail2ban.Jail, error) {
	key := path

	if path != "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve the jail path %q: %w", path, err)
		}

		key = abs
	}

	jailsMu.Lock()
	defer jailsMu.Unlock()

	if j, ok := jails[key]; ok {
		return j, nil
	}

	j := fail2ban.NewJail()

	if key != "" {
		store, err := newFileStore(key, j)
		if err != nil {
			return nil, err
		}

		go store.run(reloadInterval)
	}

	jails[key] = j

	return j, nil
}

type ban struct {
	at time.Time
	ip string
}

// fileStore keeps a jail and a file in sync. Only run, and the functions it
// calls, touch the file.
type fileStore struct {
	jail *fail2ban.Jail
	bans chan ban
	// info describes the file at the last read, nil if there was no file.
	info fs.FileInfo
	path string
	// offset is the number of bytes of the file already read.
	offset int64
}

// newFileStore loads the bans from path into j, and sets j.OnBan to queue the
// new bans for run. A missing file is an empty jail.
func newFileStore(path string, j *fail2ban.Jail) (*fileStore, error) {
	store := &fileStore{
		jail: j,
		bans: make(chan ban, banQueueSize),
		path: path,
	}

	err := store.reload()
	if err != nil {
		return nil, err
	}

	j.OnBan = store.queue

	return store, nil
}

// queue adds a ban to the queue. It never blocks, because the jail calls it
// while it holds its lock.
func (s *fileStore) queue(ip string, at time.Time) {
	select {
	case s.bans <- ban{ip: ip, at: at}:
	default:
		logger.Warn("Plugin: FailToBan: jail file queue is full, the ban is not written",
			logger.WithIP(ip),
			logger.WithPath(s.path),
		)
	}
}

// run writes the queued bans to the file, and reads the file every interval.
// It never returns: a jail lives as long as Traefik.
func (s *fileStore) run(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case b := <-s.bans:
			err := s.write(b)
			if err != nil {
				logger.Error("Plugin: FailToBan: failed to write the jail file",
					logger.WithIP(b.ip),
					logger.WithPath(s.path),
					logger.WithErr(err.Error()),
				)
			}
		case <-ticker.C:
			err := s.reload()
			if err != nil {
				logger.Error("Plugin: FailToBan: failed to read the jail file",
					logger.WithPath(s.path),
					logger.WithErr(err.Error()),
				)
			}
		}
	}
}

// write appends a ban to the file.
func (s *fileStore) write(b ban) error {
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, fileMode)
	if err != nil {
		return fmt.Errorf("failed to open %q: %w", s.path, err)
	}

	_, err = f.WriteString(b.ip + "," + b.at.Format(time.RFC3339Nano) + "\n")
	if err != nil {
		_ = f.Close()

		return fmt.Errorf("failed to write %q: %w", s.path, err)
	}

	err = f.Close()
	if err != nil {
		return fmt.Errorf("failed to close %q: %w", s.path, err)
	}

	return nil
}

// reload applies the lines added to the file since the last read. It reads the
// file from the start when another file replaced it, or when the file got
// smaller or changed without growing.
func (s *fileStore) reload() error {
	info, err := os.Stat(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		s.info = nil
		s.offset = 0

		return nil
	}

	if err != nil {
		return fmt.Errorf("failed to read the jail file %q: %w", s.path, err)
	}

	if info.IsDir() {
		return fmt.Errorf("the jail file %q is a directory", s.path)
	}

	if s.info == nil || !os.SameFile(s.info, info) || info.Size() < s.offset ||
		(info.Size() == s.offset && !info.ModTime().Equal(s.info.ModTime())) {
		s.offset = 0
	}

	s.info = info

	if info.Size() == s.offset {
		return nil
	}

	content, err := s.readFrom(s.offset)
	if err != nil {
		return err
	}

	// Keep a line without its newline for the next read: another tool can
	// still be writing it.
	end := strings.LastIndexByte(content, '\n') + 1
	s.offset += int64(end)

	for _, line := range strings.Split(content[:end], "\n") { //nolint:modernize // Yaegi cannot range over the iterator of strings.SplitSeq.
		s.apply(line)
	}

	return nil
}

func (s *fileStore) readFrom(offset int64) (string, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return "", fmt.Errorf("failed to open the jail file %q: %w", s.path, err)
	}

	defer func() { _ = f.Close() }()

	_, err = f.Seek(offset, io.SeekStart)
	if err != nil {
		return "", fmt.Errorf("failed to seek in the jail file %q: %w", s.path, err)
	}

	content, err := io.ReadAll(f)
	if err != nil {
		return "", fmt.Errorf("failed to read the jail file %q: %w", s.path, err)
	}

	return string(content), nil
}

// apply puts the IP of one line of the file in jail.
func (s *fileStore) apply(line string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}

	ip, at, hasTime := strings.Cut(line, ",")
	ip = strings.TrimSpace(ip)

	if net.ParseIP(ip) == nil {
		logger.Warn("Plugin: FailToBan: skipped a jail file line without a valid IP",
			logger.WithPath(s.path),
			logger.WithErr("invalid IP "+ip),
		)

		return
	}

	bannedAt := utime.Now()

	if hasTime {
		var err error

		bannedAt, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(at))
		if err != nil {
			logger.Warn("Plugin: FailToBan: skipped a jail file line without a valid RFC 3339 time",
				logger.WithIP(ip),
				logger.WithPath(s.path),
				logger.WithErr(err.Error()),
			)

			return
		}
	}

	s.jail.Apply(ip, bannedAt)
}
