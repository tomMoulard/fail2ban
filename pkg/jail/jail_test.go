package jail

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tomMoulard/fail2ban/pkg/fail2ban"
	"github.com/tomMoulard/fail2ban/pkg/rules"
	utime "github.com/tomMoulard/fail2ban/pkg/utils/time"
)

func banRules() rules.RulesTransformed {
	return rules.RulesTransformed{
		Bantime:  time.Hour,
		Findtime: time.Hour,
		MaxRetry: 2,
		Enabled:  true,
	}
}

func appendLines(t *testing.T, path, lines string) {
	t.Helper()

	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)

	_, err = f.WriteString(lines)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func TestGet(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	a, err := Get(filepath.Join(dir, "jail.csv"))
	require.NoError(t, err)

	b, err := Get(filepath.Join(dir, ".", "jail.csv"))
	require.NoError(t, err)

	c, err := Get(filepath.Join(dir, "other.csv"))
	require.NoError(t, err)

	assert.Same(t, a, b, "the same path gives the same jail")
	assert.NotSame(t, a, c, "another path gives another jail")
}

func TestGet_unreadableFile(t *testing.T) {
	t.Parallel()

	_, err := Get(t.TempDir()) // a directory cannot be read as a jail file
	require.Error(t, err)
}

func TestFileStore_load(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "jail.csv")
	bannedAt := utime.Now().Add(-10 * time.Minute)
	appendLines(t, path, "# comment\n"+
		"\n"+
		"10.0.0.1\n"+
		" 10.0.0.2 , "+bannedAt.Format(time.RFC3339)+"\n"+
		"10.0.0.3,"+utime.Now().Add(-2*time.Hour).Format(time.RFC3339Nano)+"\n"+
		"not-an-ip\n"+
		"10.0.0.4,yesterday\n"+
		"::1\n"+
		"10.0.0.5") // no newline yet: an external writer is still writing it

	j := fail2ban.NewJail()
	_, err := newFileStore(path, j)
	require.NoError(t, err)

	f2b := fail2ban.NewWithJail(banRules(), nil, j)

	assert.False(t, f2b.IsNotBanned("10.0.0.1"), "an IP alone is banned from now on")
	assert.False(t, f2b.IsNotBanned("10.0.0.2"), "a ban that started 10 minutes ago lasts one hour")
	assert.Equal(t, bannedAt, j.IPs["10.0.0.2"].Viewed)
	assert.True(t, f2b.IsNotBanned("10.0.0.3"), "a ban older than bantime is over")
	assert.True(t, f2b.IsNotBanned("10.0.0.4"), "a line with a bad date is skipped")
	assert.False(t, f2b.IsNotBanned("::1"))
	assert.True(t, f2b.IsNotBanned("10.0.0.5"), "an unfinished line waits for its newline")
	assert.NotContains(t, j.IPs, "not-an-ip")
}

func TestFileStore_reload(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "jail.csv")

	j := fail2ban.NewJail()
	store, err := newFileStore(path, j)
	require.NoError(t, err, "a missing file is an empty jail")

	f2b := fail2ban.NewWithJail(banRules(), nil, j)
	assert.True(t, f2b.IsNotBanned("10.0.0.1"))

	appendLines(t, path, "10.0.0.1\n")
	require.NoError(t, store.reload())
	assert.False(t, f2b.IsNotBanned("10.0.0.1"), "a line added by another tool is read")

	// The ban ends, then the file is read again: the old line must not ban
	// the IP a second time.
	j.MuIP.Lock()
	entry := j.IPs["10.0.0.1"]
	entry.Denied = false
	j.IPs["10.0.0.1"] = entry
	j.MuIP.Unlock()

	require.NoError(t, store.reload())
	assert.True(t, f2b.IsNotBanned("10.0.0.1"), "lines already read are not applied again")

	// Another tool replaces the file (log rotation): it is read from the start.
	require.NoError(t, os.WriteFile(path+".new", []byte("10.0.0.2\n"), 0o600))
	require.NoError(t, os.Rename(path+".new", path))
	require.NoError(t, store.reload())
	assert.False(t, f2b.IsNotBanned("10.0.0.2"), "a rotated file is read from the start")

	// Another tool rewrites the file in place with the same size.
	require.NoError(t, os.WriteFile(path, []byte("10.0.0.3\n"), 0o600))
	require.NoError(t, os.Chtimes(path, time.Time{}, time.Now().Add(time.Minute))) // mtime has a coarse grain on some file systems
	require.NoError(t, store.reload())
	assert.False(t, f2b.IsNotBanned("10.0.0.3"), "a file rewritten in place is read from the start")

	// Another tool truncates the file.
	require.NoError(t, os.WriteFile(path, []byte("::2\n"), 0o600))
	require.NoError(t, store.reload())
	assert.False(t, f2b.IsNotBanned("::2"), "a truncated file is read from the start")

	require.NoError(t, os.Remove(path))
	require.NoError(t, store.reload(), "a removed file is not an error")
}

func TestFileStore_persistBan(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "jail.csv")

	j := fail2ban.NewJail()
	store, err := newFileStore(path, j)
	require.NoError(t, err)

	f2b := fail2ban.NewWithJail(banRules(), nil, j)
	assert.True(t, f2b.ShouldAllow("10.0.0.1"))
	assert.False(t, f2b.ShouldAllow("10.0.0.1"), "maxretry reached")

	require.Len(t, store.bans, 1)
	require.NoError(t, store.write(<-store.bans))

	content, err := os.ReadFile(filepath.Clean(path))
	require.NoError(t, err)
	assert.Equal(t, "10.0.0.1,"+utime.Now().Format(time.RFC3339Nano)+"\n", string(content))

	// A new jail on the same file, as after a Traefik restart.
	j2 := fail2ban.NewJail()
	_, err = newFileStore(path, j2)
	require.NoError(t, err)
	assert.False(t, fail2ban.NewWithJail(banRules(), nil, j2).IsNotBanned("10.0.0.1"), "the ban survives a restart")

	// Reading back its own line does not change the ban.
	require.NoError(t, store.reload())
	assert.Equal(t, 2, j.IPs["10.0.0.1"].Count)
}

func TestFileStore_queueFull(t *testing.T) {
	t.Parallel()

	j := fail2ban.NewJail()
	store, err := newFileStore(filepath.Join(t.TempDir(), "jail.csv"), j)
	require.NoError(t, err)

	for range cap(store.bans) + 1 {
		j.NotifyBan("10.0.0.1", utime.Now()) // must not block
	}

	assert.Len(t, store.bans, cap(store.bans))
}

func TestFileStore_run(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "jail.csv")

	j := fail2ban.NewJail()
	store, err := newFileStore(path, j)
	require.NoError(t, err)

	go store.run(10 * time.Millisecond)

	j.NotifyBan("10.0.0.1", utime.Now())
	appendLines(t, path, "10.0.0.2\n")

	f2b := fail2ban.NewWithJail(banRules(), nil, j)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		content, err := os.ReadFile(filepath.Clean(path))
		require.NoError(c, err)
		assert.Contains(c, string(content), "10.0.0.1,")
		assert.False(c, f2b.IsNotBanned("10.0.0.2"))
	}, 5*time.Second, 10*time.Millisecond)
}
