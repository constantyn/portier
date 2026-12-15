// Package audit writes the request log to SQLite (design §5.8). Writes are
// batched to limit disk wear.
package audit

import (
	"database/sql"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Entry struct {
	TS         time.Time
	CallerNode string
	CallerTags string
	Device     string
	Method     string
	Path       string
	Decision   string // allow | deny
	Reason     string
	Status     int
	BytesOut   int64
	DurationMS int64
}

type Log struct {
	db   *sql.DB
	mu   sync.Mutex
	buf  []Entry
	stop chan struct{}
	done chan struct{}
}

const schema = `
CREATE TABLE IF NOT EXISTS requests (
  ts INTEGER, caller_node TEXT, caller_tags TEXT, device TEXT,
  method TEXT, path TEXT, decision TEXT, reason TEXT,
  status INTEGER, bytes_out INTEGER, duration_ms INTEGER
);
CREATE TABLE IF NOT EXISTS config_changes (
  ts INTEGER, user TEXT, action TEXT, device TEXT, before_json TEXT, after_json TEXT
);`

func Open(path string) (*Log, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	l := &Log{db: db, stop: make(chan struct{}), done: make(chan struct{})}
	go l.loop()
	return l, nil
}

func (l *Log) Add(e Entry) {
	l.mu.Lock()
	l.buf = append(l.buf, e)
	l.mu.Unlock()
}

func (l *Log) loop() {
	defer close(l.done)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			l.Flush()
		case <-l.stop:
			l.Flush()
			return
		}
	}
}

func (l *Log) Flush() {
	l.mu.Lock()
	batch := l.buf
	l.buf = nil
	l.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	tx, err := l.db.Begin()
	if err != nil {
		return
	}
	for _, e := range batch {
		tx.Exec(`INSERT INTO requests VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			e.TS.Unix(), e.CallerNode, e.CallerTags, e.Device, e.Method, e.Path,
			e.Decision, e.Reason, e.Status, e.BytesOut, e.DurationMS)
	}
	tx.Commit()
}

// Recent returns the newest n flushed entries.
func (l *Log) Recent(n int) ([]Entry, error) {
	rows, err := l.db.Query(`SELECT ts,caller_node,caller_tags,device,method,path,decision,reason,status,bytes_out,duration_ms
		FROM requests ORDER BY rowid DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var ts int64
		if err := rows.Scan(&ts, &e.CallerNode, &e.CallerTags, &e.Device, &e.Method, &e.Path,
			&e.Decision, &e.Reason, &e.Status, &e.BytesOut, &e.DurationMS); err != nil {
			return nil, err
		}
		e.TS = time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (l *Log) Close() error {
	close(l.stop)
	<-l.done
	return l.db.Close()
}
