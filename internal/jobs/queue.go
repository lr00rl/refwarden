package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/lr00rl/refwarden/internal/store"
)

// WorkFn executes one queued job and logs progress lines through logf.
type WorkFn func(ctx context.Context, job *store.Job, logf func(string)) error

type queuedItem struct {
	job *store.Job
	fn  WorkFn
}

// Queue runs heavy mirror jobs strictly one at a time and streams live logs to SSE subscribers.
type Queue struct {
	store *store.Store
	ch    chan queuedItem

	mu      sync.RWMutex
	subs    map[string]map[chan string]struct{}
	active  *store.Job
	pending map[string]*store.Job
}

func NewQueue(st *store.Store) *Queue {
	return &Queue{
		store:   st,
		ch:      make(chan queuedItem, 64),
		subs:    make(map[string]map[chan string]struct{}),
		pending: make(map[string]*store.Job),
	}
}

// Start launches the single worker goroutine; stops when ctx is cancelled.
func (q *Queue) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case item := <-q.ch:
				q.runOne(ctx, item)
			}
		}
	}()
}

// Enqueue creates a persisted job record and schedules fn on the serial worker.
// Returns an existing active/queued job without duplicating if an identical kind+target is already pending.
func (q *Queue) Enqueue(kind, target, actor string, fn WorkFn) (*store.Job, error) {
	key := kind + ":" + target
	q.mu.Lock()
	if existing, ok := q.pending[key]; ok {
		q.mu.Unlock()
		return existing, nil
	}
	id := newJobID()
	j := &store.Job{
		ID:        id,
		Kind:      kind,
		Target:    target,
		Actor:     actor,
		State:     store.JobQueued,
		CreatedAt: time.Now().UTC(),
		Logs:      []string{fmt.Sprintf("[%s] queued %s for %s", time.Now().UTC().Format("15:04:05"), kind, target)},
	}
	if err := q.store.SaveJob(j); err != nil {
		q.mu.Unlock()
		return nil, err
	}
	select {
	case q.ch <- queuedItem{job: j, fn: fn}:
		q.pending[key] = j
		q.mu.Unlock()
		return j, nil
	default:
		q.mu.Unlock()
		j.State = store.JobFailed
		j.Error = "job queue is full"
		_ = q.store.SaveJob(j)
		return j, fmt.Errorf("job queue is full")
	}
}

func (q *Queue) runOne(ctx context.Context, item queuedItem) {
	j := item.job
	j.StartedAt = time.Now().UTC()
	q.mu.Lock()
	q.active = j
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		q.active = nil
		delete(q.pending, j.Kind+":"+j.Target)
		q.mu.Unlock()
		q.closeSubs(j.ID)
	}()

	logf := func(msg string) {
		line := fmt.Sprintf("[%s] %s", time.Now().UTC().Format("15:04:05"), msg)
		q.mu.Lock()
		j.Logs = append(j.Logs, line)
		if len(j.Logs) > 500 {
			j.Logs = j.Logs[len(j.Logs)-500:]
		}
		_ = q.store.SaveJob(j)
		for ch := range q.subs[j.ID] {
			select {
			case ch <- line:
			default:
			}
		}
		q.mu.Unlock()
	}

	err := item.fn(ctx, j, logf)
	j.FinishedAt = time.Now().UTC()
	if err != nil {
		j.State = store.JobFailed
		j.Error = err.Error()
		logf("ERROR: " + err.Error())
	} else {
		j.State = store.JobDone
		if j.Summary == "" {
			j.Summary = "completed"
		}
		logf("DONE: " + j.Summary)
	}
	_ = q.store.SaveJob(j)
}

// Subscribe returns a channel receiving live log lines for jobID and an unsubscribe func.
func (q *Queue) Subscribe(jobID string) (chan string, func()) {
	ch := make(chan string, 64)
	q.mu.Lock()
	if q.subs[jobID] == nil {
		q.subs[jobID] = make(map[chan string]struct{})
	}
	q.subs[jobID][ch] = struct{}{}
	q.mu.Unlock()
	unsub := func() {
		q.mu.Lock()
		if m, ok := q.subs[jobID]; ok {
			delete(m, ch)
			if len(m) == 0 {
				delete(q.subs, jobID)
			}
		}
		q.mu.Unlock()
	}
	return ch, unsub
}

func (q *Queue) closeSubs(jobID string) {
	q.mu.Lock()
	for ch := range q.subs[jobID] {
		close(ch)
	}
	delete(q.subs, jobID)
	q.mu.Unlock()
}

func newJobID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
}
