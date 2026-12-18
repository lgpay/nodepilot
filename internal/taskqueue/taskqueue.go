// Package taskqueue provides a small bounded in-process worker queue.
package taskqueue

import (
	"log"
	"runtime/debug"
	"sync"
)

type Job func()

type Queue struct {
	jobs     chan Job
	workers  sync.WaitGroup
	inFlight sync.WaitGroup
	mu       sync.RWMutex
	stopped  bool
	stopOnce sync.Once
}

func New(buffer, workerCount int) *Queue {
	if buffer < 1 {
		buffer = 1
	}
	if workerCount < 1 {
		workerCount = 1
	}
	q := &Queue{jobs: make(chan Job, buffer)}
	q.workers.Add(workerCount)
	for i := 0; i < workerCount; i++ {
		go q.run()
	}
	return q
}

func (q *Queue) run() {
	defer q.workers.Done()
	for job := range q.jobs {
		func() {
			defer q.inFlight.Done()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[taskqueue] job panic recovered: %v\n%s", r, debug.Stack())
				}
			}()
			job()
		}()
	}
}

func (q *Queue) Submit(job Job) bool {
	if job == nil {
		return false
	}
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.stopped {
		return false
	}
	q.inFlight.Add(1)
	select {
	case q.jobs <- job:
		return true
	default:
		q.inFlight.Done()
		return false
	}
}

// WaitIdle blocks until all currently queued and running jobs finish.
func (q *Queue) WaitIdle() {
	q.inFlight.Wait()
}

// Stop rejects new jobs, drains queued jobs, and waits for workers to exit.
func (q *Queue) Stop() {
	q.stopOnce.Do(func() {
		q.mu.Lock()
		q.stopped = true
		close(q.jobs)
		q.mu.Unlock()
		q.workers.Wait()
	})
}
