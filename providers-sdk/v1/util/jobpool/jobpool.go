// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package jobpool

import (
	"errors"
	"fmt"
	"runtime/debug"
	"sync"

	"github.com/rs/zerolog/log"
)

type JobResult any

// Job encapsulates a work item that should go in a work pool.
type Job struct {
	Err    error
	Result JobResult
	f      func() (JobResult, error)
}

// NewJob initializes a new job based on given params.
func NewJob(f func() (JobResult, error)) *Job {
	return &Job{f: f}
}

// Run runs a job and does appropriate accounting via a given sync.WorkGroup
//
// A panic in the job becomes its error. The pool runs jobs in goroutines of its
// own, where a panic would end the provider process and every scan that uses it.
func (t *Job) Run(wg *sync.WaitGroup) {
	defer wg.Done()
	defer func() {
		if r := recover(); r != nil {
			log.Error().Interface("panic", r).Str("stack", string(debug.Stack())).Msg("panic in a jobpool job")
			t.Result, t.Err = nil, fmt.Errorf("panic in a parallel task: %v", r)
		}
	}()
	if t.f == nil {
		t.Err = fmt.Errorf("no function to run in jobpool: %s", t.Err)
		return
	}
	t.Result, t.Err = t.f()
}

// Pool is a worker group that runs a number of jobs
type Pool struct {
	Jobs []*Job

	concurrency int // the amount of jobs to run concurrently
	jobsChan    chan *Job
	wg          sync.WaitGroup
}

// CreatePool takes a slice of jobs and a concurrency int, creating a channel to handle the jobs
func CreatePool(jobs []*Job, concurrency int) *Pool {
	return &Pool{
		Jobs:        jobs,
		concurrency: concurrency,
		jobsChan:    make(chan *Job),
	}
}

// HasErrors returns a bool base on the existence of errors in the job.
func (p *Pool) HasErrors() bool {
	for _, job := range p.Jobs {
		if job.Err != nil {
			return true
		}
	}
	return false
}

// GetErrors returns all errors from jobs run.
func (p *Pool) GetErrors() error {
	var err error
	for _, job := range p.Jobs {
		if job.Err != nil {
			if err == nil {
				err = job.Err
			} else {
				err = errors.Join(err, job.Err)
			}
		}
	}
	return err
}

// Run runs all work within the pool and blocks until it's finished.
func (p *Pool) Run() {
	for i := 0; i < p.concurrency; i++ {
		go p.work()
	}

	p.wg.Add(len(p.Jobs))
	for i := range p.Jobs {
		p.jobsChan <- p.Jobs[i]
	}

	// all workers return
	close(p.jobsChan)

	p.wg.Wait()
}

// The work loop for any single goroutine.
func (p *Pool) work() {
	for job := range p.jobsChan {
		job.Run(&p.wg)
	}
}
