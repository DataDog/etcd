// Copyright 2026 The etcd Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package authconfig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"go.uber.org/zap"

	"go.etcd.io/etcd/server/v3/auth"
)

const (
	DefaultReconcileInterval = 5 * time.Minute
	// fileCheckInterval bounds how long a file change takes to be applied.
	// Polling the content, rather than watching inodes, also follows the
	// symlink swaps used by mounted config volumes.
	fileCheckInterval = 5 * time.Second
)

// cluster is what a reconcile pass needs from the server. It is implemented
// over *etcdserver.EtcdServer by serverCluster.
type cluster interface {
	// confirmLeader returns true only if this member is the leader and its
	// applied state is at least as recent as the cluster's committed state.
	confirmLeader(ctx context.Context) bool
	readState() (State, error)
	readGeneration(ctx context.Context) (int64, error)
	writeGeneration(ctx context.Context, gen int64) error
	apply(ctx context.Context, op Op) error
}

type Reconciler struct {
	lg       *zap.Logger
	path     string
	interval time.Duration
	c        cluster

	mu       sync.Mutex
	lastData []byte
}

const skipInvalidFile = "invalid file"

// Result summarizes one reconcile pass.
type Result struct {
	Skipped string
	Applied int
}

// Pass loads the file and, on the leader, reconciles etcd to it. An invalid
// file applies nothing.
func (r *Reconciler) Pass(ctx context.Context) (Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	data, desired, err := LoadFile(r.path)
	if data != nil {
		r.lastData = data
	}
	if err != nil {
		configValid.Set(0)
		r.lg.Error("rejected auth config file; nothing applied", zap.String("path", r.path), zap.Error(err))
		return Result{Skipped: skipInvalidFile}, err
	}
	configValid.Set(1)

	if !r.c.confirmLeader(ctx) {
		return Result{Skipped: "not leader"}, nil
	}

	stored, err := r.c.readGeneration(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("read generation: %w", err)
	}
	if desired.Generation < stored {
		r.lg.Warn("auth config file generation is older than the applied one; ignoring it",
			zap.Int64("file-generation", desired.Generation), zap.Int64("applied-generation", stored))
		return Result{Skipped: "older generation"}, nil
	}

	current, err := r.c.readState()
	if err != nil {
		return Result{}, fmt.Errorf("read auth state: %w", err)
	}
	ops := Plan(desired.State, current)

	// Record the generation before mutating, so that a member with an older
	// file that takes over mid-pass does not revert the newer changes.
	if desired.Generation > stored {
		if err := r.c.writeGeneration(ctx, desired.Generation); err != nil {
			return Result{}, fmt.Errorf("write generation: %w", err)
		}
	}

	var res Result
	for _, op := range ops {
		err := r.c.apply(ctx, op)
		if isAlreadyConverged(err) {
			continue
		}
		if err != nil {
			return res, fmt.Errorf("%s: %w", op, err)
		}
		res.Applied++
		changesApplied.Inc()
		r.lg.Info("applied auth config change", zap.Stringer("op", op), zap.Int64("generation", desired.Generation))
	}
	lastSuccess.SetToCurrentTime()
	return res, nil
}

func isAlreadyConverged(err error) bool {
	for _, target := range []error{
		auth.ErrUserAlreadyExist, auth.ErrRoleAlreadyExist,
		auth.ErrUserNotFound, auth.ErrRoleNotFound,
		auth.ErrRoleNotGranted, auth.ErrPermissionNotGranted,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func (r *Reconciler) fileChanged() bool {
	data, err := os.ReadFile(r.path)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		return r.lastData != nil
	}
	return !bytes.Equal(data, r.lastData)
}

// run reconciles on every new leader term (which includes startup), on file
// changes and every interval, until stopping is closed.
func (r *Reconciler) run(stopping <-chan struct{}, firstCommitInTerm func() <-chan struct{}, timeout time.Duration) {
	periodic := time.NewTicker(r.interval)
	defer periodic.Stop()
	fileCheck := time.NewTicker(fileCheckInterval)
	defer fileCheck.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-stopping
		cancel()
	}()

	pass := func(trigger string) {
		pctx, pcancel := context.WithTimeout(ctx, timeout)
		defer pcancel()
		res, err := r.Pass(pctx)
		switch {
		case res.Skipped == skipInvalidFile:
			// Pass already logged the rejection.
		case err != nil:
			r.lg.Warn("auth config reconcile failed", zap.String("trigger", trigger), zap.Error(err))
		case res.Skipped == "":
			r.lg.Debug("auth config reconciled", zap.String("trigger", trigger), zap.Int("applied", res.Applied))
		}
	}

	for {
		select {
		case <-stopping:
			return
		case <-firstCommitInTerm():
			pass("leader term")
		case <-periodic.C:
			pass("periodic")
		case <-fileCheck.C:
			if r.fileChanged() {
				pass("file change")
			}
		}
	}
}
