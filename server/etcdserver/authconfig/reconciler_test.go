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
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"go.etcd.io/etcd/server/v3/auth"
)

type fakeCluster struct {
	leader     bool
	state      State
	generation int64
	// writes records generation writes and ops in order.
	writes []string
	errFor map[OpKind]error
}

func (f *fakeCluster) confirmLeader(context.Context) bool { return f.leader }
func (f *fakeCluster) readState() (State, error)          { return f.state, nil }
func (f *fakeCluster) readGeneration(context.Context) (int64, error) {
	return f.generation, nil
}

func (f *fakeCluster) writeGeneration(_ context.Context, gen int64) error {
	f.generation = gen
	f.writes = append(f.writes, "generation")
	return nil
}

func (f *fakeCluster) apply(_ context.Context, op Op) error {
	f.writes = append(f.writes, op.String())
	return f.errFor[op.Kind]
}

func newTestReconciler(t *testing.T, file string, c cluster) *Reconciler {
	path := filepath.Join(t.TempDir(), "auth.yaml")
	require.NoError(t, os.WriteFile(path, []byte(file), 0o600))
	return &Reconciler{lg: zaptest.NewLogger(t), path: path, c: c}
}

func TestPassConvergedIssuesNoWrites(t *testing.T) {
	st := convergedState(t)
	st.AuthEnabled = true
	c := &fakeCluster{leader: true, state: st, generation: 2}
	res, err := newTestReconciler(t, validFile, c).Pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, Result{}, res)
	assert.Empty(t, c.writes)
}

func TestPassWritesNewerGenerationBeforeMutating(t *testing.T) {
	c := &fakeCluster{leader: true, state: emptyState(), generation: 1}
	res, err := newTestReconciler(t, validFile, c).Pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int64(2), c.generation)
	assert.Equal(t, "generation", c.writes[0])
	assert.Equal(t, "auth enable", c.writes[len(c.writes)-1])
	assert.Equal(t, len(c.writes)-1, res.Applied)
}

func TestPassEqualGenerationStillReconciles(t *testing.T) {
	c := &fakeCluster{leader: true, state: emptyState(), generation: 2}
	_, err := newTestReconciler(t, validFile, c).Pass(context.Background())
	require.NoError(t, err)
	assert.NotContains(t, c.writes, "generation")
	assert.Contains(t, c.writes, "auth enable")
}

func TestPassIgnoresOlderGeneration(t *testing.T) {
	c := &fakeCluster{leader: true, state: emptyState(), generation: 3}
	res, err := newTestReconciler(t, validFile, c).Pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "older generation", res.Skipped)
	assert.Empty(t, c.writes)
	assert.Equal(t, int64(3), c.generation)
}

func TestPassFollowerAppliesNothing(t *testing.T) {
	c := &fakeCluster{leader: false, state: emptyState()}
	res, err := newTestReconciler(t, validFile, c).Pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "not leader", res.Skipped)
	assert.Empty(t, c.writes)
}

func TestPassInvalidFileAppliesNothing(t *testing.T) {
	c := &fakeCluster{leader: true, state: emptyState()}
	r := newTestReconciler(t, "auth: enabled\nusers:\n- name: app\n", c)
	_, err := r.Pass(context.Background())
	require.Error(t, err)
	assert.Empty(t, c.writes)
	assert.Equal(t, float64(0), testutil.ToFloat64(configValid))

	require.NoError(t, os.WriteFile(r.path, []byte(validFile), 0o600))
	_, err = r.Pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, float64(1), testutil.ToFloat64(configValid))
}

func TestPassMissingFileAppliesNothing(t *testing.T) {
	c := &fakeCluster{leader: true, state: emptyState()}
	r := &Reconciler{lg: zaptest.NewLogger(t), path: filepath.Join(t.TempDir(), "missing.yaml"), c: c}
	_, err := r.Pass(context.Background())
	require.Error(t, err)
	assert.Empty(t, c.writes)
}

func TestPassTreatsAlreadyConvergedErrorsAsSuccess(t *testing.T) {
	c := &fakeCluster{leader: true, state: emptyState(), generation: 2, errFor: map[OpKind]error{
		OpUserAdd: auth.ErrUserAlreadyExist,
		OpRoleAdd: auth.ErrRoleAlreadyExist,
	}}
	res, err := newTestReconciler(t, validFile, c).Pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, len(c.writes)-3-2, res.Applied, "3 user adds and 2 role adds were not counted")
}

func TestPassStopsOnUnexpectedError(t *testing.T) {
	c := &fakeCluster{leader: true, state: emptyState(), generation: 2, errFor: map[OpKind]error{
		OpRoleGrantPermission: auth.ErrPermissionDenied,
	}}
	_, err := newTestReconciler(t, validFile, c).Pass(context.Background())
	require.ErrorIs(t, err, auth.ErrPermissionDenied)
	assert.NotContains(t, c.writes, "auth enable")
}

func TestFileChanged(t *testing.T) {
	c := &fakeCluster{leader: false, state: emptyState()}
	r := newTestReconciler(t, validFile, c)
	assert.True(t, r.fileChanged(), "never read")
	_, err := r.Pass(context.Background())
	require.NoError(t, err)
	assert.False(t, r.fileChanged(), "unchanged since last pass")
	require.NoError(t, os.WriteFile(r.path, []byte(validFile+"\n"), 0o600))
	assert.True(t, r.fileChanged(), "content changed")
}
