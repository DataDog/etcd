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

package integration

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/server/v3/etcdserver"
	"go.etcd.io/etcd/server/v3/etcdserver/authconfig"
)

const authConfigV1 = `
generation: 1
auth: enabled
roles:
- name: app
  permissions:
  - {type: readwrite, key: /app/, prefix: true}
  - {type: read, key: /shared/, prefix: true}
users:
- name: admin
  roles: [root]
- name: app-client
  roles: [app]
`

// authConfigV2 drops the read grant on /shared/.
const authConfigV2 = `
generation: 2
auth: enabled
roles:
- name: app
  permissions:
  - {type: readwrite, key: /app/, prefix: true}
users:
- name: admin
  roles: [root]
- name: app-client
  roles: [app]
`

func authUsers(t *testing.T, s *etcdserver.EtcdServer) []string {
	t.Helper()
	resp, err := s.UserList(s.AuthStore().WithRoot(context.Background()), &pb.AuthUserListRequest{})
	require.NoError(t, err)
	sort.Strings(resp.Users)
	return resp.Users
}

func authRolePermKeys(t *testing.T, s *etcdserver.EtcdServer, role string) []string {
	t.Helper()
	resp, err := s.RoleGet(s.AuthStore().WithRoot(context.Background()), &pb.AuthRoleGetRequest{Role: role})
	require.NoError(t, err)
	var keys []string
	for _, p := range resp.Perm {
		keys = append(keys, string(p.Key))
	}
	return keys
}

func TestV3AuthConfigReconcile(t *testing.T) {
	BeforeTest(t)
	clus := NewClusterV3(t, &ClusterConfig{Size: 3})
	defer clus.Terminate(t)

	path := filepath.Join(t.TempDir(), "auth.yaml")
	require.NoError(t, os.WriteFile(path, []byte(authConfigV1), 0o600))
	reconcilers := make([]*authconfig.Reconciler, len(clus.Members))
	for i, m := range clus.Members {
		reconcilers[i] = authconfig.Start(m.s, path, time.Hour)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Startup happened before the reconcilers ran, so drive the first pass.
	lead := clus.WaitLeader(t)
	_, err := reconcilers[lead].Pass(ctx)
	require.NoError(t, err)
	for _, m := range clus.Members {
		require.Eventually(t, m.s.AuthStore().IsAuthEnabled, 10*time.Second, 50*time.Millisecond, "auth enabled on every member")
	}
	ls := clus.Members[lead].s
	assert.Equal(t, []string{"admin", "app-client", "root"}, authUsers(t, ls))
	assert.Equal(t, []string{"/app/", "/shared/"}, authRolePermKeys(t, ls, "app"))

	authRev, committed := ls.AuthStore().Revision(), ls.CommittedIndex()
	res, err := reconcilers[lead].Pass(ctx)
	require.NoError(t, err)
	assert.Zero(t, res.Applied)
	assert.Equal(t, authRev, ls.AuthStore().Revision(), "converged pass does not bump the auth revision")
	assert.Equal(t, committed, ls.CommittedIndex(), "converged pass commits no raft entry")

	require.NoError(t, os.WriteFile(path, []byte(authConfigV2), 0o600))
	_, err = reconcilers[lead].Pass(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"/app/"}, authRolePermKeys(t, ls, "app"), "removed grant is revoked")

	require.NoError(t, os.WriteFile(path, []byte(authConfigV1), 0o600))
	res, err = reconcilers[lead].Pass(ctx)
	require.NoError(t, err)
	assert.Equal(t, "older generation", res.Skipped)
	assert.Equal(t, []string{"/app/"}, authRolePermKeys(t, ls, "app"), "older generation is ignored")
	require.NoError(t, os.WriteFile(path, []byte(authConfigV2), 0o600))

	// Drift the state, then change leader: the new leader's first commit in
	// its term triggers a pass that heals it.
	_, err = ls.UserDelete(ls.AuthStore().WithRoot(ctx), &pb.AuthUserDeleteRequest{Name: "app-client"})
	require.NoError(t, err)
	clus.Members[lead].Stop(t)
	defer clus.Members[lead].Restart(t)

	var others []*member
	for i, m := range clus.Members {
		if i != lead {
			others = append(others, m)
		}
	}
	newLead := clus.waitLeader(t, others)
	ns := others[newLead].s
	require.Eventually(t, func() bool {
		users := authUsers(t, ns)
		return len(users) == 3
	}, 10*time.Second, 100*time.Millisecond, "new leader restores the deleted user")
}

func TestV3AuthConfigDisable(t *testing.T) {
	BeforeTest(t)
	clus := NewClusterV3(t, &ClusterConfig{Size: 1})
	defer clus.Terminate(t)

	path := filepath.Join(t.TempDir(), "auth.yaml")
	require.NoError(t, os.WriteFile(path, []byte(authConfigV1), 0o600))
	r := authconfig.Start(clus.Members[0].s, path, time.Hour)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := r.Pass(ctx)
	require.NoError(t, err)
	require.True(t, clus.Members[0].s.AuthStore().IsAuthEnabled())

	require.NoError(t, os.WriteFile(path, []byte("generation: 2\nauth: disabled\nusers:\n- name: admin\n  roles: [root]\n"), 0o600))
	_, err = r.Pass(ctx)
	require.NoError(t, err)
	assert.False(t, clus.Members[0].s.AuthStore().IsAuthEnabled())
	assert.Equal(t, []string{"admin", "root"}, authUsers(t, clus.Members[0].s), "disable keeps file users, drops the rest")

	_, err = clus.Client(0).Put(ctx, "/any", "v")
	require.NoError(t, err, "unauthenticated writes work again")
}
