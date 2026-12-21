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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.etcd.io/etcd/api/v3/authpb"
)

func mustDesired(t *testing.T, data string) State {
	t.Helper()
	d, err := Parse([]byte(data))
	require.NoError(t, err)
	return d.State
}

func emptyState() State {
	return State{Users: map[string]map[string]struct{}{}, Roles: map[string]map[permKey]authpb.Permission_Type{}}
}

// convergedState is what the auth store holds once validFile is applied.
func convergedState(t *testing.T) State {
	t.Helper()
	st := mustDesired(t, validFile)
	st.Users[rootUser] = map[string]struct{}{rootRole: {}}
	return st
}

func opStrings(ops []Op) []string {
	var s []string
	for _, op := range ops {
		s = append(s, op.String())
	}
	return s
}

func TestPlanBootstrap(t *testing.T) {
	ops := Plan(mustDesired(t, validFile), emptyState())
	assert.Equal(t, []string{
		"user add root",
		"user grant-role root root",
		"role add app",
		"role add everything",
		`role grant-permission app READWRITE "/app/" "/app0"`,
		`role grant-permission app READ "/shared" "/shared0"`,
		`role grant-permission app WRITE "/single" ""`,
		`role grant-permission everything READ "\x00" "\x00"`,
		"user add admin",
		"user add app-client",
		"user grant-role admin root",
		"user grant-role app-client app",
		"user grant-role app-client everything",
		"auth enable",
	}, opStrings(ops))
}

func TestPlanConvergedIsNoop(t *testing.T) {
	current := convergedState(t)
	current.AuthEnabled = true
	assert.Empty(t, Plan(mustDesired(t, validFile), current))
}

func TestPlanUpdatesPermissionType(t *testing.T) {
	current := convergedState(t)
	current.AuthEnabled = true
	current.Roles["app"][permKey{key: "/single"}] = authpb.READ
	assert.Equal(t, []string{`role grant-permission app WRITE "/single" ""`}, opStrings(Plan(mustDesired(t, validFile), current)))
}

func TestPlanRevokesAndDeletesWhatTheFileDropped(t *testing.T) {
	current := convergedState(t)
	current.AuthEnabled = true
	current.Users["app-client"]["stale-role"] = struct{}{}
	current.Users["gone"] = map[string]struct{}{"app": {}}
	current.Roles["app"][permKey{key: "/extra"}] = authpb.READ
	current.Roles["stale-role"] = map[permKey]authpb.Permission_Type{{key: "/x"}: authpb.READ}

	assert.Equal(t, []string{
		"user revoke-role app-client stale-role",
		`role revoke-permission app "/extra" ""`,
		"user delete gone",
		"role delete stale-role",
	}, opStrings(Plan(mustDesired(t, validFile), current)))
}

func TestPlanAddsBeforeRemoving(t *testing.T) {
	current := convergedState(t)
	current.AuthEnabled = true
	desired := mustDesired(t, `
auth: enabled
roles:
- name: app-v2
users:
- name: admin
  roles: [root]
- name: app-client
  roles: [app-v2]
`)
	assert.Equal(t, []string{
		"role add app-v2",
		"user grant-role app-client app-v2",
		"user revoke-role app-client app",
		"user revoke-role app-client everything",
		"role delete app",
		"role delete everything",
	}, opStrings(Plan(desired, current)))
}

func TestPlanDisableRunsFirstAndKeepsUsers(t *testing.T) {
	current := convergedState(t)
	current.AuthEnabled = true
	desired := mustDesired(t, validFile)
	desired.AuthEnabled = false
	assert.Equal(t, []string{"auth disable"}, opStrings(Plan(desired, current)))

	desired.Users["new"] = map[string]struct{}{}
	ops := Plan(desired, current)
	assert.Equal(t, []string{"auth disable", "user add new"}, opStrings(ops))
}

func TestPlanNeverRevokesOrDeletesRoot(t *testing.T) {
	current := convergedState(t)
	current.AuthEnabled = true
	current.Users[rootUser]["app"] = struct{}{}
	current.Roles[rootRole] = map[permKey]authpb.Permission_Type{}
	assert.Empty(t, Plan(mustDesired(t, validFile), current))

	ops := Plan(mustDesired(t, "auth: disabled\n"), current)
	for _, op := range ops {
		if op.Kind == OpUserDelete || op.Kind == OpUserRevokeRole {
			assert.NotEqual(t, rootUser, op.User, op.String())
		}
		if op.Kind == OpRoleDelete {
			assert.NotEqual(t, rootRole, op.Role, op.String())
		}
	}
}

func TestPlanRestoresRootRole(t *testing.T) {
	current := convergedState(t)
	current.AuthEnabled = false
	current.Users[rootUser] = map[string]struct{}{}
	desired := mustDesired(t, validFile)
	assert.Equal(t, []string{"user grant-role root root", "auth enable"}, opStrings(Plan(desired, current)))
}
