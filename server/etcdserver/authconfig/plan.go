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
	"fmt"
	"sort"

	"go.etcd.io/etcd/api/v3/authpb"
)

type OpKind int

const (
	OpAuthDisable OpKind = iota
	OpUserAdd
	OpUserGrantRole
	OpRoleAdd
	OpRoleGrantPermission
	OpUserRevokeRole
	OpRoleRevokePermission
	OpUserDelete
	OpRoleDelete
	OpAuthEnable
)

// Op is a single auth mutation, mapped 1:1 to an existing auth request.
type Op struct {
	Kind     OpKind
	User     string
	Role     string
	Key      string
	RangeEnd string
	PermType authpb.Permission_Type
}

func (o Op) String() string {
	switch o.Kind {
	case OpAuthDisable:
		return "auth disable"
	case OpAuthEnable:
		return "auth enable"
	case OpUserAdd:
		return fmt.Sprintf("user add %s", o.User)
	case OpUserDelete:
		return fmt.Sprintf("user delete %s", o.User)
	case OpUserGrantRole:
		return fmt.Sprintf("user grant-role %s %s", o.User, o.Role)
	case OpUserRevokeRole:
		return fmt.Sprintf("user revoke-role %s %s", o.User, o.Role)
	case OpRoleAdd:
		return fmt.Sprintf("role add %s", o.Role)
	case OpRoleDelete:
		return fmt.Sprintf("role delete %s", o.Role)
	case OpRoleGrantPermission:
		return fmt.Sprintf("role grant-permission %s %s %q %q", o.Role, o.PermType, o.Key, o.RangeEnd)
	case OpRoleRevokePermission:
		return fmt.Sprintf("role revoke-permission %s %q %q", o.Role, o.Key, o.RangeEnd)
	}
	return fmt.Sprintf("unknown op %d", o.Kind)
}

// Plan returns the ordered mutations that turn current into desired. It
// returns no ops when they already match.
//
// The root user and the root role are never revoked or deleted; the plan only
// makes sure root exists and holds role root so that auth can be enabled and
// the server can always act as root. Additions come before removals so that
// a role switch never leaves a user without access, auth is disabled first
// and enabled last.
func Plan(desired State, current State) []Op {
	var ops []Op
	if !desired.AuthEnabled && current.AuthEnabled {
		ops = append(ops, Op{Kind: OpAuthDisable})
	}

	rootRoles, rootExists := current.Users[rootUser]
	if !rootExists {
		ops = append(ops, Op{Kind: OpUserAdd, User: rootUser})
	}
	if _, ok := rootRoles[rootRole]; !ok {
		ops = append(ops, Op{Kind: OpUserGrantRole, User: rootUser, Role: rootRole})
	}

	for _, role := range sortedKeys(desired.Roles) {
		if _, ok := current.Roles[role]; !ok {
			ops = append(ops, Op{Kind: OpRoleAdd, Role: role})
		}
	}
	for _, role := range sortedKeys(desired.Roles) {
		have := current.Roles[role]
		for _, k := range sortedPerms(desired.Roles[role]) {
			want := desired.Roles[role][k]
			if t, ok := have[k]; !ok || t != want {
				ops = append(ops, Op{Kind: OpRoleGrantPermission, Role: role, Key: k.key, RangeEnd: k.rangeEnd, PermType: want})
			}
		}
	}
	for _, user := range sortedKeys(desired.Users) {
		if _, ok := current.Users[user]; !ok {
			ops = append(ops, Op{Kind: OpUserAdd, User: user})
		}
	}
	for _, user := range sortedKeys(desired.Users) {
		have := current.Users[user]
		for _, role := range sortedKeys(desired.Users[user]) {
			if _, ok := have[role]; !ok {
				ops = append(ops, Op{Kind: OpUserGrantRole, User: user, Role: role})
			}
		}
	}

	for _, user := range sortedKeys(desired.Users) {
		want := desired.Users[user]
		for _, role := range sortedKeys(current.Users[user]) {
			if _, ok := want[role]; !ok {
				ops = append(ops, Op{Kind: OpUserRevokeRole, User: user, Role: role})
			}
		}
	}
	for _, role := range sortedKeys(desired.Roles) {
		want := desired.Roles[role]
		for _, k := range sortedPerms(current.Roles[role]) {
			if _, ok := want[k]; !ok {
				ops = append(ops, Op{Kind: OpRoleRevokePermission, Role: role, Key: k.key, RangeEnd: k.rangeEnd})
			}
		}
	}
	for _, user := range sortedKeys(current.Users) {
		if _, ok := desired.Users[user]; !ok && user != rootUser {
			ops = append(ops, Op{Kind: OpUserDelete, User: user})
		}
	}
	for _, role := range sortedKeys(current.Roles) {
		if _, ok := desired.Roles[role]; !ok && role != rootRole {
			ops = append(ops, Op{Kind: OpRoleDelete, Role: role})
		}
	}

	if desired.AuthEnabled && !current.AuthEnabled {
		ops = append(ops, Op{Kind: OpAuthEnable})
	}
	return ops
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedPerms(m map[permKey]authpb.Permission_Type) []permKey {
	keys := make([]permKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].key != keys[j].key {
			return keys[i].key < keys[j].key
		}
		return keys[i].rangeEnd < keys[j].rangeEnd
	})
	return keys
}
