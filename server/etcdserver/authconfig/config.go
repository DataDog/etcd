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
	"errors"
	"fmt"
	"os"

	"go.etcd.io/etcd/api/v3/authpb"
	"sigs.k8s.io/yaml"
)

const (
	rootUser = "root"
	rootRole = "root"

	AuthEnabled  = "enabled"
	AuthDisabled = "disabled"
)

// File is the on-disk declarative auth configuration.
type File struct {
	// Generation must not decrease. A leader holding a file with a lower
	// generation than the last applied one does not reconcile.
	Generation int64  `json:"generation"`
	Auth       string `json:"auth"`
	Roles      []Role `json:"roles,omitempty"`
	Users      []User `json:"users,omitempty"`
}

type Role struct {
	Name        string       `json:"name"`
	Permissions []Permission `json:"permissions,omitempty"`
}

type Permission struct {
	// Type is one of read, write or readwrite.
	Type     string `json:"type"`
	Key      string `json:"key"`
	RangeEnd string `json:"rangeEnd,omitempty"`
	Prefix   bool   `json:"prefix,omitempty"`
}

// User has no password: file-managed users authenticate with a client
// certificate whose common name is the user name.
type User struct {
	Name  string   `json:"name"`
	Roles []string `json:"roles,omitempty"`
}

// permKey identifies a permission the same way the auth store does when
// granting and revoking: by key and range end.
type permKey struct {
	key, rangeEnd string
}

// State is a normalized view of users, roles and the auth flag, used both for
// the desired state read from a File and the current state read from etcd.
type State struct {
	AuthEnabled bool
	// Users maps a user name to its set of roles.
	Users map[string]map[string]struct{}
	// Roles maps a role name to its permissions.
	Roles map[string]map[permKey]authpb.Permission_Type
}

// Desired is a validated File.
type Desired struct {
	Generation int64
	State
}

func LoadFile(path string) ([]byte, *Desired, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	d, err := Parse(data)
	return data, d, err
}

// Parse decodes and validates a file. Any error rejects the whole file.
func Parse(data []byte) (*Desired, error) {
	var f File
	if err := yaml.UnmarshalStrict(data, &f); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return f.validate()
}

func (f *File) validate() (*Desired, error) {
	if f.Generation < 0 {
		return nil, errors.New("generation must not be negative")
	}
	d := &Desired{
		Generation: f.Generation,
		State: State{
			Users: map[string]map[string]struct{}{},
			Roles: map[string]map[permKey]authpb.Permission_Type{},
		},
	}
	switch f.Auth {
	case AuthEnabled:
		d.AuthEnabled = true
	case AuthDisabled:
	default:
		return nil, fmt.Errorf("auth must be %q or %q, got %q", AuthEnabled, AuthDisabled, f.Auth)
	}

	for _, r := range f.Roles {
		if r.Name == "" {
			return nil, errors.New("role name is empty")
		}
		if r.Name == rootRole {
			return nil, errors.New("role root is managed by etcd and must not be declared")
		}
		if _, ok := d.Roles[r.Name]; ok {
			return nil, fmt.Errorf("role %q declared twice", r.Name)
		}
		perms := map[permKey]authpb.Permission_Type{}
		for _, p := range r.Permissions {
			k, t, err := p.normalize()
			if err != nil {
				return nil, fmt.Errorf("role %q: %w", r.Name, err)
			}
			if _, ok := perms[k]; ok {
				return nil, fmt.Errorf("role %q: permission on key %q range end %q declared twice", r.Name, k.key, k.rangeEnd)
			}
			perms[k] = t
		}
		d.Roles[r.Name] = perms
	}

	admins := 0
	for _, u := range f.Users {
		if u.Name == "" {
			return nil, errors.New("user name is empty")
		}
		if u.Name == rootUser {
			return nil, errors.New("user root is managed by etcd and must not be declared")
		}
		if _, ok := d.Users[u.Name]; ok {
			return nil, fmt.Errorf("user %q declared twice", u.Name)
		}
		roles := map[string]struct{}{}
		for _, role := range u.Roles {
			if _, ok := d.Roles[role]; !ok && role != rootRole {
				return nil, fmt.Errorf("user %q: role %q is not declared", u.Name, role)
			}
			if _, ok := roles[role]; ok {
				return nil, fmt.Errorf("user %q: role %q granted twice", u.Name, role)
			}
			roles[role] = struct{}{}
		}
		if _, ok := roles[rootRole]; ok {
			admins++
		}
		d.Users[u.Name] = roles
	}
	if d.AuthEnabled && admins == 0 {
		return nil, errors.New("auth is enabled but no user other than root holds role root")
	}
	return d, nil
}

func (p Permission) normalize() (permKey, authpb.Permission_Type, error) {
	var t authpb.Permission_Type
	switch p.Type {
	case "read":
		t = authpb.READ
	case "write":
		t = authpb.WRITE
	case "readwrite":
		t = authpb.READWRITE
	default:
		return permKey{}, 0, fmt.Errorf("permission type must be read, write or readwrite, got %q", p.Type)
	}
	k := permKey{key: p.Key, rangeEnd: p.RangeEnd}
	if p.Prefix {
		if p.RangeEnd != "" {
			return permKey{}, 0, fmt.Errorf("key %q: prefix and rangeEnd are mutually exclusive", p.Key)
		}
		k.rangeEnd = prefixRangeEnd(p.Key)
		if p.Key == "" {
			// The whole keyspace, as etcdctl encodes an empty prefix.
			k.key = "\x00"
		}
	}
	if !validRange(k) {
		return permKey{}, 0, fmt.Errorf("invalid range: key %q, range end %q", k.key, k.rangeEnd)
	}
	return k, t, nil
}

// validRange mirrors the auth store's own check so that a file never yields
// a request the store rejects.
func validRange(k permKey) bool {
	key, end := []byte(k.key), []byte(k.rangeEnd)
	if len(key) == 0 {
		return false
	}
	return len(end) == 0 || bytes.Equal(end, []byte{0}) || bytes.Compare(key, end) < 0
}

func prefixRangeEnd(prefix string) string {
	end := []byte(prefix)
	for i := len(end) - 1; i >= 0; i-- {
		if end[i] < 0xff {
			end[i]++
			return string(end[:i+1])
		}
	}
	return "\x00"
}
