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

const validFile = `
generation: 2
auth: enabled
roles:
- name: app
  permissions:
  - {type: readwrite, key: /app/, prefix: true}
  - {type: read, key: /shared, rangeEnd: /shared0}
  - {type: write, key: /single}
- name: everything
  permissions:
  - {type: read, key: "", prefix: true}
users:
- name: admin
  roles: [root]
- name: app-client
  roles: [app, everything]
`

func TestParseValid(t *testing.T) {
	d, err := Parse([]byte(validFile))
	require.NoError(t, err)
	assert.Equal(t, int64(2), d.Generation)
	assert.True(t, d.AuthEnabled)
	assert.Equal(t, map[permKey]authpb.Permission_Type{
		{key: "/app/", rangeEnd: "/app0"}:      authpb.READWRITE,
		{key: "/shared", rangeEnd: "/shared0"}: authpb.READ,
		{key: "/single"}:                       authpb.WRITE,
	}, d.Roles["app"])
	assert.Equal(t, map[permKey]authpb.Permission_Type{{key: "\x00", rangeEnd: "\x00"}: authpb.READ}, d.Roles["everything"])
	assert.Equal(t, map[string]map[string]struct{}{
		"admin":      {"root": {}},
		"app-client": {"app": {}, "everything": {}},
	}, d.Users)
}

func TestParseDisabledNeedsNoAdmin(t *testing.T) {
	d, err := Parse([]byte("auth: disabled\nusers:\n- name: app\n"))
	require.NoError(t, err)
	assert.False(t, d.AuthEnabled)
}

func TestParseRejects(t *testing.T) {
	tests := map[string]string{
		"unknown field":         "auth: enabled\nfoo: bar\n",
		"missing auth flag":     "users:\n- name: admin\n  roles: [root]\n",
		"bad auth flag":         "auth: yes\n",
		"negative generation":   "generation: -1\nauth: disabled\n",
		"no admin when enabled": "auth: enabled\nusers:\n- name: app\n",
		"only root as admin":    "auth: enabled\nusers:\n- name: root\n  roles: [root]\n",
		"empty user name":       "auth: disabled\nusers:\n- name: \"\"\n",
		"duplicate user":        "auth: disabled\nusers:\n- name: a\n- name: a\n",
		"root user declared":    "auth: disabled\nusers:\n- name: root\n",
		"undeclared role":       "auth: disabled\nusers:\n- name: a\n  roles: [missing]\n",
		"role granted twice":    "auth: disabled\nroles:\n- name: r\nusers:\n- name: a\n  roles: [r, r]\n",
		"empty role name":       "auth: disabled\nroles:\n- name: \"\"\n",
		"root role declared":    "auth: disabled\nroles:\n- name: root\n",
		"duplicate role":        "auth: disabled\nroles:\n- name: r\n- name: r\n",
		"bad perm type":         "auth: disabled\nroles:\n- name: r\n  permissions:\n  - {type: admin, key: /a}\n",
		"empty key":             "auth: disabled\nroles:\n- name: r\n  permissions:\n  - {type: read, key: \"\"}\n",
		"inverted range":        "auth: disabled\nroles:\n- name: r\n  permissions:\n  - {type: read, key: /b, rangeEnd: /a}\n",
		"prefix and rangeEnd":   "auth: disabled\nroles:\n- name: r\n  permissions:\n  - {type: read, key: /a, rangeEnd: /b, prefix: true}\n",
		"duplicate perm":        "auth: disabled\nroles:\n- name: r\n  permissions:\n  - {type: read, key: /a}\n  - {type: write, key: /a}\n",
		"not yaml":              "auth: [",
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(data))
			assert.Error(t, err)
		})
	}
}

func TestPrefixRangeEnd(t *testing.T) {
	assert.Equal(t, "/b", prefixRangeEnd("/a"))
	assert.Equal(t, "b", prefixRangeEnd("a\xff"))
	assert.Equal(t, "\x00", prefixRangeEnd("\xff"))
	assert.Equal(t, "\x00", prefixRangeEnd(""))
}
