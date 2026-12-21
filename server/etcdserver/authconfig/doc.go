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

// Package authconfig reconciles etcd users, roles and the auth flag to a
// declarative file.
//
// Example file:
//
//	generation: 3
//	auth: enabled
//	roles:
//	- name: app
//	  permissions:
//	  - type: readwrite
//	    key: /app/
//	    prefix: true
//	users:
//	- name: admin
//	  roles: [root]
//	- name: app-client
//	  roles: [app]
//
// The file owns every user and role except root: anything not in the file is
// revoked or deleted. Users have no password and authenticate with a client
// certificate common name. The root user is created and granted role root by
// the reconciler and is never revoked or deleted, so the server can always
// act as root. With auth enabled, at least one other user must hold role root.
//
// The leader reconciles when it starts a new term, when the file content
// changes and periodically. A converged pass issues no raft proposals, so it
// does not bump the auth revision. An invalid file is rejected as a whole and
// nothing is applied. A file whose generation is lower than the last applied
// one is ignored.
//
// Limits:
//   - Watches opened before a permission is revoked are not cancelled.
//   - Acting as root needs a token provider that can sign tokens: simple
//     tokens or JWT with a private key, not a verify-only JWT key.
package authconfig
