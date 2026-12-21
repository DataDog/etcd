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
	"fmt"
	"strconv"
	"time"

	"go.uber.org/zap"

	"go.etcd.io/etcd/api/v3/authpb"
	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/server/v3/etcdserver"
	"go.etcd.io/etcd/server/v3/mvcc/buckets"
)

// GenerationKey holds the generation of the last applied file. It lives in
// the regular keyspace because no other replicated store is available
// without a new raft request type; with auth enabled only root, or a user
// granted the whole keyspace, can read or write it.
const GenerationKey = "__etcd_auth_config/generation"

// Start launches the reconciler for the file at path on s. It runs on every
// member and mutates only while the member is the leader. Every mutation is
// an ordinary auth request issued as root, so members without this feature
// apply them unchanged.
func Start(s *etcdserver.EtcdServer, path string, interval time.Duration) *Reconciler {
	registerMetrics()
	if interval <= 0 {
		interval = DefaultReconcileInterval
	}
	r := &Reconciler{
		lg:       s.Logger().With(zap.String("component", "auth-config")),
		path:     path,
		interval: interval,
		c:        &serverCluster{s: s},
	}
	r.lg.Info("starting declarative auth config", zap.String("path", path), zap.Duration("interval", interval))
	s.GoAttach(func() {
		r.run(s.StoppingNotify(), s.FirstCommitInTermNotify, time.Minute)
	})
	return r
}

type serverCluster struct {
	s *etcdserver.EtcdServer
}

func (c *serverCluster) isLeader() bool { return c.s.Leader() == c.s.ID() }

func (c *serverCluster) confirmLeader(ctx context.Context) bool {
	if !c.isLeader() {
		return false
	}
	if err := c.s.LinearizableReadNotify(ctx); err != nil {
		return false
	}
	return c.isLeader()
}

// readState reads users and roles straight from the backend. The
// EtcdServer.User*/Role* getters are raft requests, so using them would add
// proposals to every converged pass.
func (c *serverCluster) readState() (State, error) {
	st := State{
		AuthEnabled: c.s.AuthStore().IsAuthEnabled(),
		Users:       map[string]map[string]struct{}{},
		Roles:       map[string]map[permKey]authpb.Permission_Type{},
	}
	tx := c.s.Backend().ConcurrentReadTx()
	tx.RLock()
	defer tx.RUnlock()

	err := tx.UnsafeForEach(buckets.AuthUsers, func(_, v []byte) error {
		var u authpb.User
		if err := u.Unmarshal(v); err != nil {
			return fmt.Errorf("unmarshal user: %w", err)
		}
		roles := map[string]struct{}{}
		for _, r := range u.Roles {
			roles[r] = struct{}{}
		}
		st.Users[string(u.Name)] = roles
		return nil
	})
	if err != nil {
		return State{}, err
	}
	err = tx.UnsafeForEach(buckets.AuthRoles, func(_, v []byte) error {
		var r authpb.Role
		if err := r.Unmarshal(v); err != nil {
			return fmt.Errorf("unmarshal role: %w", err)
		}
		perms := map[permKey]authpb.Permission_Type{}
		for _, p := range r.KeyPermission {
			perms[permKey{key: string(p.Key), rangeEnd: string(p.RangeEnd)}] = p.PermType
		}
		st.Roles[string(r.Name)] = perms
		return nil
	})
	return st, err
}

func (c *serverCluster) rootCtx(ctx context.Context) context.Context {
	return c.s.AuthStore().WithRoot(ctx)
}

func (c *serverCluster) readGeneration(ctx context.Context) (int64, error) {
	resp, err := c.s.Range(c.rootCtx(ctx), &pb.RangeRequest{Key: []byte(GenerationKey)})
	if err != nil {
		return 0, err
	}
	if len(resp.Kvs) == 0 {
		return 0, nil
	}
	return strconv.ParseInt(string(resp.Kvs[0].Value), 10, 64)
}

func (c *serverCluster) writeGeneration(ctx context.Context, gen int64) error {
	_, err := c.s.Put(c.rootCtx(ctx), &pb.PutRequest{Key: []byte(GenerationKey), Value: []byte(strconv.FormatInt(gen, 10))})
	return err
}

// apply mints a fresh root token per op: each mutation bumps the auth
// revision, and a token from before it would be rejected as stale.
func (c *serverCluster) apply(ctx context.Context, op Op) error {
	ctx = c.rootCtx(ctx)
	var err error
	switch op.Kind {
	case OpAuthDisable:
		_, err = c.s.AuthDisable(ctx, &pb.AuthDisableRequest{})
	case OpAuthEnable:
		_, err = c.s.AuthEnable(ctx, &pb.AuthEnableRequest{})
	case OpUserAdd:
		_, err = c.s.UserAdd(ctx, &pb.AuthUserAddRequest{Name: op.User, Options: &authpb.UserAddOptions{NoPassword: true}})
	case OpUserDelete:
		_, err = c.s.UserDelete(ctx, &pb.AuthUserDeleteRequest{Name: op.User})
	case OpUserGrantRole:
		_, err = c.s.UserGrantRole(ctx, &pb.AuthUserGrantRoleRequest{User: op.User, Role: op.Role})
	case OpUserRevokeRole:
		_, err = c.s.UserRevokeRole(ctx, &pb.AuthUserRevokeRoleRequest{Name: op.User, Role: op.Role})
	case OpRoleAdd:
		_, err = c.s.RoleAdd(ctx, &pb.AuthRoleAddRequest{Name: op.Role})
	case OpRoleDelete:
		_, err = c.s.RoleDelete(ctx, &pb.AuthRoleDeleteRequest{Role: op.Role})
	case OpRoleGrantPermission:
		_, err = c.s.RoleGrantPermission(ctx, &pb.AuthRoleGrantPermissionRequest{
			Name: op.Role,
			Perm: &authpb.Permission{PermType: op.PermType, Key: []byte(op.Key), RangeEnd: []byte(op.RangeEnd)},
		})
	case OpRoleRevokePermission:
		_, err = c.s.RoleRevokePermission(ctx, &pb.AuthRoleRevokePermissionRequest{Role: op.Role, Key: []byte(op.Key), RangeEnd: []byte(op.RangeEnd)})
	default:
		err = fmt.Errorf("unknown op kind %d", op.Kind)
	}
	return err
}
