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
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	configValid = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "etcd",
		Subsystem: "server",
		Name:      "auth_config_valid",
		Help:      "1 if the last read of the auth config file succeeded and passed validation, 0 otherwise.",
	})
	changesApplied = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: "etcd",
		Subsystem: "server",
		Name:      "auth_config_changes_applied_total",
		Help:      "Number of auth mutations applied by the auth config reconciler.",
	})
	lastSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "etcd",
		Subsystem: "server",
		Name:      "auth_config_last_success_timestamp_seconds",
		Help:      "Unix time of the last reconcile pass that completed on the leader.",
	})

	registerOnce sync.Once
)

// registerMetrics registers only when the feature is on, so that a disabled
// feature does not export a misleading valid=0.
func registerMetrics() {
	registerOnce.Do(func() {
		prometheus.MustRegister(configValid, changesApplied, lastSuccess)
	})
}
