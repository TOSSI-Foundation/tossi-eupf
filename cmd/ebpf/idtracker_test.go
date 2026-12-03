// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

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

package ebpf

import "testing"

// TestIdTrackerBaseline documents that the plain tracker hands out id 0 first —
// which is why URRs must not use it (id 0 is the datapath "no URR" sentinel).
func TestIdTrackerBaseline(t *testing.T) {
	tr := NewIdTracker(4)
	first, err := tr.GetNext()
	if err != nil {
		t.Fatalf("GetNext: %v", err)
	}
	if first != 0 {
		t.Fatalf("plain tracker first id = %d, want 0", first)
	}
}

// TestIdTrackerReservingZero verifies the URR id allocator never hands out id 0,
// so no real URR collides with the "no URR" sentinel (fixes cross-session quota
// leakage / slot-0 double counting).
func TestIdTrackerReservingZero(t *testing.T) {
	tr := NewIdTrackerReservingZero(4)

	// id 0 must never be allocated; the first id is 1.
	first, err := tr.GetNext()
	if err != nil {
		t.Fatalf("GetNext: %v", err)
	}
	if first == 0 {
		t.Fatal("reserving tracker handed out sentinel id 0")
	}
	if first != 1 {
		t.Errorf("first id = %d, want 1", first)
	}

	// Drain the rest; 0 must not appear anywhere in the pool.
	seen := map[uint32]bool{first: true}
	for {
		id, err := tr.GetNext()
		if err != nil {
			break
		}
		if id == 0 {
			t.Fatal("sentinel id 0 was allocated")
		}
		seen[id] = true
	}
	// size 4 minus the reserved slot 0 => ids {1,2,3} available.
	if len(seen) != 3 {
		t.Errorf("allocated %d ids, want 3 (1..3, slot 0 reserved)", len(seen))
	}

	// Releasing id 0 must not make it allocatable.
	tr.Release(0)
	if id, err := tr.GetNext(); err == nil {
		t.Errorf("pool should be empty, got id %d", id)
	}
}
