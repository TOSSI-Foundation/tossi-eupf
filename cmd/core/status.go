// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

// StatusNumbers gives the eUPF's numbers for its status line: the SMFs with a PFCP association and the PFCP sessions.
func (connection *PfcpConnection) StatusNumbers() []any {
	connection.associationMutex.Lock()
	defer connection.associationMutex.Unlock()
	sessions := 0
	for _, assoc := range connection.NodeAssociations {
		sessions += len(assoc.Sessions)
	}
	return []any{"associations", len(connection.NodeAssociations), "sessions", sessions}
}
