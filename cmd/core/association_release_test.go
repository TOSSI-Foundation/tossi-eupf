// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"sync"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// TestAssociationRelease verifies the PFCP Association Release procedure
// (TS 29.244 6.2.8): after an association is set up, an Association Release
// Request must (1) return an Association Release Response with a successful
// cause and the UPF Node ID, and (2) remove the association from the connection.
func TestAssociationRelease(t *testing.T) {
	mapOps := MapOperationsMock{}
	pfcpHandlers := PfcpHandlerMap{
		message.MsgTypeAssociationSetupRequest:   HandlePfcpAssociationSetupRequest,
		message.MsgTypeAssociationReleaseRequest: HandlePfcpAssociationReleaseRequest,
	}
	smfIP := "127.0.0.1"
	pfcpConn := PfcpConnection{
		NodeAssociations: make(map[string]*NodeAssociation),
		nodeId:           "test-node",
		mapOperations:    &mapOps,
		pfcpHandlerMap:   pfcpHandlers,
		associationMutex: &sync.Mutex{},
	}

	// 1. establish an association
	asReq := message.NewAssociationSetupRequest(0,
		ie.NewNodeID("", "", "test"),
		ie.NewRecoveryTimeStamp(time.Now()),
	)
	if _, err := HandlePfcpAssociationSetupRequest(&pfcpConn, asReq, smfIP); err != nil {
		t.Fatalf("association setup failed: %s", err)
	}
	if _, ok := pfcpConn.NodeAssociations[smfIP]; !ok {
		t.Fatalf("association was not created")
	}

	// 2. release it
	arReq := message.NewAssociationReleaseRequest(0,
		ie.NewNodeID("", "", "test"),
	)
	resp, err := HandlePfcpAssociationReleaseRequest(&pfcpConn, arReq, smfIP)
	if err != nil {
		t.Fatalf("association release returned error: %s", err)
	}

	// 2a. must be an Association Release Response
	arResp, ok := resp.(*message.AssociationReleaseResponse)
	if !ok {
		t.Fatalf("expected *AssociationReleaseResponse, got %T", resp)
	}
	// 2b. cause must be RequestAccepted
	cause, err := arResp.Cause.Cause()
	if err != nil {
		t.Fatalf("could not read cause: %s", err)
	}
	if cause != ie.CauseRequestAccepted {
		t.Errorf("expected cause RequestAccepted (%d), got %d", ie.CauseRequestAccepted, cause)
	}
	// 2c. response must carry the UPF Node ID
	nodeID, err := arResp.NodeID.NodeID()
	if err != nil {
		t.Fatalf("response missing Node ID: %s", err)
	}
	if nodeID != "test-node" {
		t.Errorf("expected node ID 'test-node', got %q", nodeID)
	}
	// 2d. the association must be gone
	if _, ok := pfcpConn.NodeAssociations[smfIP]; ok {
		t.Errorf("association still present after release")
	}
}

// TestAssociationReleaseUnknownPeer verifies that releasing a non-existent
// association is rejected with "No PFCP Established Association" and not accepted.
func TestAssociationReleaseUnknownPeer(t *testing.T) {
	pfcpConn := PfcpConnection{
		NodeAssociations: make(map[string]*NodeAssociation),
		nodeId:           "test-node",
		associationMutex: &sync.Mutex{},
	}
	arReq := message.NewAssociationReleaseRequest(0, ie.NewNodeID("", "", "test"))
	resp, err := HandlePfcpAssociationReleaseRequest(&pfcpConn, arReq, "10.0.0.9")
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	cause, _ := resp.(*message.AssociationReleaseResponse).Cause.Cause()
	if cause != ie.CauseNoEstablishedPFCPAssociation {
		t.Errorf("expected cause NoEstablishedPFCPAssociation (%d), got %d", ie.CauseNoEstablishedPFCPAssociation, cause)
	}
}
