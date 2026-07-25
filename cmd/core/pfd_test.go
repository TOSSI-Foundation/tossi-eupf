package core

import (
	"sync"
	"testing"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// TestPFDManagement verifies the PFD Management procedure: a PFD Management
// Request with an application id + flow description is accepted, and the
// app-id -> flow-description mapping is stored and retrievable.
func TestPFDManagement(t *testing.T) {
	conn := &PfcpConnection{
		appPFDs:          map[string]AppPFD{},
		associationMutex: &sync.Mutex{},
	}

	flow := "permit out ip from 10.0.0.0/8 to any"
	req := message.NewPFDManagementRequest(1,
		ie.NewApplicationIDsPFDs(
			ie.NewApplicationID("app1"),
			ie.NewPFDContext(
				ie.NewPFDContents(flow, "", "", "", "", nil, nil, nil),
			),
		),
	)

	resp, err := HandlePfcpPFDManagementRequest(conn, req, "1.2.3.4")
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	pr, ok := resp.(*message.PFDManagementResponse)
	if !ok {
		t.Fatalf("expected *PFDManagementResponse, got %T", resp)
	}
	cause, err := pr.Cause.Cause()
	if err != nil {
		t.Fatalf("could not read cause: %v", err)
	}
	if cause != ie.CauseRequestAccepted {
		t.Errorf("cause = %d, want RequestAccepted (%d)", cause, ie.CauseRequestAccepted)
	}

	pfds := conn.GetAppPFDs()
	if len(pfds) != 1 {
		t.Fatalf("expected 1 stored app PFD, got %d", len(pfds))
	}
	if pfds[0].AppID != "app1" {
		t.Errorf("app id = %q, want app1", pfds[0].AppID)
	}
	if len(pfds[0].FlowDescs) != 1 || pfds[0].FlowDescs[0] != flow {
		t.Errorf("flow descriptions = %v, want [%q]", pfds[0].FlowDescs, flow)
	}
	t.Logf("OK: stored app %q -> %v", pfds[0].AppID, pfds[0].FlowDescs)
}
