package core

import (
	"fmt"

	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// AppPFD holds an application ID and its Packet Flow Descriptions (flow filters
// the SMF pushes so the UPF can detect that application's traffic).
type AppPFD struct {
	AppID     string   `json:"app_id"`
	FlowDescs []string `json:"flow_descriptions"`
}

// HandlePfcpPFDManagementRequest implements the PFCP PFD Management procedure
// (TS 29.244 6.2.5): it stores the application-ID -> flow-description mappings
// the SMF provisions. A request replaces the full set. (Datapath enforcement of
// app-id matching in PDRs is a follow-up; this is the control-plane store, at the
// same level as SD-Core's omec-project/upf pfcpiface/pfd.go.)
func HandlePfcpPFDManagementRequest(conn *PfcpConnection, msg message.Message, addr string) (resp message.Message, err error) {
	req, ok := msg.(*message.PFDManagementRequest)
	if !ok {
		return nil, fmt.Errorf("unexpected message type for PFD Management Request")
	}
	log.Info().Msgf("Got PFD Management Request from: %s", addr)

	// go-pfcp PFDContents parsing can panic on malformed input — guard it and
	// reply with a rejection instead of crashing.
	defer func() {
		if r := recover(); r != nil {
			log.Warn().Msgf("PFD Management Request parse panic from %s: %v", addr, r)
			resp = message.NewPFDManagementResponse(req.SequenceNumber, ie.NewCause(ie.CauseRequestRejected), nil)
			err = nil
		}
	}()

	newPFDs := map[string]AppPFD{}
	for _, appIDPFD := range req.ApplicationIDsPFDs {
		id, e := appIDPFD.ApplicationID()
		if e != nil {
			return message.NewPFDManagementResponse(req.SequenceNumber,
				ie.NewCause(ie.CauseMandatoryIEIncorrect), appIDPFD), nil
		}
		app := AppPFD{AppID: id, FlowDescs: []string{}}

		pfdCtx, e := appIDPFD.PFDContext()
		if e != nil {
			return message.NewPFDManagementResponse(req.SequenceNumber,
				ie.NewCause(ie.CauseMandatoryIEIncorrect), appIDPFD), nil
		}
		for _, pfdContent := range pfdCtx {
			fields, e := pfdContent.PFDContents()
			if e != nil {
				continue
			}
			if fields.FlowDescription != "" {
				app.FlowDescs = append(app.FlowDescs, fields.FlowDescription)
			}
		}
		newPFDs[id] = app
		log.Info().Msgf("PFD stored: app-id %q -> %v", id, app.FlowDescs)
	}

	conn.appPFDsMutex.Lock()
	conn.appPFDs = newPFDs
	conn.appPFDsMutex.Unlock()

	return message.NewPFDManagementResponse(req.SequenceNumber, ie.NewCause(ie.CauseRequestAccepted), nil), nil
}

// GetAppPFDs returns a snapshot of the stored application PFDs (for the REST API).
func (conn *PfcpConnection) GetAppPFDs() []AppPFD {
	conn.appPFDsMutex.Lock()
	defer conn.appPFDsMutex.Unlock()
	out := make([]AppPFD, 0, len(conn.appPFDs))
	for _, a := range conn.appPFDs {
		out = append(out, a)
	}
	return out
}
