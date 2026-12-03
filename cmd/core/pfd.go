// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"fmt"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/ebpf"
	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// pfdResolver, if set, maps an application id to its flow descriptions.
// Registered from main via SetPFDResolver so PDR creation can resolve app-ids.
var pfdResolver func(appID string) []string

// SetPFDResolver registers the application-PFD lookup used by PDR creation.
func SetPFDResolver(f func(appID string) []string) { pfdResolver = f }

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
// same level as the BESS UPF's pfcpiface/pfd.go.)
func HandlePfcpPFDManagementRequest(conn *PfcpConnection, msg message.Message, addr string) (resp message.Message, err error) {
	req, ok := msg.(*message.PFDManagementRequest)
	if !ok {
		return nil, fmt.Errorf("unexpected message type for PFD Management Request")
	}
	log.Info().Str("smf_addr", addr).Msg("PFD management request received")

	// go-pfcp PFDContents parsing can panic on malformed input — guard it and
	// reply with a rejection instead of crashing.
	defer func() {
		if r := recover(); r != nil {
			log.Warn().Str("smf_addr", addr).Str("panic", fmt.Sprint(r)).Msg("PFD management request could not be parsed")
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
		log.Info().Str("app_id", id).Strs("flows", app.FlowDescs).Msg("PFD stored")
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

// FlowDescsForApp returns the flow descriptions stored for an application id.
func (conn *PfcpConnection) FlowDescsForApp(appID string) []string {
	conn.appPFDsMutex.Lock()
	defer conn.appPFDsMutex.Unlock()
	if a, ok := conn.appPFDs[appID]; ok {
		return a.FlowDescs
	}
	return nil
}

// resolveAppPFDFilter implements PFD datapath enforcement: if a PDR's PDI carries
// an Application ID, resolve it to the flow description(s) provisioned via PFD
// Management and parse the first into an eBPF SDF filter, so the existing XDP SDF
// matcher enforces app detection. (First flow description only — one SDF filter
// per PDR in the current datapath; multiple filters per app is a follow-up.)
func resolveAppPFDFilter(pdi []*ie.IE) *ebpf.SdfFilter {
	if pfdResolver == nil {
		return nil
	}
	idx := findIEindex(pdi, ie.ApplicationID)
	if idx == -1 {
		return nil
	}
	appID, err := pdi[idx].ApplicationID()
	if err != nil {
		return nil
	}
	for _, fd := range pfdResolver(appID) {
		if parsed, err := ParseSdfFilter(fd); err == nil {
			log.Info().Str("app_id", appID).Str("sdf_filter", fd).Msg("PDR application ID resolved to an SDF filter through its PFD")
			return &parsed
		}
	}
	return nil
}
