// SPDX-FileCopyrightText: 2023-2025 Edgecom LLC
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"fmt"
	"strings"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// The PFCP requests an SMF sends are written as TossiCore lines: one line for the request, then one line for each
// rule (PDR, FAR, QER, URR, BAR) it creates, updates or removes. Every rule line carries the session's SEID, so the
// lines of one session can be found together even when several sessions are set up at the same time.

// printAssociationSetupRequest writes the SMF's node ID and recovery time from an association setup request.
func printAssociationSetupRequest(req *message.AssociationSetupRequest) {
	ev := log.Info()
	if nodeID, err := req.NodeID.NodeID(); err == nil {
		ev = ev.Str("smf_node_id", nodeID)
	}
	if req.RecoveryTimeStamp != nil {
		if t, err := req.RecoveryTimeStamp.RecoveryTimeStamp(); err == nil {
			ev = ev.Time("smf_recovery_time", t)
		}
	}
	ev.Msg("PFCP association setup request details")
}

// printAssociationUpdateRequest writes the SMF's node ID from an association update request.
func printAssociationUpdateRequest(req *message.AssociationUpdateRequest) {
	ev := log.Info()
	if nodeID, err := req.NodeID.NodeID(); err == nil {
		ev = ev.Str("smf_node_id", nodeID)
	}
	ev.Msg("PFCP association update request details")
}

// printSessionEstablishmentRequest writes what a new session asks for: the SMF's SEID and how many rules of each
// kind, then every rule.
func printSessionEstablishmentRequest(req *message.SessionEstablishmentRequest) {
	ev := log.Info()
	var smfSEID uint64
	if req.CPFSEID != nil {
		if fseid, err := req.CPFSEID.FSEID(); err == nil {
			smfSEID = fseid.SEID
			ev = ev.Uint64("smf_seid", smfSEID)
		}
	}
	ev.Int("pdrs", len(req.CreatePDR)).Int("fars", len(req.CreateFAR)).Int("qers", len(req.CreateQER)).
		Int("urrs", len(req.CreateURR)).Bool("bar", req.CreateBAR != nil).Msg("PFCP session establishment request details")
	rules{action: "create", seidKey: "smf_seid", seid: smfSEID}.
		write(req.CreatePDR, req.CreateFAR, req.CreateQER, req.CreateURR, req.CreateBAR)
}

// printSessionModificationRequest writes what a session change asks for: this UPF's SEID and how many rules are
// created, updated and removed, then every rule.
func printSessionModificationRequest(req *message.SessionModificationRequest) {
	seid := req.SEID()
	count := func(bar *ie.IE, lists ...[]*ie.IE) int {
		n := 0
		for _, l := range lists {
			n += len(l)
		}
		if bar != nil {
			n++
		}
		return n
	}
	log.Info().Uint64("seid", seid).
		Int("created", count(req.CreateBAR, req.CreatePDR, req.CreateFAR, req.CreateQER, req.CreateURR)).
		Int("updated", count(req.UpdateBAR, req.UpdatePDR, req.UpdateFAR, req.UpdateQER, req.UpdateURR)).
		Int("removed", count(req.RemoveBAR, req.RemovePDR, req.RemoveFAR, req.RemoveQER, req.RemoveURR)).
		Msg("PFCP session modification request details")
	rules{action: "create", seidKey: "seid", seid: seid}.
		write(req.CreatePDR, req.CreateFAR, req.CreateQER, req.CreateURR, req.CreateBAR)
	rules{action: "update", seidKey: "seid", seid: seid}.
		write(req.UpdatePDR, req.UpdateFAR, req.UpdateQER, req.UpdateURR, req.UpdateBAR)
	rules{action: "remove", seidKey: "seid", seid: seid}.
		write(req.RemovePDR, req.RemoveFAR, req.RemoveQER, req.RemoveURR, req.RemoveBAR)
}

// printSessionDeleteRequest writes which session the SMF deletes.
func printSessionDeleteRequest(req *message.SessionDeletionRequest) {
	log.Info().Uint64("seid", req.SEID()).Msg("PFCP session deletion request details")
}

// rules writes the rules of one part of a request (create, update or remove), one line each.
type rules struct {
	action  string // create, update or remove
	seidKey string // smf_seid (a new session: the SMF's SEID) or seid (a change: this UPF's SEID)
	seid    uint64
}

func (r rules) write(pdrs, fars, qers, urrs []*ie.IE, bar *ie.IE) {
	for _, pdr := range pdrs {
		r.pdr(pdr)
	}
	for _, far := range fars {
		r.far(far)
	}
	for _, qer := range qers {
		r.qer(qer)
	}
	for _, urr := range urrs {
		r.urr(urr)
	}
	if bar != nil {
		r.bar(bar)
	}
}

// event starts the line of one rule with its action and the session's SEID.
func (r rules) event() *zerolog.Event {
	return log.Info().Str("action", r.action).Uint64(r.seidKey, r.seid)
}

// pdr writes a packet detection rule: its ID and precedence, the rules it points to, and what it matches (PDI).
func (r rules) pdr(pdr *ie.IE) {
	ev := r.event()
	if id, err := pdr.PDRID(); err == nil {
		ev = ev.Uint16("pdr_id", id)
	}
	if v, err := pdr.Precedence(); err == nil {
		ev = ev.Uint32("precedence", v)
	}
	if v, err := pdr.OuterHeaderRemovalDescription(); err == nil {
		ev = ev.Uint8("outer_header_removal", v)
	}
	if v, err := pdr.FARID(); err == nil {
		ev = ev.Uint32("far_id", v)
	}
	// go-pfcp has no method that returns every QER ID of a PDR, so the child IEs are read one by one.
	var qerIDs []uint32
	for _, x := range pdr.ChildIEs {
		if x.Type == ie.QERID {
			if id, err := x.QERID(); err == nil {
				qerIDs = append(qerIDs, id)
			}
		}
	}
	if len(qerIDs) > 0 {
		ev = ev.Uints32("qer_ids", qerIDs)
	}
	if v, err := pdr.URRID(); err == nil {
		ev = ev.Uint32("urr_id", v)
	}
	if v, err := pdr.BARID(); err == nil {
		ev = ev.Uint8("bar_id", v)
	}
	if pdi, err := pdr.PDI(); err == nil {
		ev = pdiFields(ev, pdi)
	}
	ev.Msg("PDR in the request")
}

// pdiFields adds what a PDR matches: the source interface, the network instance, the F-TEID, the UE address, the
// SDF filter and the application ID.
func pdiFields(ev *zerolog.Event, pdi []*ie.IE) *zerolog.Event {
	if i := findIEindex(pdi, ie.SourceInterface); i != -1 {
		if v, err := pdi[i].SourceInterface(); err == nil {
			ev = ev.Str("source_interface", interfaceName(v, false))
		}
	}
	if i := findIEindex(pdi, ie.NetworkInstance); i != -1 {
		if v, err := pdi[i].NetworkInstance(); err == nil {
			ev = ev.Str("network_instance", v)
		}
	}
	if i := findIEindex(pdi, ie.FTEID); i != -1 {
		if f, err := pdi[i].FTEID(); err == nil {
			ev = ev.Uint32("teid", f.TEID)
			if f.IPv4Address != nil {
				ev = ev.Stringer("teid_ipv4", f.IPv4Address)
			}
			if f.IPv6Address != nil {
				ev = ev.Stringer("teid_ipv6", f.IPv6Address)
			}
		}
	}
	if i := findIEindex(pdi, ie.UEIPAddress); i != -1 {
		if ue, _ := pdi[i].UEIPAddress(); ue != nil {
			if ue.IPv4Address != nil {
				ev = ev.Stringer("ue_ipv4", ue.IPv4Address)
			}
			if ue.IPv6Address != nil {
				ev = ev.Stringer("ue_ipv6", ue.IPv6Address)
			}
		} else {
			log.Warn().Int("ie_index", i).Msg("PDI has a UE IP address IE without an address")
		}
	}
	if i := findIEindex(pdi, ie.SDFFilter); i != -1 {
		if f, err := pdi[i].SDFFilter(); err == nil {
			ev = ev.Str("sdf_filter", f.FlowDescription)
		}
	}
	if i := findIEindex(pdi, ie.ApplicationID); i != -1 {
		if v, err := pdi[i].ApplicationID(); err == nil {
			ev = ev.Str("app_id", v)
		}
	}
	return ev
}

// far writes a forwarding action rule: what it does with a packet and where it sends it.
func (r rules) far(far *ie.IE) {
	ev := r.event()
	if id, err := far.FARID(); err == nil {
		ev = ev.Uint32("far_id", id)
	}
	if a, err := far.ApplyAction(); err == nil {
		ev = ev.Str("apply_action", applyActionText(a))
	}
	if params, err := far.ForwardingParameters(); err == nil {
		ev = forwardingFields(ev, params)
	}
	if params, err := far.UpdateForwardingParameters(); err == nil {
		ev = forwardingFields(ev, params)
	}
	if _, err := far.DuplicatingParameters(); err == nil {
		ev = ev.Bool("duplicating", true)
	}
	if v, err := far.BARID(); err == nil {
		ev = ev.Uint8("bar_id", v)
	}
	// Transport level marking: the ToS or traffic class (first octet) and its mask (second octet).
	if m, err := GetTransportLevelMarking(far); err == nil {
		ev = ev.Str("tos", fmt.Sprintf("0x%02x", m>>8)).Str("tos_mask", fmt.Sprintf("0x%02x", m&0xff))
	}
	ev.Msg("FAR in the request")
}

// forwardingFields adds where a FAR sends packets: the destination interface, the network instance, the GTP-U
// header it adds (TEID and peer address), and any redirect or header enrichment.
func forwardingFields(ev *zerolog.Event, params []*ie.IE) *zerolog.Event {
	for _, p := range params {
		switch p.Type {
		case ie.DestinationInterface:
			if v, err := p.DestinationInterface(); err == nil {
				ev = ev.Str("destination_interface", interfaceName(v, true))
			}
		case ie.NetworkInstance:
			if v, err := p.NetworkInstance(); err == nil {
				ev = ev.Str("network_instance", v)
			}
		case ie.OuterHeaderCreation:
			if o, err := p.OuterHeaderCreation(); err == nil {
				ev = ev.Str("ohc", fmt.Sprintf("0x%04x", o.OuterHeaderCreationDescription)).Uint32("ohc_teid", o.TEID)
				if o.IPv4Address != nil {
					ev = ev.Stringer("ohc_ipv4", o.IPv4Address)
				}
				if o.IPv6Address != nil {
					ev = ev.Stringer("ohc_ipv6", o.IPv6Address)
				}
			}
		case ie.RedirectInformation:
			if v, err := p.RedirectInformation(); err == nil {
				ev = ev.Str("redirect_server", v.RedirectServerAddress)
				if v.OtherRedirectServerAddress != "" {
					ev = ev.Str("redirect_server_other", v.OtherRedirectServerAddress)
				}
			}
		case ie.HeaderEnrichment:
			if v, err := p.HeaderEnrichment(); err == nil {
				ev = ev.Str("header_enrichment", v.HeaderFieldName+": "+v.HeaderFieldValue)
			}
		}
	}
	return ev
}

// qer writes a QoS enforcement rule: its QoS flow, the gates and the maximum bit rates (kbit/s, as PFCP gives them).
func (r rules) qer(qer *ie.IE) {
	ev := r.event()
	if id, err := qer.QERID(); err == nil {
		ev = ev.Uint32("qer_id", id)
	}
	if v, err := qer.QFI(); err == nil {
		ev = ev.Uint8("qfi", v)
	}
	if v, err := qer.GateStatusUL(); err == nil {
		ev = ev.Str("gate_ul", gateText(v))
	}
	if v, err := qer.GateStatusDL(); err == nil {
		ev = ev.Str("gate_dl", gateText(v))
	}
	if v, err := qer.MBRUL(); err == nil {
		ev = ev.Uint64("mbr_ul_kbps", v)
	}
	if v, err := qer.MBRDL(); err == nil {
		ev = ev.Uint64("mbr_dl_kbps", v)
	}
	ev.Msg("QER in the request")
}

// urr writes a usage reporting rule: what it measures and when it reports.
func (r rules) urr(urr *ie.IE) {
	ev := r.event()
	if id, err := urr.URRID(); err == nil {
		ev = ev.Uint32("urr_id", id)
	}
	if v, err := urr.MeasurementMethod(); err == nil {
		ev = ev.Str("measures", flagText(v, "DURAT", "VOLUM", "EVENT"))
	}
	if v, err := urr.VolumeThreshold(); err == nil {
		ev = ev.Uint64("volume_threshold_total", v.TotalVolume).Uint64("volume_threshold_ul", v.UplinkVolume).
			Uint64("volume_threshold_dl", v.DownlinkVolume)
	}
	if v, err := urr.TimeThreshold(); err == nil {
		ev = ev.Str("time_threshold", v.String())
	}
	if t, err := urr.MonitoringTime(); err == nil {
		ev = ev.Time("monitoring_time", t)
	}
	ev.Msg("URR in the request")
}

// bar writes a buffering action rule: how long the UPF waits before it tells the SMF about downlink data, and how
// many packets it buffers.
func (r rules) bar(bar *ie.IE) {
	ev := r.event()
	if id, err := bar.BARID(); err == nil {
		ev = ev.Uint8("bar_id", id)
	}
	if v, err := bar.DownlinkDataNotificationDelay(); err == nil {
		ev = ev.Str("notification_delay", v.String())
	}
	if v, err := bar.SuggestedBufferingPacketsCount(); err == nil {
		ev = ev.Uint8("buffering_packets", v)
	}
	if v, err := bar.MTEDTControlInformation(); err == nil {
		ev = ev.Uint8("mt_edt_control", v)
	}
	ev.Msg("BAR in the request")
}

// interfaceName names a PFCP source or destination interface (TS 29.244 8.2.2, 8.2.24): access, core, n6-lan, ...
func interfaceName(v uint8, destination bool) string {
	switch v {
	case ie.SrcInterfaceAccess:
		return "access"
	case ie.SrcInterfaceCore:
		return "core"
	case ie.SrcInterfaceSGiLANN6LAN:
		return "n6-lan"
	case ie.SrcInterfaceCPFunction:
		return "cp-function"
	case ie.DstInterfaceLIFunction: // 4: the LI function as a destination, 5G VN internal as a source
		if destination {
			return "li-function"
		}
		return "5g-vn-internal"
	case ie.DstInterface5GVNInternal:
		if destination {
			return "5g-vn-internal"
		}
	}
	return fmt.Sprint(v)
}

// applyActionText names the actions set in a FAR's Apply Action IE (TS 29.244 8.2.26), such as "FORW" or "BUFF+NOCP".
func applyActionText(a []byte) string {
	var names []string
	if len(a) > 0 {
		names = append(names, flagNames(a[0], "DROP", "FORW", "BUFF", "NOCP", "DUPL", "IPMA", "IPMD", "DFRT")...)
	}
	if len(a) > 1 {
		names = append(names, flagNames(a[1], "EDRT", "BDPN", "DDPN", "FSSM", "MBSU")...)
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, "+")
}

// flagText names the bits set in v, lowest bit first, such as "DURAT+VOLUM"; "none" when no named bit is set.
func flagText(v uint8, names ...string) string {
	if set := flagNames(v, names...); len(set) > 0 {
		return strings.Join(set, "+")
	}
	return "none"
}

// flagNames returns the names of the bits set in v: names[0] is bit 0 (value 1), names[1] is bit 1 (value 2), ...
func flagNames(v uint8, names ...string) []string {
	var set []string
	for bit, name := range names {
		if v&(1<<bit) != 0 {
			set = append(set, name)
		}
	}
	return set
}

// gateText names a QER gate status: OPEN (0) lets packets through, CLOSED (1) drops them.
func gateText(v uint8) string {
	switch v {
	case 0:
		return "OPEN"
	case 1:
		return "CLOSED"
	}
	return fmt.Sprint(v)
}
