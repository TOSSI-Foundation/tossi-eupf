package core

import (
	"net"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

func HandlePfcpHeartbeatRequest(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	hbreq := msg.(*message.HeartbeatRequest)
	ts, err := hbreq.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil {
		log.Warn().Err(err).Str("smf_addr", addr).Msg("PFCP heartbeat request has an invalid recovery timestamp")
		return nil, err
	} else {
		log.Debug().Str("recovery_time", ts.Format(time.RFC3339)).Str("smf_addr", addr).Msg("PFCP heartbeat request received")
	}

	hbres := message.NewHeartbeatResponse(hbreq.SequenceNumber, ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp))
	log.Debug().Str("smf_addr", addr).Msg("PFCP heartbeat response sent")
	return hbres, nil
}

func HandlePfcpHeartbeatResponse(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	hbresp := msg.(*message.HeartbeatResponse)
	ts, err := hbresp.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil {
		log.Warn().Err(err).Str("smf_addr", addr).Msg("PFCP heartbeat response has an invalid recovery timestamp")
		return nil, err
	} else {
		log.Debug().Str("recovery_time", ts.Format(time.RFC3339)).Str("smf_addr", addr).Msg("PFCP heartbeat response received")
	}

	if association := conn.GetAssociation(addr); association != nil {
		association.HandleHeartbeat(msg.Sequence())
	}
	return nil, err
}

func SendHeartbeatRequest(conn *PfcpConnection, sequenceID uint32, associationAddr string) {
	hbreq := message.NewHeartbeatRequest(sequenceID, ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp), nil)
	log.Debug().Str("smf_addr", associationAddr).Msg("PFCP heartbeat request sent")
	udpAddr, err := net.ResolveUDPAddr("udp", associationAddr+":8805")
	if err == nil {
		if err := conn.SendMessage(hbreq, udpAddr); err != nil {
			log.Warn().Err(err).Str("smf_addr", associationAddr).Msg("PFCP heartbeat request not sent")
		}
	} else {
		log.Warn().Err(err).Str("smf_addr", associationAddr).Msg("PFCP heartbeat request not sent")
	}
}
