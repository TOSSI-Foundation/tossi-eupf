// SPDX-FileCopyrightText: 2023-2025 Edgecom LLC
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/binary"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/core/service"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/api/rest"
	"github.com/TOSSI-Foundation/tossi-eupf/cmd/server"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/core"
	"github.com/TOSSI-Foundation/tossi-eupf/cmd/ebpf"

	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"github.com/cilium/ebpf/link"
	"github.com/TOSSI-Foundation/tossi-eupf/cmd/config"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

//go:generate swag init --parseDependency --parseInternal --parseDepth 1 -g api/rest/handler.go

func main() {
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)

	core.InitLogger()
	config.Init()

	if err := core.SetLoggerLevel(config.Conf.LoggingLevel); err != nil {
		log.Error().Str("error", err.Error()).Str("level", zerolog.GlobalLevel().String()).Msg("Log level not understood: keeping the current level")
	}

	if err := ebpf.IncreaseResourceLimits(); err != nil {
		log.Fatal().Msgf("Can't increase resource limits: %s", err.Error())
	}

	bpfObjects := ebpf.NewBpfObjects()
	bpfObjects.SetPdrMapSize(config.Conf.PdrMapSize)
	bpfObjects.SetFarMapSize(config.Conf.FarMapSize)
	bpfObjects.SetQerMapSize(config.Conf.QerMapSize)
	bpfObjects.SetUrrMapSize(config.Conf.UrrMapSize)
	if err := bpfObjects.Load(); err != nil {
		log.Fatal().Msgf("Loading bpf objects failed: %s", err.Error())
	}

	n3AddressUint32 := binary.LittleEndian.Uint32(net.ParseIP(config.Conf.N3Address).To4())
	n9AddressUint32 := binary.LittleEndian.Uint32(net.ParseIP(config.Conf.N9Address).To4())

	entrypointConfig := ebpf.IpEntrypointDataplaneConfig{N3Ipv4Address: n3AddressUint32, N9Ipv4Address: n9AddressUint32}
	if err := bpfObjects.GlobalConfig.Set(entrypointConfig); err != nil {
		log.Fatal().Err(err).Msgf("can't set dataplane global config")
	}

	defer bpfObjects.Close()

	for _, ifaceName := range config.Conf.InterfaceName {
		iface, err := net.InterfaceByName(ifaceName)
		if err != nil {
			log.Fatal().Msgf("Lookup network iface %q: %s", ifaceName, err.Error())
		}

		// Attach the program.
		l, err := link.AttachXDP(link.XDPOptions{
			Program:   bpfObjects.UpfIpEntrypointFunc,
			Interface: iface.Index,
			Flags:     StringToXDPAttachMode(config.Conf.XDPAttachMode),
		})
		if err != nil {
			log.Fatal().Msgf("Could not attach XDP program: %s", err.Error())
		}
		defer l.Close()

		log.Info().Str("interface", iface.Name).Interface("index", iface.Index).Msg("XDP program attached")
	}

	log.Info().Str("ue_ip_pool", config.Conf.UEIPPool).Interface("teid_pool_size", config.Conf.FTEIDPool).Msg("Resource pools set up")
	var err error
	resourceManager, err := service.NewResourceManager(config.Conf.UEIPPool, config.Conf.FTEIDPool)
	if err != nil {
		log.Error().Err(err).Msg("Resource pools could not be set up")
	}

	// Create PFCP connection
	pfcpConn, err := core.NewPfcpConnection(config.Conf.PfcpAddress, config.Conf.PfcpNodeId,
		config.Conf.N3Address, config.Conf.N9Address,
		bpfObjects, resourceManager)
	if err != nil {
		log.Fatal().Msgf("Could not create PFCP connection: %s", err.Error())
	}

	remoteNodes := []core.AssociationConnector{}
	for _, remoteNode := range config.Conf.PfcpRemoteNode {
		remoteNodes = append(remoteNodes, core.NewDefaultAssociationConnector(remoteNode))
	}
	pfcpConn.SetRemoteNodes(remoteNodes)
	go pfcpConn.Run()
	defer pfcpConn.Close()
	log.Info().Str("category", "MAIN").Fields(tossilog.ReadyFields("pfcp_addr", config.Conf.PfcpAddress,
		"n3_addr", config.Conf.N3Address)).Msg("TossiCore UPF ready")

	// URR threshold/quota reporting: poll the URR flags set by the datapath and
	// emit PFCP Session Report Requests to the SMF.
	pfcpConn.StartUrrReporter(bpfObjects)

	// Downlink buffering: consume DL-data events for BUFF FARs and emit
	// Downlink Data Reports so the SMF can page an idle UE.
	pfcpConn.StartDlDataNotifier(bpfObjects)

	ForwardPlaneStats := ebpf.UpfXdpActionStatistic{
		BpfObjects: bpfObjects,
	}

	h := rest.NewApiHandler(bpfObjects, pfcpConn, &ForwardPlaneStats, &config.Conf)

	engine := h.InitRoutes()
	metricsEngine := h.InitMetricsRoute()

	apiSrv := server.New(config.Conf.ApiAddress, engine)
	metricsSrv := server.New(config.Conf.MetricsAddress, metricsEngine)

	// Start api servers
	go func() {
		if err := apiSrv.Run(); err != nil {
			log.Fatal().Msgf("Could not start api server: %s", err.Error())
		}
	}()

	// Start metrics servers
	go func() {
		if err := metricsSrv.Run(); err != nil {
			log.Fatal().Msgf("Could not start metrics server: %s", err.Error())
		}
	}()

	gtpPathManager := core.NewGtpPathManager(config.Conf.N3Address+":2152", time.Duration(config.Conf.GtpEchoInterval)*time.Second)
	for _, peer := range config.Conf.GtpPeer {
		gtpPathManager.AddGtpPath(peer)
	}
	core.SetDefaultGtpPathManager(gtpPathManager) // so PFCP session handling can auto-add gNB peers + REST can read status
	core.SetPFDResolver(pfcpConn.FlowDescsForApp)  // PFD datapath enforcement: PDR app-id -> stored flow filter
	gtpPathManager.Run()
	defer gtpPathManager.Stop()

	// Print the contents of the BPF hash map (source IP address -> packet count).
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	// The TossiCore status line, every TOSSI_STATUS_INTERVAL (none when it is 0: a nil channel never fires).
	var statusTick <-chan time.Time
	if every := tossilog.StatusInterval(); every > 0 {
		status := time.NewTicker(every)
		defer status.Stop()
		statusTick = status.C
	}

	for {
		select {
		case <-statusTick:
			log.Info().Str("category", "MAIN").Fields(tossilog.StatusFields(pfcpConn.StatusNumbers)).Msg("TossiCore UPF status")
		case <-ticker.C:
			// s, err := FormatMapContents(bpfObjects.UpfXdpObjects.UpfPipeline)
			// if err != nil {
			// 	log.Printf("Error reading map: %s", err)
			// 	continue
			// }
			// log.Printf("Pipeline map contents:\n%s", s)
		case <-stopper:
			log.Info().Str("category", "MAIN").Msg("TossiCore UPF stopping")
			return
		}
	}
}

func StringToXDPAttachMode(Mode string) link.XDPAttachFlags {
	switch Mode {
	case "generic":
		return link.XDPGenericMode
	case "native":
		return link.XDPDriverMode
	case "offload":
		return link.XDPOffloadMode
	default:
		return link.XDPGenericMode
	}
}
