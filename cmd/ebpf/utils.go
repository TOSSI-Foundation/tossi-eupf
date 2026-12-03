// SPDX-FileCopyrightText: 2023-2025 Edgecom LLC
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"fmt"
	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
	"unsafe"
)

// IncreaseResourceLimits https://prototype-kernel.readthedocs.io/en/latest/bpf/troubleshooting.html#memory-ulimits
func IncreaseResourceLimits() error {
	return unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{
		Cur: unix.RLIM_INFINITY,
		Max: unix.RLIM_INFINITY,
	})
}

// https://man7.org/linux/man-pages/man2/bpf.2.html
// A program array map is a special kind of array map whose
// map values contain only file descriptors referring to
// other eBPF programs.  Thus, both the key_size and
// value_size must be exactly four bytes.
type BpfMapProgArrayMember struct {
	ProgramId              uint32 `json:"id"`
	ProgramRef             uint32 `json:"fd"`
	ProgramName            string `json:"name"`
	ProgramRunCount        uint32 `json:"run_count"`
	ProgramRunCountEnabled bool   `json:"run_count_enabled"`
	ProgramDuration        uint32 `json:"duration"`
	ProgramDurationEnabled bool   `json:"duration_enabled"`
}

func ListMapProgArrayContents(m *ebpf.Map) ([]BpfMapProgArrayMember, error) {
	if m.Type() != ebpf.ProgramArray {
		return nil, fmt.Errorf("map is not a program array")
	}
	var bpfMapProgArrayMember []BpfMapProgArrayMember
	var (
		key uint32
		val *ebpf.Program
	)

	iter := m.Iterate()
	for iter.Next(&key, &val) {
		programInfo, _ := val.Info()
		programID, _ := programInfo.ID()
		runCount, runCountEnabled := programInfo.RunCount()
		runDuration, runDurationEnabled := programInfo.Runtime()
		bpfMapProgArrayMember = append(bpfMapProgArrayMember,
			BpfMapProgArrayMember{
				ProgramId:              key,
				ProgramRef:             uint32(programID),
				ProgramName:            programInfo.Name,
				ProgramRunCount:        uint32(runCount),
				ProgramRunCountEnabled: runCountEnabled,
				ProgramDuration:        uint32(runDuration),
				ProgramDurationEnabled: runDurationEnabled,
			})
	}
	return bpfMapProgArrayMember, iter.Err()
}

type QerMapElement struct {
	Id           uint32 `json:"id"`
	GateStatusUL uint8  `json:"gate_status_ul"`
	GateStatusDL uint8  `json:"gate_status_dl"`
	Qfi          uint8  `json:"qfi"`
	MaxBitrateUL uint32 `json:"max_bitrate_ul"`
	MaxBitrateDL uint32 `json:"max_bitrate_dl"`
}

type UrrMapElement struct {
	Id              uint32 `json:"id"`
	UplinkVolume    uint64 `json:"uplink_volume"`
	DownlinkVolume  uint64 `json:"downlink_volume"`
	UplinkPackets   uint64 `json:"uplink_packets"`
	DownlinkPackets uint64 `json:"downlink_packets"`
	VolThreshold    uint64 `json:"vol_threshold"`
	VolQuota        uint64 `json:"vol_quota"`
	Flags           uint32 `json:"flags"`
}

// ListUrrMapContents dumps every URR slot's counters, limits and flags.
func ListUrrMapContents(m *ebpf.Map) ([]UrrMapElement, error) {
	if m.Type() != ebpf.Array {
		return nil, fmt.Errorf("map %s is not an array", m)
	}

	contextMap := make([]UrrMapElement, 0)
	mapInfo, _ := m.Info()

	var value UrrInfo
	for i := uint32(0); i < mapInfo.MaxEntries; i++ {
		if err := m.Lookup(i, unsafe.Pointer(&value)); err != nil {
			return nil, err
		}
		contextMap = append(contextMap,
			UrrMapElement{
				Id:              i,
				UplinkVolume:    value.UplinkVolume,
				DownlinkVolume:  value.DownlinkVolume,
				UplinkPackets:   value.UplinkPackets,
				DownlinkPackets: value.DownlinkPackets,
				VolThreshold:    value.VolThreshold,
				VolQuota:        value.VolQuota,
				Flags:           value.Flags,
			},
		)
	}

	return contextMap, nil
}

// SetUrrLimits sets the volume threshold/quota on a URR slot without disturbing
// its accumulated counters, and clears the reached-flags so limits re-arm.
func SetUrrLimits(m *ebpf.Map, id uint32, volThreshold, volQuota uint64) error {
	var value UrrInfo
	if err := m.Lookup(id, unsafe.Pointer(&value)); err != nil {
		return err
	}
	value.VolThreshold = volThreshold
	value.VolQuota = volQuota
	value.Flags = 0
	return m.Update(id, unsafe.Pointer(&value), ebpf.UpdateExist)
}

func ListQerMapContents(m *ebpf.Map) ([]QerMapElement, error) {
	if m.Type() != ebpf.Array {
		return nil, fmt.Errorf("map %s is not a hash", m)
	}

	contextMap := make([]QerMapElement, 0)
	mapInfo, _ := m.Info()

	var value QerInfo
	for i := uint32(0); i < mapInfo.MaxEntries; i++ {
		err := m.Lookup(i, unsafe.Pointer(&value))
		if err != nil {
			return nil, err
		}
		contextMap = append(contextMap,
			QerMapElement{
				Id:           i,
				GateStatusUL: value.GateStatusUL,
				GateStatusDL: value.GateStatusDL,
				Qfi:          value.Qfi,
				MaxBitrateUL: value.MaxBitrateUL,
				MaxBitrateDL: value.MaxBitrateDL,
			},
		)
	}

	return contextMap, nil
}
