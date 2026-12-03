// SPDX-FileCopyrightText: 2023-2025 Edgecom LLC
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"errors"
	"io"
	"os"
	"sync"

	"github.com/RoaringBitmap/roaring"
	"github.com/rs/zerolog/log"

	"github.com/cilium/ebpf"
)

//
// Supported BPF_CFLAGS:
// 	- ENABLE_LOG:
//		- enables debug output to tracepipe (`bpftool prog tracelog`)
// 	- ENABLE_ROUTE_CACHE
//		- enable routing decision cache
//

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cflags "$BPF_CFLAGS" -target bpf IpEntrypoint 	xdp/n3n6_entrypoint.c -- -I. -O2 -Wall -g
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpf ZeroEntrypoint 	xdp/zero_entrypoint.c -- -I. -O2 -Wall
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpf N3Entrypoint 	xdp/n3_entrypoint.c -- -I. -O2 -Wall
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpf N6Entrypoint 	xdp/n6_entrypoint.c -- -I. -O2 -Wall
type BpfObjects struct {
	IpEntrypointObjects

	farIdTracker *IdTracker
	qerIdTracker *IdTracker
	urrIdTracker *IdTracker
	farMutex     sync.Mutex
	qerMutex     sync.Mutex
	urrMutex     sync.Mutex

	qerMapSize uint32
	farMapSize uint32
	pdrMapSize uint32
	urrMapSize uint32
}

func NewBpfObjects() *BpfObjects {
	return &BpfObjects{
		farMutex:   sync.Mutex{},
		qerMutex:   sync.Mutex{},
		urrMutex:   sync.Mutex{},
		qerMapSize: 1024,
		farMapSize: 1024,
		pdrMapSize: 1024,
		urrMapSize: 1024,
	}
}

func (bpfObjects *BpfObjects) SetPdrMapSize(pdrMapSize uint32) {
	bpfObjects.pdrMapSize = pdrMapSize
}

func (bpfObjects *BpfObjects) SetFarMapSize(farMapSize uint32) {
	bpfObjects.farMapSize = farMapSize
}

func (bpfObjects *BpfObjects) SetQerMapSize(qerMapSize uint32) {
	bpfObjects.qerMapSize = qerMapSize
}

func (bpfObjects *BpfObjects) SetUrrMapSize(urrMapSize uint32) {
	bpfObjects.urrMapSize = urrMapSize
}

func (bpfObjects *BpfObjects) Load() error {
	pinPath := "/sys/fs/bpf/upf_pipeline"
	if err := os.MkdirAll(pinPath, os.ModePerm); err != nil {
		log.Warn().Err(err).Msg("BPF filesystem folder could not be created")
		return err
	}

	spec, err := LoadIpEntrypoint()
	if err != nil {
		return err
	}

	desiredMapSizes := map[string]uint32{
		"qer_map":              bpfObjects.qerMapSize,
		"far_map":              bpfObjects.farMapSize,
		"pdr_map_downlink_ip4": bpfObjects.pdrMapSize,
		"pdr_map_downlink_ip6": bpfObjects.pdrMapSize,
		"pdr_map_teid_ip4":     bpfObjects.pdrMapSize,
		"urr_map":              bpfObjects.urrMapSize,
	}

	replacements := make(map[string]*ebpf.Map)
	for mapName, size := range desiredMapSizes {
		specMap, ok := spec.Maps[mapName]
		if !ok {
			log.Error().Str("map", mapName).Msg("eBPF map missing from the program spec")
			continue
		}

		specMap.MaxEntries = size

		m, err := ebpf.NewMap(specMap)
		if err != nil {
			log.Error().Str("map", mapName).Err(err).Msg("eBPF map could not be created")
			return err
		}

		replacements[mapName] = m

		log.Debug().Str("map", mapName).Msg("eBPF map loaded")
	}

	collectionOptions := ebpf.CollectionOptions{
		MapReplacements: replacements,
		Maps: ebpf.MapOptions{
			// Pin the map to the BPF filesystem and configure the
			// library to automatically re-write it in the BPF
			// program, so it can be re-used if it already exists or
			// create it if not
			PinPath: pinPath,
		},
	}

	if err := spec.LoadAndAssign(&bpfObjects.IpEntrypointObjects, &collectionOptions); err != nil {
		for _, m := range replacements {
			m.Close()
		}

		log.Warn().Err(err).Msg("eBPF objects could not be loaded")
		return err
	}

	if info, err := bpfObjects.FarMap.Info(); err == nil {
		bpfObjects.farIdTracker = NewIdTracker(info.MaxEntries)

	} else {
		return err
	}

	if info, err := bpfObjects.QerMap.Info(); err == nil {
		bpfObjects.qerIdTracker = NewIdTracker(info.MaxEntries)
	} else {
		return err
	}

	if info, err := bpfObjects.UrrMap.Info(); err == nil {
		// Reserve URR id 0 as the datapath "no URR" sentinel (see urr.h): a PDR
		// without a URR carries id 0, so no real URR may be allocated id 0.
		bpfObjects.urrIdTracker = NewIdTrackerReservingZero(info.MaxEntries)
	} else {
		return err
	}

	return nil
}

func (bpfObjects *BpfObjects) Close() error {
	return CloseAllObjects(
		&bpfObjects.IpEntrypointObjects,
	)
}

type LoaderFunc func(obj interface{}, opts *ebpf.CollectionOptions) error
type Loader struct {
	LoaderFunc
	object interface{}
}

func LoadAllObjects(opts *ebpf.CollectionOptions, loaders ...Loader) error {
	for _, loader := range loaders {
		if err := loader.LoaderFunc(loader.object, opts); err != nil {
			return err
		}
	}
	return nil
}

func CloseAllObjects(closers ...io.Closer) error {
	for _, closer := range closers {
		if err := closer.Close(); err != nil {
			return err
		}
	}
	return nil
}

func ResizeEbpfMap(eMap **ebpf.Map, eProg *ebpf.Program, newSize uint32) error {
	mapInfo, err := (*eMap).Info()
	if err != nil {
		log.Warn().Err(err).Msg("eBPF map info could not be read")
		return err
	}
	mapInfo.MaxEntries = newSize
	// Create a new MapSpec using the information from MapInfo
	mapSpec := &ebpf.MapSpec{
		Name:       mapInfo.Name,
		Type:       mapInfo.Type,
		KeySize:    mapInfo.KeySize,
		ValueSize:  mapInfo.ValueSize,
		MaxEntries: mapInfo.MaxEntries,
		Flags:      mapInfo.Flags,
	}

	// Unpin the old map
	err = (*eMap).Unpin()
	if err != nil {
		log.Warn().Err(err).Str("map", (*eMap).String()).Msg("Old eBPF map could not be unpinned")
		return err
	}

	// Close the old map
	err = (*eMap).Close()
	if err != nil {
		log.Warn().Err(err).Str("map", (*eMap).String()).Msg("Old eBPF map could not be closed")
		return err
	}

	// Old map will be garbage collected sometime after this point

	*eMap, err = ebpf.NewMapWithOptions(mapSpec, ebpf.MapOptions{})
	if err != nil {
		log.Warn().Err(err).Msg("Resized eBPF map could not be created")
		return err
	}
	err = eProg.BindMap(*eMap)
	if err != nil {
		log.Warn().Err(err).Msg("Resized eBPF map could not be bound")
		return err
	}
	return nil
}

func (bpfObjects *BpfObjects) ResizeAllMaps(qerMapSize uint32, farMapSize uint32, pdrMapSize uint32, urrMapSize uint32) error {
	//QER
	if err := ResizeEbpfMap(&bpfObjects.QerMap, bpfObjects.UpfIpEntrypointFunc, qerMapSize); err != nil {
		log.Warn().Err(err).Str("map", "qer").Msg("eBPF map could not be resized")
		return err
	}

	//FAR
	if err := ResizeEbpfMap(&bpfObjects.FarMap, bpfObjects.UpfIpEntrypointFunc, farMapSize); err != nil {
		log.Warn().Err(err).Str("map", "far").Msg("eBPF map could not be resized")
		return err
	}

	// PDR
	if err := ResizeEbpfMap(&bpfObjects.PdrMapDownlinkIp4, bpfObjects.UpfIpEntrypointFunc, pdrMapSize); err != nil {
		log.Warn().Err(err).Str("map", "pdr_downlink_ip4").Msg("eBPF map could not be resized")
		return err
	}
	if err := ResizeEbpfMap(&bpfObjects.PdrMapDownlinkIp6, bpfObjects.UpfIpEntrypointFunc, pdrMapSize); err != nil {
		log.Warn().Err(err).Str("map", "pdr_downlink_ip6").Msg("eBPF map could not be resized")
		return err
	}
	if err := ResizeEbpfMap(&bpfObjects.PdrMapTeidIp4, bpfObjects.UpfIpEntrypointFunc, pdrMapSize); err != nil {
		log.Warn().Err(err).Str("map", "pdr_uplink_teid").Msg("eBPF map could not be resized")
		return err
	}

	// URR
	if err := ResizeEbpfMap(&bpfObjects.UrrMap, bpfObjects.UpfIpEntrypointFunc, urrMapSize); err != nil {
		log.Warn().Err(err).Str("map", "urr").Msg("eBPF map could not be resized")
		return err
	}

	return nil
}

func (bpfObjects *BpfObjects) GetNextQER() (uint32, error) {
	bpfObjects.qerMutex.Lock()
	defer bpfObjects.qerMutex.Unlock()
	return bpfObjects.qerIdTracker.GetNext()
}

func (bpfObjects *BpfObjects) GetNextFAR() (uint32, error) {
	bpfObjects.farMutex.Lock()
	defer bpfObjects.farMutex.Unlock()
	return bpfObjects.farIdTracker.GetNext()
}

func (bpfObjects *BpfObjects) GetNextURR() (uint32, error) {
	bpfObjects.urrMutex.Lock()
	defer bpfObjects.urrMutex.Unlock()
	return bpfObjects.urrIdTracker.GetNext()
}

func (bpfObjects *BpfObjects) ReleaseQER(qerId uint32) {
	bpfObjects.qerMutex.Lock()
	defer bpfObjects.qerMutex.Unlock()
	bpfObjects.qerIdTracker.Release(qerId)
}

func (bpfObjects *BpfObjects) ReleaseFAR(farId uint32) {
	bpfObjects.farMutex.Lock()
	defer bpfObjects.farMutex.Unlock()
	bpfObjects.farIdTracker.Release(farId)
}

func (bpfObjects *BpfObjects) ReleaseURR(urrId uint32) {
	bpfObjects.urrMutex.Lock()
	defer bpfObjects.urrMutex.Unlock()
	bpfObjects.urrIdTracker.Release(urrId)
}

type IdTracker struct {
	bitmap      *roaring.Bitmap
	maxSize     uint32
	reserveZero bool // if set, id 0 is never allocated nor released back into the pool
}

func NewIdTracker(size uint32) *IdTracker {
	newBitmap := roaring.NewBitmap()
	newBitmap.Flip(0, uint64(size))

	return &IdTracker{
		bitmap:  newBitmap,
		maxSize: size,
	}
}

// NewIdTrackerReservingZero is like NewIdTracker but never hands out id 0, which
// the datapath uses as the "no URR" sentinel (see cmd/ebpf/xdp/urr.h). Slot 0
// stays a valid map entry; it is simply never allocated to a real URR. The
// reservation also holds across Release, so a stray Release(0) can't reintroduce
// the sentinel into the pool.
func NewIdTrackerReservingZero(size uint32) *IdTracker {
	t := NewIdTracker(size)
	t.reserveZero = true
	t.bitmap.Remove(0)
	return t
}

func (t *IdTracker) GetNext() (next uint32, err error) {

	i := t.bitmap.Iterator()
	if i.HasNext() {
		next := i.Next()
		t.bitmap.Remove(next)
		return next, nil
	}

	return 0, errors.New("pool is empty")
}

func (t *IdTracker) Release(id uint32) {
	if id >= t.maxSize {
		return
	}
	if id == 0 && t.reserveZero {
		return // never return the reserved sentinel to the pool
	}

	t.bitmap.Add(id)
}
